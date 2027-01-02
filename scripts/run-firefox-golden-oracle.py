#!/usr/bin/env python3
"""Firefox Golden Oracle L1+ orchestrator and monotonic ratchet verifier.

Evaluates the six M68.5 (DAB-3679) Firefox Golden Oracle scenarios alongside
mandatory ElyLD and ElyMalloc provenance enforcement:

  1. wayland-vulkan-webrender
  2. media-pipewire-inhibit
  3. tls-download-filechooser
  4. wasm-jit-sab-simd128
  5. xdg-portals-matrix
  6. upstream-firefox-suites (xpcshell, mochitest, reftest, wpt, jit-test)

Pure Python 3 standard library, shell=False, atomic symlink-safe output writes,
and no fabricated live numbers.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import pathlib
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from typing import Any

MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_OUTPUT_BYTES = 8 * 1024 * 1024
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

SCENARIO_IDS = (
    "wayland-vulkan-webrender",
    "media-pipewire-inhibit",
    "tls-download-filechooser",
    "wasm-jit-sab-simd128",
    "xdg-portals-matrix",
    "upstream-firefox-suites",
)

REQUIRED_PORTALS = (
    "FileChooser",
    "ScreenCast",
    "OpenURI",
    "Notification",
    "Settings",
    "Inhibit",
    "Secret",
)

REQUIRED_VIDEO_CODECS = ("h264", "av1")
REQUIRED_AUDIO_CODECS = ("opus",)
UPSTREAM_SUITES = ("xpcshell", "mochitest", "reftest", "wpt", "jit-test")
FORBIDDEN_LINKERS = ("ld.bfd", "ld.lld", "lld", "gold", "mold", "gnu ld")
ALLOWED_SECRET_STATUSES = ("implemented", "fail-closed")
PREFLIGHT_SCHEMA = "elysian-firefox-l1-preflight/v1"
PREFLIGHT_STATUSES = ("Present", "Missing", "PendingLive")
SAFE_SSH_TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:@[A-Za-z0-9][A-Za-z0-9._-]*)?$")
SAFE_PROBE_PATH_RE = re.compile(r"^/[A-Za-z0-9_./+:-]+$")
PROBE_KV_RE = re.compile(r"([a-z_][a-z0-9_]*)=([^\s]+)")
MAX_ELF_SECTION_BYTES = 1024 * 1024
MAX_SYSCTL_BYTES = 4096
DEFAULT_PROBE_TIMEOUT_S = 10.0
RECOMMENDED_MAX_MAP_COUNT = 262_144
RECOMMENDED_INOTIFY_WATCHES = 524_288

DEFAULT_WAYLAND_CANDIDATES = (
    "/run/elysian-kwin/wayland-0",
    "/run/user/1000/wayland-0",
)
DEFAULT_PIPEWIRE_CANDIDATES = (
    "/run/elysian-pipewire/pipewire-0",
    "/run/pipewire-0",
    "/run/user/1000/pipewire-0",
)
DEFAULT_PORTAL_CANDIDATES = (
    "/run/elysian-xdg-portal/portal.sock",
    "/run/user/1000/portal.sock",
)
DEFAULT_FIREFOX_CANDIDATES = (
    "/run/current-system/sw/bin/firefox",
    "/usr/bin/firefox",
)

PREFLIGHT_CHECK_IDS = (
    "dev_dri",
    "dev_snd",
    "sysctl_max_map_count",
    "sysctl_inotify_max_user_watches",
    "sys_pci_devices",
    "elyld_probe",
    "firefox_bin",
    "firefox_elf_bindings",
    "pipewire_socket",
    "wayland_socket",
    "xdg_portal_socket",
)


class OracleError(ValueError):
    """Raised when inputs, paths, or schemas fail validation."""


def reject_bad_path(path: pathlib.Path, *, must_exist: bool = False) -> None:
    """Reject empty, control-byte, traversal, or symlinked path components."""
    raw = os.fspath(path)
    if not raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise OracleError("path contains empty or control characters")
    if ".." in path.parts:
        raise OracleError("path traversal segment '..' is forbidden")
    if path.exists() or path.is_symlink():
        if path.is_symlink():
            raise OracleError(f"symlink path rejected: {path}")
    elif must_exist:
        raise OracleError(f"required path does not exist: {path}")
    cur = pathlib.Path(path.anchor) if path.is_absolute() else pathlib.Path(".")
    for part in path.parts:
        if part in ("", path.anchor):
            continue
        cur = cur / part
        if cur.is_symlink():
            raise OracleError(f"symlink ancestor rejected: {cur}")


def read_json_safe(path: pathlib.Path) -> dict[str, Any]:
    """Read a bounded JSON object from a non-symlink regular file."""
    reject_bad_path(path, must_exist=True)
    st = path.lstat()
    if not os.path.isfile(path) or st.st_size > MAX_JSON_BYTES:
        raise OracleError(f"file must be regular and <= {MAX_JSON_BYTES} bytes: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OracleError(f"failed to parse JSON {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise OracleError(f"expected JSON object in {path}")
    return data


def atomic_write_text(path: pathlib.Path, content: str) -> None:
    """Atomically write text to a non-symlink destination path."""
    reject_bad_path(path, must_exist=False)
    encoded = content.encode("utf-8")
    if len(encoded) > MAX_OUTPUT_BYTES:
        raise OracleError("output exceeds maximum allowed byte size")
    parent = path.parent
    if not parent.exists():
        raise OracleError(f"output parent directory does not exist: {parent}")
    if parent.is_symlink() or not parent.is_dir():
        raise OracleError(f"output parent must be a real directory: {parent}")
    fd, tmp_name = tempfile.mkstemp(prefix=".ff-golden-", dir=str(parent))
    tmp_path = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        if path.is_symlink():
            raise OracleError(f"refusing to overwrite symlink: {path}")
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def sha256_file_safe(path: pathlib.Path) -> str:
    """Compute lowercase SHA-256 hex digest of a non-symlink regular file."""
    reject_bad_path(path, must_exist=True)
    if not path.is_file():
        raise OracleError(f"expected regular file for digest: {path}")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def validate_ratchet(ratchet: dict[str, Any]) -> None:
    """Validate formal/firefox-golden-ratchet.json structure and bounds."""
    if ratchet.get("schema_version") != 1:
        raise OracleError("ratchet schema_version must be 1")
    for key in ("require_elyld", "require_elymalloc"):
        if not isinstance(ratchet.get(key), bool):
            raise OracleError(f"ratchet {key} must be boolean")
    for key in ("min_scenarios_passed", "max_wx_violations", "max_dropped_frames_bps"):
        val = ratchet.get(key)
        if not isinstance(val, int) or isinstance(val, bool) or val < 0:
            raise OracleError(f"ratchet {key} must be a non-negative integer")
    if ratchet["min_scenarios_passed"] > len(SCENARIO_IDS):
        raise OracleError("ratchet min_scenarios_passed exceeds scenario count")
    if ratchet["max_dropped_frames_bps"] > 10_000:
        raise OracleError("ratchet max_dropped_frames_bps must be <= 10000")
    suites = ratchet.get("suites")
    if not isinstance(suites, dict):
        raise OracleError("ratchet suites must be an object")
    for suite_name in UPSTREAM_SUITES:
        entry = suites.get(suite_name)
        if not isinstance(entry, dict):
            raise OracleError(f"ratchet missing suite entry: {suite_name}")
        min_passed = entry.get("min_passed")
        min_bps = entry.get("min_pass_rate_bps")
        if not isinstance(min_passed, int) or isinstance(min_passed, bool) or min_passed < 0:
            raise OracleError(f"ratchet {suite_name}.min_passed invalid")
        if (
            not isinstance(min_bps, int)
            or isinstance(min_bps, bool)
            or not (0 <= min_bps <= 10_000)
        ):
            raise OracleError(f"ratchet {suite_name}.min_pass_rate_bps invalid")


def _as_nonneg_int(val: Any) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
        return val
    return None


def evaluate_provenance(
    fixture: dict[str, Any], ratchet: dict[str, Any]
) -> dict[str, Any]:
    """Enforce mandatory ElyLD linker and ElyMalloc runtime provenance."""
    prov = fixture.get("provenance")
    reasons: list[str] = []
    if not isinstance(prov, dict):
        return {
            "status": "fail",
            "elyld_ok": False,
            "elymalloc_ok": False,
            "reasons": ["missing provenance object"],
        }

    linker_raw = str(prov.get("linker_name", "")).strip()
    linker_lc = linker_raw.lower()
    elyld_verified = prov.get("elyld_verified") is True
    fallback_hit = any(tok in linker_lc for tok in FORBIDDEN_LINKERS)
    elyld_ok = elyld_verified and ("elyld" in linker_lc) and not fallback_hit
    if ratchet["require_elyld"] and not elyld_ok:
        if fallback_hit:
            reasons.append(f"forbidden fallback linker detected: {linker_raw}")
        elif not elyld_verified:
            reasons.append("elyld_verified is not true")
        else:
            reasons.append("linker_name does not identify ElyLD")

    alloc_raw = str(prov.get("allocator_name", "")).strip()
    alloc_lc = alloc_raw.lower()
    elymalloc_verified = prov.get("elymalloc_verified") is True
    mapped = prov.get("libelymalloc_mapped") is True
    elymalloc_ok = elymalloc_verified and mapped and ("elymalloc" in alloc_lc)
    if ratchet["require_elymalloc"] and not elymalloc_ok:
        if not mapped:
            reasons.append("libelymalloc_mapped is not true")
        elif not elymalloc_verified:
            reasons.append("elymalloc_verified is not true")
        else:
            reasons.append("allocator_name does not identify ElyMalloc")

    passed = (not ratchet["require_elyld"] or elyld_ok) and (
        not ratchet["require_elymalloc"] or elymalloc_ok
    )
    return {
        "status": "pass" if passed else "fail",
        "linker_name": linker_raw,
        "allocator_name": alloc_raw,
        "elyld_ok": elyld_ok,
        "elymalloc_ok": elymalloc_ok,
        "reasons": reasons,
    }


def eval_wayland_vulkan(data: Any) -> dict[str, Any]:
    """Check Scenario 1: Wayland + Vulkan WebRender initialization."""
    if not isinstance(data, dict):
        return _pending("wayland-vulkan-webrender", "missing scenario payload")
    reasons: list[str] = []
    if data.get("wayland_connected") is not True:
        reasons.append("wayland_connected is not true")
    if str(data.get("webrender_backend", "")).lower() != "vulkan":
        reasons.append("webrender_backend is not vulkan")
    if data.get("software_fallback") is not False:
        reasons.append("software_fallback must be false")
    frames = _as_nonneg_int(data.get("frames_presented"))
    if frames is None or frames < 1:
        reasons.append("frames_presented must be >= 1")
    return _result("wayland-vulkan-webrender", reasons, {"frames_presented": frames})


def eval_media_pipewire_inhibit(
    data: Any, ratchet: dict[str, Any]
) -> dict[str, Any]:
    """Check Scenario 2: H.264/AV1 + Opus playback, PipeWire audio, and Inhibit."""
    if not isinstance(data, dict):
        return _pending("media-pipewire-inhibit", "missing scenario payload")
    reasons: list[str] = []
    video_raw = data.get("video_codecs")
    audio_raw = data.get("audio_codecs")
    video = {str(c).lower() for c in video_raw} if isinstance(video_raw, list) else set()
    audio = {str(c).lower() for c in audio_raw} if isinstance(audio_raw, list) else set()
    for codec in REQUIRED_VIDEO_CODECS:
        if codec not in video:
            reasons.append(f"missing video codec: {codec}")
    for codec in REQUIRED_AUDIO_CODECS:
        if codec not in audio:
            reasons.append(f"missing audio codec: {codec}")
    if data.get("pipewire_active") is not True:
        reasons.append("pipewire_active is not true")
    if data.get("inhibit_active") is not True:
        reasons.append("inhibit_active is not true")
    dropped = _as_nonneg_int(data.get("dropped_frames_bps"))
    max_dropped = ratchet["max_dropped_frames_bps"]
    if dropped is None or dropped > max_dropped:
        reasons.append(f"dropped_frames_bps {dropped} exceeds limit {max_dropped}")
    return _result(
        "media-pipewire-inhibit",
        reasons,
        {
            "video_codecs": sorted(video),
            "audio_codecs": sorted(audio),
            "dropped_frames_bps": dropped,
        },
    )


def eval_tls_download_filechooser(data: Any) -> dict[str, Any]:
    """Check Scenario 3: HTTPS download + FileChooser SHA-256 integrity."""
    if not isinstance(data, dict):
        return _pending("tls-download-filechooser", "missing scenario payload")
    reasons: list[str] = []
    if data.get("tls_verified") is not True:
        reasons.append("tls_verified is not true")
    if data.get("filechooser_portal_used") is not True:
        reasons.append("filechooser_portal_used is not true")
    expected = str(data.get("expected_sha256", "")).lower()
    actual = str(data.get("actual_sha256", "")).lower()
    if "download_path" in data and data["download_path"]:
        try:
            actual = sha256_file_safe(pathlib.Path(str(data["download_path"])))
        except OracleError as exc:
            reasons.append(f"download_path error: {exc}")
    if not HEX64_RE.match(expected):
        reasons.append("expected_sha256 is not valid 64-char lowercase hex")
    if not HEX64_RE.match(actual):
        reasons.append("actual_sha256 is not valid 64-char lowercase hex")
    elif HEX64_RE.match(expected) and not hmac.compare_digest(expected, actual):
        reasons.append("sha256 digest mismatch")
    return _result(
        "tls-download-filechooser",
        reasons,
        {"digest_matched": bool(HEX64_RE.match(expected) and hmac.compare_digest(expected, actual))},
    )


def eval_wasm_jit_sab_simd128(data: Any, ratchet: dict[str, Any]) -> dict[str, Any]:
    """Check Scenario 4: WASM JIT W^X, SharedArrayBuffer atomics, and SIMD128."""
    if not isinstance(data, dict):
        return _pending("wasm-jit-sab-simd128", "missing scenario payload")
    reasons: list[str] = []
    if data.get("wasm_jit_wx") is not True:
        reasons.append("wasm_jit_wx is not true")
    if data.get("shared_array_buffer_atomics") is not True:
        reasons.append("shared_array_buffer_atomics is not true")
    if data.get("simd128") is not True:
        reasons.append("simd128 is not true")
    wx_violations = _as_nonneg_int(data.get("wx_violations"))
    max_wx = ratchet["max_wx_violations"]
    if wx_violations is None or wx_violations > max_wx:
        reasons.append(f"wx_violations {wx_violations} exceeds limit {max_wx}")
    return _result("wasm-jit-sab-simd128", reasons, {"wx_violations": wx_violations})


def eval_xdg_portals_matrix(data: Any) -> dict[str, Any]:
    """Check Scenario 5: Firefox XDG Desktop Portals coverage matrix."""
    if not isinstance(data, dict):
        return _pending("xdg-portals-matrix", "missing scenario payload")
    reasons: list[str] = []
    observed: dict[str, str] = {}
    for portal in REQUIRED_PORTALS:
        st = str(data.get(portal, "")).strip().lower()
        observed[portal] = st
        if portal == "Secret":
            if st not in ALLOWED_SECRET_STATUSES:
                reasons.append(f"Secret portal status must be implemented or fail-closed, got {st!r}")
        elif st != "implemented":
            reasons.append(f"portal {portal} must be implemented, got {st!r}")
    return _result("xdg-portals-matrix", reasons, {"portals": observed})


def eval_upstream_firefox_suites(
    data: Any, ratchet: dict[str, Any]
) -> dict[str, Any]:
    """Check Scenario 6: upstream Firefox test suites against monotonic floors."""
    if not isinstance(data, dict):
        return _pending("upstream-firefox-suites", "missing scenario payload")
    reasons: list[str] = []
    results: dict[str, dict[str, Any]] = {}
    floors = ratchet["suites"]
    for suite in UPSTREAM_SUITES:
        raw = data.get(suite)
        if not isinstance(raw, dict):
            reasons.append(f"missing suite report: {suite}")
            results[suite] = {"status": "fail", "passed": 0, "failed": 0, "pass_rate_bps": 0}
            continue
        passed = _as_nonneg_int(raw.get("passed"))
        failed = _as_nonneg_int(raw.get("failed"))
        skipped = _as_nonneg_int(raw.get("skipped")) or 0
        if passed is None or failed is None:
            reasons.append(f"suite {suite} counts must be non-negative integers")
            results[suite] = {"status": "fail", "passed": 0, "failed": 0, "pass_rate_bps": 0}
            continue
        executed = passed + failed
        bps = 0 if executed == 0 else (passed * 10_000) // executed
        floor = floors[suite]
        suite_reasons: list[str] = []
        if passed < floor["min_passed"]:
            suite_reasons.append(f"passed {passed} < floor {floor['min_passed']}")
        if bps < floor["min_pass_rate_bps"]:
            suite_reasons.append(f"pass_rate_bps {bps} < floor {floor['min_pass_rate_bps']}")
        if executed == 0:
            suite_reasons.append("zero tests executed")
        status = "pass" if not suite_reasons else "fail"
        if suite_reasons:
            reasons.append(f"{suite}: " + "; ".join(suite_reasons))
        results[suite] = {
            "status": status,
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "pass_rate_bps": bps,
            "floor_min_passed": floor["min_passed"],
            "floor_min_pass_rate_bps": floor["min_pass_rate_bps"],
        }
    return _result("upstream-firefox-suites", reasons, {"suites": results})


def _pending(scenario_id: str, reason: str) -> dict[str, Any]:
    return {"id": scenario_id, "status": "PendingLive", "reasons": [reason], "metrics": {}}


def _result(scenario_id: str, reasons: list[str], metrics: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": scenario_id,
        "status": "pass" if not reasons else "fail",
        "reasons": reasons,
        "metrics": metrics,
    }


def evaluate_fixture(
    fixture: dict[str, Any], ratchet: dict[str, Any]
) -> dict[str, Any]:
    """Evaluate all six Firefox Golden Oracle scenarios and provenance gates."""
    validate_ratchet(ratchet)
    provenance = evaluate_provenance(fixture, ratchet)
    scenarios_in = fixture.get("scenarios")
    if not isinstance(scenarios_in, dict):
        scenarios_in = {}

    evaluated = [
        eval_wayland_vulkan(scenarios_in.get("wayland-vulkan-webrender")),
        eval_media_pipewire_inhibit(scenarios_in.get("media-pipewire-inhibit"), ratchet),
        eval_tls_download_filechooser(scenarios_in.get("tls-download-filechooser")),
        eval_wasm_jit_sab_simd128(scenarios_in.get("wasm-jit-sab-simd128"), ratchet),
        eval_xdg_portals_matrix(scenarios_in.get("xdg-portals-matrix")),
        eval_upstream_firefox_suites(scenarios_in.get("upstream-firefox-suites"), ratchet),
    ]

    passed_count = sum(1 for item in evaluated if item["status"] == "pass")
    failed_count = sum(1 for item in evaluated if item["status"] == "fail")
    pending_count = sum(1 for item in evaluated if item["status"] == "PendingLive")
    floor_ok = passed_count >= ratchet["min_scenarios_passed"]
    overall_pass = (
        provenance["status"] == "pass"
        and failed_count == 0
        and pending_count == 0
        and floor_ok
    )
    overall_status = (
        "pass"
        if overall_pass
        else ("fail" if provenance["status"] == "fail" or failed_count > 0 or not floor_ok else "PendingLive")
    )

    return {
        "schema_version": 1,
        "milestone": "M68.5",
        "ticket": "DAB-3679",
        "overall_status": overall_status,
        "provenance": provenance,
        "summary": {
            "total": len(evaluated),
            "passed": passed_count,
            "failed": failed_count,
            "pending": pending_count,
            "min_scenarios_passed": ratchet["min_scenarios_passed"],
        },
        "scenarios": evaluated,
    }


def compute_updated_ratchet(
    ratchet: dict[str, Any], report: dict[str, Any]
) -> dict[str, Any]:
    """Raise monotonic ratchet floors from a passing report; never lower floors."""
    if report["overall_status"] != "pass":
        raise OracleError("refusing to update ratchet from a non-passing report")
    updated = json.loads(json.dumps(ratchet))
    updated["status"] = "Active"
    updated["min_scenarios_passed"] = max(
        updated["min_scenarios_passed"],
        report["summary"]["passed"],
    )
    suite_entry = next(
        (s for s in report["scenarios"] if s["id"] == "upstream-firefox-suites"),
        None,
    )
    if suite_entry is None:
        raise OracleError("missing upstream-firefox-suites metrics")
    suites_metrics = suite_entry["metrics"]["suites"]
    for name in UPSTREAM_SUITES:
        cur = updated["suites"][name]
        meas = suites_metrics[name]
        cur["status"] = "pass"
        cur["min_passed"] = max(cur["min_passed"], meas["passed"])
        cur["min_pass_rate_bps"] = max(cur["min_pass_rate_bps"], meas["pass_rate_bps"])
    return updated


def planned_l1_commands(ratchet_path: pathlib.Path) -> list[dict[str, Any]]:
    """Return exact argv-only planned commands for live L1+ execution."""
    return [
        {
            "step": "provenance",
            "argv": [
                "python3",
                "-W",
                "error",
                "-B",
                "scripts/verify-elyld-elymalloc-dogfood.py",
                "--require-elyld",
                "--require-elymalloc",
            ],
        },
        {
            "step": "wayland-vulkan-webrender",
            "argv": ["firefox", "--headless", "--profile", "/run/elysian-ff-oracle/profile"],
        },
        {
            "step": "media-pipewire-inhibit",
            "argv": ["pw-dump", "--no-color"],
        },
        {
            "step": "tls-download-filechooser",
            "argv": ["elysian-xdg-portal", "--check-config"],
        },
        {
            "step": "wasm-jit-sab-simd128",
            "argv": ["firefox", "--headless", "--new-tab", "about:support"],
        },
        {
            "step": "xdg-portals-matrix",
            "argv": ["busctl", "--user", "list"],
        },
        {
            "step": "upstream-firefox-suites",
            "argv": [
                "python3",
                "-W",
                "error",
                "-B",
                "scripts/run-firefox-golden-oracle.py",
                "--ratchet-file",
                str(ratchet_path),
                "--strict",
            ],
        },
    ]


def _validate_ssh_target(target: str) -> str:
    if not SAFE_SSH_TARGET_RE.match(target):
        raise OracleError(f"invalid SSH target format: {target!r}")
    return target


def _validate_probe_path(raw: str, label: str) -> str:
    if not raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise OracleError(f"{label} contains empty or control characters")
    if ".." in pathlib.PurePosixPath(raw).parts or not SAFE_PROBE_PATH_RE.match(raw):
        raise OracleError(f"{label} must be a safe absolute path: {raw!r}")
    return raw


def _parse_int_strict(raw: str | None) -> int | None:
    if raw is None:
        return None
    text = raw.strip()
    if not text or not text.isdigit():
        return None
    return int(text)


def _parse_elyld_probe_output(output: str) -> dict[str, Any]:
    """Parse `ELYLD_PROBE_OK pid=... elymalloc=... mi_version=... alloc_check=...`."""
    ok_line = next(
        (line.strip() for line in output.splitlines() if "ELYLD_PROBE_OK" in line),
        "",
    )
    fields: dict[str, str] = {}
    if ok_line:
        for key, val in PROBE_KV_RE.findall(ok_line):
            fields[key] = val
    mi_version = _parse_int_strict(fields.get("mi_version"))
    return {
        "marker_ok": bool(ok_line),
        "elymalloc": fields.get("elymalloc", ""),
        "mi_version": mi_version,
        "alloc_check": fields.get("alloc_check", ""),
        "raw_line": ok_line,
    }


def _parse_elf_bindings_local(path: pathlib.Path) -> dict[str, Any]:
    """Inspect ELF32/ELF64 `.comment` and `.dynstr` sections without subprocesses."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        return {"inspected": False, "error": f"cannot lstat {path}: {exc}"}
    if stat.S_ISLNK(st.st_mode):
        try:
            resolved = path.resolve(strict=True)
            st = os.lstat(resolved)
            path = resolved
        except OSError as exc:
            return {"inspected": False, "error": f"cannot resolve {path}: {exc}"}
    if not stat.S_ISREG(st.st_mode):
        return {"inspected": False, "error": f"not a regular file: {path}"}
    try:
        with path.open("rb") as fh:
            ident = fh.read(16)
            if len(ident) < 16 or ident[:4] != b"\x7fELF":
                return {"inspected": False, "error": f"not an ELF file: {path}"}
            ei_class, ei_data = ident[4], ident[5]
            endian = "<" if ei_data == 1 else (">" if ei_data == 2 else "")
            if not endian:
                return {"inspected": False, "error": f"invalid ELF endianness: {ei_data}"}
            fh.seek(0)
            if ei_class == 2:
                hdr = fh.read(64)
                if len(hdr) < 64:
                    return {"inspected": False, "error": "truncated ELF64 header"}
                e_shoff = struct.unpack_from(f"{endian}Q", hdr, 40)[0]
                e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", hdr, 58)
                min_shent = 64
            elif ei_class == 1:
                hdr = fh.read(52)
                if len(hdr) < 52:
                    return {"inspected": False, "error": "truncated ELF32 header"}
                e_shoff = struct.unpack_from(f"{endian}I", hdr, 32)[0]
                e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", hdr, 46)
                min_shent = 40
            else:
                return {"inspected": False, "error": f"unsupported ELF class: {ei_class}"}
            if e_shoff == 0 or e_shnum == 0 or e_shentsize < min_shent or e_shstrndx >= e_shnum:
                return {"inspected": False, "error": "invalid or missing ELF section table"}
            table_bytes = e_shnum * e_shentsize
            if table_bytes > MAX_ELF_SECTION_BYTES or e_shoff + table_bytes > st.st_size:
                return {"inspected": False, "error": "ELF section table out of bounds"}
            fh.seek(e_shoff)
            sh_table = fh.read(table_bytes)

            def read_shdr(index: int) -> tuple[int, int, int, int]:
                base = index * e_shentsize
                if ei_class == 2:
                    return (
                        struct.unpack_from(f"{endian}I", sh_table, base)[0],
                        struct.unpack_from(f"{endian}I", sh_table, base + 4)[0],
                        struct.unpack_from(f"{endian}Q", sh_table, base + 24)[0],
                        struct.unpack_from(f"{endian}Q", sh_table, base + 32)[0],
                    )
                return (
                    struct.unpack_from(f"{endian}I", sh_table, base)[0],
                    struct.unpack_from(f"{endian}I", sh_table, base + 4)[0],
                    struct.unpack_from(f"{endian}I", sh_table, base + 16)[0],
                    struct.unpack_from(f"{endian}I", sh_table, base + 20)[0],
                )

            _, _, str_off, str_size = read_shdr(e_shstrndx)
            if str_size > MAX_ELF_SECTION_BYTES or str_off + str_size > st.st_size:
                return {"inspected": False, "error": "invalid ELF shstrtab bounds"}
            fh.seek(str_off)
            shstrtab = fh.read(str_size)

            comments: list[str] = []
            dynstr_entries: list[str] = []
            for idx in range(e_shnum):
                sh_name, sh_type, sh_offset, sh_size = read_shdr(idx)
                if sh_type == 8 or sh_name >= len(shstrtab):
                    continue
                nul = shstrtab.find(b"\x00", sh_name)
                sec_name = shstrtab[sh_name:] if nul == -1 else shstrtab[sh_name:nul]
                if sec_name not in (b".comment", b".dynstr"):
                    continue
                if sh_size > MAX_ELF_SECTION_BYTES or sh_offset + sh_size > st.st_size:
                    continue
                fh.seek(sh_offset)
                raw = fh.read(sh_size)
                strings = [
                    chunk.decode("utf-8", errors="replace").strip()
                    for chunk in raw.split(b"\x00")
                    if chunk.strip()
                ]
                if sec_name == b".comment":
                    comments.extend(strings)
                else:
                    dynstr_entries.extend(strings)
    except OSError as exc:
        return {"inspected": False, "error": f"I/O error reading ELF {path}: {exc}"}

    comments_lc = [c.lower() for c in comments]
    has_elyld = any("elyld" in c for c in comments_lc)
    fallback_hits = [tok for tok in FORBIDDEN_LINKERS if any(tok in c for c in comments_lc)]
    has_elymalloc = any("libelymalloc" in s.lower() or "elymalloc" in s.lower() for s in dynstr_entries)
    return {
        "inspected": True,
        "has_elyld": has_elyld,
        "fallback_linkers": fallback_hits,
        "has_elymalloc": has_elymalloc,
        "comment_sample": comments[:4],
    }


def _inspect_dir_local(path: str) -> dict[str, Any]:
    p = pathlib.Path(path)
    try:
        st = os.stat(p)
    except OSError:
        return {"exists": False, "is_dir": False, "entries": 0, "path": path}
    if not stat.S_ISDIR(st.st_mode):
        return {"exists": True, "is_dir": False, "entries": 0, "path": path}
    try:
        count = sum(1 for _ in os.scandir(p))
    except OSError:
        count = 0
    return {"exists": True, "is_dir": True, "entries": count, "path": path}


def _read_sysctl_local(path: str) -> dict[str, Any]:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_SYSCTL_BYTES + 1)
    except OSError as exc:
        return {"exists": False, "raw": "", "error": str(exc), "path": path}
    if len(raw) > MAX_SYSCTL_BYTES:
        return {"exists": True, "raw": "", "error": "value exceeds size bound", "path": path}
    return {"exists": True, "raw": raw.decode("utf-8", errors="replace").strip(), "path": path}


def _find_socket_local(candidates: list[str]) -> dict[str, Any]:
    for cand in candidates:
        try:
            st = os.stat(cand)
        except OSError:
            continue
        if stat.S_ISSOCK(st.st_mode):
            return {"found": True, "is_socket": True, "path": cand}
        return {"found": True, "is_socket": False, "path": cand}
    return {"found": False, "is_socket": False, "path": "", "searched": candidates}


def _candidate_list(override: str | None, env_name: str, defaults: tuple[str, ...]) -> list[str]:
    if override is not None:
        return [_validate_probe_path(override, "socket path")]
    out: list[str] = []
    xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg and SAFE_PROBE_PATH_RE.match(xdg) and ".." not in pathlib.PurePosixPath(xdg).parts:
        out.append(f"{xdg.rstrip('/')}/{env_name}")
    for item in defaults:
        if item not in out:
            out.append(item)
    return out


def collect_local_preflight_facts(
    *,
    wayland_socket: str | None = None,
    pipewire_socket: str | None = None,
    portal_socket: str | None = None,
    firefox_bin: str | None = None,
    probe_timeout: float = DEFAULT_PROBE_TIMEOUT_S,
) -> dict[str, Any]:
    """Collect read-only Firefox Golden Oracle prerequisite facts from local filesystem."""
    wl_cands = _candidate_list(wayland_socket, "wayland-0", DEFAULT_WAYLAND_CANDIDATES)
    pw_cands = _candidate_list(pipewire_socket, "pipewire-0", DEFAULT_PIPEWIRE_CANDIDATES)
    portal_cands = _candidate_list(portal_socket, "portal.sock", DEFAULT_PORTAL_CANDIDATES)

    ff_path = ""
    if firefox_bin is not None:
        cand = _validate_probe_path(firefox_bin, "--firefox-bin")
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            ff_path = cand
    else:
        found = shutil.which("firefox")
        if found:
            ff_path = found
        else:
            for cand in DEFAULT_FIREFOX_CANDIDATES:
                if os.path.isfile(cand) and os.access(cand, os.X_OK):
                    ff_path = cand
                    break

    elf_info: dict[str, Any] = (
        _parse_elf_bindings_local(pathlib.Path(ff_path))
        if ff_path
        else {"inspected": False, "error": "firefox binary not found"}
    )

    probe_bin = shutil.which("elysia-elyld-probe")
    if probe_bin is None:
        probe_info: dict[str, Any] = {"present": False, "rc": None, "output": "", "timeout": False}
    else:
        try:
            proc = subprocess.run(
                [probe_bin, "--require-elymalloc"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=probe_timeout,
                check=False,
            )
            probe_info = {
                "present": True,
                "rc": proc.returncode,
                "output": (proc.stdout + "\n" + proc.stderr).strip()[:4096],
                "timeout": False,
                "path": probe_bin,
            }
        except subprocess.TimeoutExpired:
            probe_info = {
                "present": True,
                "rc": None,
                "output": "",
                "timeout": True,
                "path": probe_bin,
            }
        except OSError as exc:
            probe_info = {
                "present": True,
                "rc": None,
                "output": str(exc),
                "timeout": False,
                "path": probe_bin,
            }

    return {
        "reachable": True,
        "transport": "local",
        "dev_dri": _inspect_dir_local("/dev/dri"),
        "dev_snd": _inspect_dir_local("/dev/snd"),
        "sysctl_max_map_count": _read_sysctl_local("/proc/sys/vm/max_map_count"),
        "sysctl_inotify_max_user_watches": _read_sysctl_local(
            "/proc/sys/fs/inotify/max_user_watches"
        ),
        "sys_pci_devices": _inspect_dir_local("/sys/bus/pci/devices"),
        "elyld_probe": probe_info,
        "firefox_bin": {"found": bool(ff_path), "path": ff_path},
        "firefox_elf_bindings": elf_info,
        "pipewire_socket": _find_socket_local(pw_cands),
        "wayland_socket": _find_socket_local(wl_cands),
        "xdg_portal_socket": _find_socket_local(portal_cands),
    }


def _build_remote_preflight_script(
    wl_cands: list[str],
    pw_cands: list[str],
    portal_cands: list[str],
    firefox_override: str | None,
) -> str:
    """Build a static, read-only POSIX sh probe script with strictly validated paths."""
    wl_expr = " ".join(_validate_probe_path(p, "wayland socket") for p in wl_cands)
    pw_expr = " ".join(_validate_probe_path(p, "pipewire socket") for p in pw_cands)
    po_expr = " ".join(_validate_probe_path(p, "portal socket") for p in portal_cands)
    ff_expr = _validate_probe_path(firefox_override, "--firefox-bin") if firefox_override else ""
    return (
        "set -u\n"
        "dir_info() {\n"
        "  p=\"$1\"\n"
        "  if [ -d \"$p\" ]; then\n"
        "    c=$(ls -A \"$p\" 2>/dev/null | wc -l | tr -d ' ')\n"
        "    echo \"DIR:$p:1:$c\"\n"
        "  else\n"
        "    echo \"DIR:$p:0:0\"\n"
        "  fi\n"
        "}\n"
        "sysctl_info() {\n"
        "  p=\"$1\"\n"
        "  if [ -r \"$p\" ]; then\n"
        "    v=$(head -c 64 \"$p\" 2>/dev/null | tr -d '\\r\\n')\n"
        "    echo \"SYSCTL:$p:1:$v\"\n"
        "  else\n"
        "    echo \"SYSCTL:$p:0:\"\n"
        "  fi\n"
        "}\n"
        "sock_info() {\n"
        "  name=\"$1\"; shift\n"
        "  for s in \"$@\"; do\n"
        "    if [ -S \"$s\" ]; then echo \"SOCK:$name:1:1:$s\"; return; fi\n"
        "    if [ -e \"$s\" ]; then echo \"SOCK:$name:1:0:$s\"; return; fi\n"
        "  done\n"
        "  echo \"SOCK:$name:0:0:\"\n"
        "}\n"
        "dir_info /dev/dri\n"
        "dir_info /dev/snd\n"
        "sysctl_info /proc/sys/vm/max_map_count\n"
        "sysctl_info /proc/sys/fs/inotify/max_user_watches\n"
        "dir_info /sys/bus/pci/devices\n"
        f"sock_info wayland {wl_expr}\n"
        f"sock_info pipewire {pw_expr}\n"
        f"sock_info portal {po_expr}\n"
        "pb=$(command -v elysia-elyld-probe 2>/dev/null || true)\n"
        "if [ -n \"$pb\" ]; then\n"
        "  echo \"PROBE_BIN:1:$pb\"\n"
        "  po=$(\"$pb\" --require-elymalloc 2>&1); pr=$?\n"
        "  echo \"PROBE_RC:$pr\"\n"
        "  echo \"PROBE_OUT:$(printf '%s' \"$po\" | tr '\\r\\n' ' ' | head -c 512)\"\n"
        "else\n"
        "  echo \"PROBE_BIN:0:\"\n"
        "fi\n"
        f"ff_override=\"{ff_expr}\"\n"
        "ff=\"\"\n"
        "if [ -n \"$ff_override\" ] && [ -x \"$ff_override\" ]; then ff=\"$ff_override\";\n"
        "elif command -v firefox >/dev/null 2>&1; then ff=$(command -v firefox);\n"
        "elif [ -x /run/current-system/sw/bin/firefox ]; then ff=/run/current-system/sw/bin/firefox; fi\n"
        "if [ -n \"$ff\" ]; then\n"
        "  echo \"FF_BIN:1:$ff\"\n"
        "  if command -v readelf >/dev/null 2>&1; then\n"
        "    cm=$(readelf -p .comment \"$ff\" 2>/dev/null | tr '\\r\\n' ' ' | head -c 1024)\n"
        "    dy=$(readelf -d \"$ff\" 2>/dev/null | tr '\\r\\n' ' ' | head -c 2048)\n"
        "    echo \"FF_ELF:1\"\n"
        "    echo \"FF_COMMENT:$cm\"\n"
        "    echo \"FF_DYNAMIC:$dy\"\n"
        "  else\n"
        "    echo \"FF_ELF:0\"\n"
        "  fi\n"
        "else\n"
        "  echo \"FF_BIN:0:\"\n"
        "fi\n"
    )


def parse_remote_preflight_output(
    output: str,
    wl_cands: list[str],
    pw_cands: list[str],
    portal_cands: list[str],
) -> dict[str, Any]:
    """Parse stdout from the static remote POSIX sh probe into normalized facts."""
    facts: dict[str, Any] = {
        "reachable": True,
        "transport": "ssh",
        "dev_dri": {"exists": False, "is_dir": False, "entries": 0, "path": "/dev/dri"},
        "dev_snd": {"exists": False, "is_dir": False, "entries": 0, "path": "/dev/snd"},
        "sysctl_max_map_count": {"exists": False, "raw": "", "path": "/proc/sys/vm/max_map_count"},
        "sysctl_inotify_max_user_watches": {
            "exists": False,
            "raw": "",
            "path": "/proc/sys/fs/inotify/max_user_watches",
        },
        "sys_pci_devices": {
            "exists": False,
            "is_dir": False,
            "entries": 0,
            "path": "/sys/bus/pci/devices",
        },
        "elyld_probe": {"present": False, "rc": None, "output": "", "timeout": False},
        "firefox_bin": {"found": False, "path": ""},
        "firefox_elf_bindings": {"inspected": False, "error": "firefox binary not found"},
        "pipewire_socket": {"found": False, "is_socket": False, "path": "", "searched": pw_cands},
        "wayland_socket": {"found": False, "is_socket": False, "path": "", "searched": wl_cands},
        "xdg_portal_socket": {
            "found": False,
            "is_socket": False,
            "path": "",
            "searched": portal_cands,
        },
    }
    ff_comment = ""
    ff_dynamic = ""
    ff_elf_seen = False

    dir_keys = {
        "/dev/dri": "dev_dri",
        "/dev/snd": "dev_snd",
        "/sys/bus/pci/devices": "sys_pci_devices",
    }
    sysctl_keys = {
        "/proc/sys/vm/max_map_count": "sysctl_max_map_count",
        "/proc/sys/fs/inotify/max_user_watches": "sysctl_inotify_max_user_watches",
    }
    sock_keys = {
        "wayland": "wayland_socket",
        "pipewire": "pipewire_socket",
        "portal": "xdg_portal_socket",
    }

    for line in output.splitlines():
        if line.startswith("DIR:"):
            parts = line.split(":", 3)
            if len(parts) == 4 and parts[1] in dir_keys:
                exists = parts[2] == "1"
                entries = _parse_int_strict(parts[3]) or 0
                facts[dir_keys[parts[1]]] = {
                    "exists": exists,
                    "is_dir": exists,
                    "entries": entries,
                    "path": parts[1],
                }
        elif line.startswith("SYSCTL:"):
            parts = line.split(":", 3)
            if len(parts) == 4 and parts[1] in sysctl_keys:
                facts[sysctl_keys[parts[1]]] = {
                    "exists": parts[2] == "1",
                    "raw": parts[3].strip(),
                    "path": parts[1],
                }
        elif line.startswith("SOCK:"):
            parts = line.split(":", 4)
            if len(parts) == 5 and parts[1] in sock_keys:
                key = sock_keys[parts[1]]
                facts[key] = {
                    "found": parts[2] == "1",
                    "is_socket": parts[3] == "1",
                    "path": parts[4],
                }
        elif line.startswith("PROBE_BIN:"):
            parts = line.split(":", 2)
            if len(parts) == 3:
                facts["elyld_probe"]["present"] = parts[1] == "1"
                if parts[2]:
                    facts["elyld_probe"]["path"] = parts[2]
        elif line.startswith("PROBE_RC:"):
            facts["elyld_probe"]["rc"] = _parse_int_strict(line.split(":", 1)[1])
        elif line.startswith("PROBE_OUT:"):
            facts["elyld_probe"]["output"] = line.split(":", 1)[1].strip()
        elif line.startswith("FF_BIN:"):
            parts = line.split(":", 2)
            if len(parts) == 3:
                facts["firefox_bin"] = {"found": parts[1] == "1", "path": parts[2]}
        elif line.startswith("FF_ELF:"):
            ff_elf_seen = line.split(":", 1)[1].strip() == "1"
        elif line.startswith("FF_COMMENT:"):
            ff_comment = line.split(":", 1)[1]
        elif line.startswith("FF_DYNAMIC:"):
            ff_dynamic = line.split(":", 1)[1]

    if facts["firefox_bin"]["found"]:
        if ff_elf_seen:
            cm_lc = ff_comment.lower()
            facts["firefox_elf_bindings"] = {
                "inspected": True,
                "has_elyld": "elyld" in cm_lc,
                "fallback_linkers": [tok for tok in FORBIDDEN_LINKERS if tok in cm_lc],
                "has_elymalloc": "elymalloc" in ff_dynamic.lower(),
            }
        else:
            facts["firefox_elf_bindings"] = {
                "inspected": False,
                "error": "readelf unavailable in guest to inspect ELF bindings",
                "pending_live": True,
            }
    return facts


def collect_ssh_preflight_facts(
    target: str,
    *,
    port: int = 2222,
    ssh_key: pathlib.Path | None = None,
    wayland_socket: str | None = None,
    pipewire_socket: str | None = None,
    portal_socket: str | None = None,
    firefox_bin: str | None = None,
    probe_timeout: float = DEFAULT_PROBE_TIMEOUT_S,
) -> dict[str, Any]:
    """Collect read-only Firefox Golden Oracle prerequisite facts over SSH."""
    validated_target = _validate_ssh_target(target)
    if not (1 <= port <= 65535):
        raise OracleError(f"SSH port out of range 1..65535: {port}")
    if probe_timeout <= 0 or probe_timeout > 120:
        raise OracleError(f"probe timeout must be in (0, 120]: {probe_timeout}")

    wl_cands = _candidate_list(wayland_socket, "wayland-0", DEFAULT_WAYLAND_CANDIDATES)
    pw_cands = _candidate_list(pipewire_socket, "pipewire-0", DEFAULT_PIPEWIRE_CANDIDATES)
    portal_cands = _candidate_list(portal_socket, "portal.sock", DEFAULT_PORTAL_CANDIDATES)
    script = _build_remote_preflight_script(wl_cands, pw_cands, portal_cands, firefox_bin)

    cmd = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=5",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-p",
        str(port),
    ]
    if ssh_key is not None:
        reject_bad_path(ssh_key, must_exist=True)
        cmd.extend(["-i", str(ssh_key)])
    cmd.extend([validated_target, "sh", "-s"])

    try:
        proc = subprocess.run(
            cmd,
            input=script,
            shell=False,
            capture_output=True,
            text=True,
            timeout=probe_timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "reachable": False,
            "transport": "ssh",
            "reason": f"SSH probe timed out after {probe_timeout}s",
        }
    except OSError as exc:
        return {
            "reachable": False,
            "transport": "ssh",
            "reason": f"failed to invoke ssh: {exc}",
        }
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()[:256]
        return {
            "reachable": False,
            "transport": "ssh",
            "reason": f"SSH probe exited {proc.returncode}: {err or 'no detail'}",
        }
    return parse_remote_preflight_output(proc.stdout, wl_cands, pw_cands, portal_cands)


def _preflight_item(check_id: str, status: str, detail: str, **extra: Any) -> dict[str, Any]:
    if status not in PREFLIGHT_STATUSES:
        raise OracleError(f"invalid preflight status: {status}")
    item: dict[str, Any] = {"id": check_id, "status": status, "detail": detail}
    if extra:
        item["metadata"] = extra
    return item


def evaluate_preflight_facts(facts: dict[str, Any]) -> dict[str, Any]:
    """Convert normalized live L1 facts into an honest Present/Missing/PendingLive report."""
    transport = str(facts.get("transport", "local"))
    if not facts.get("reachable", False):
        reason = str(facts.get("reason", "live L1 target unreachable"))
        checks = [_preflight_item(cid, "PendingLive", reason) for cid in PREFLIGHT_CHECK_IDS]
        return {
            "schema": PREFLIGHT_SCHEMA,
            "schema_version": 1,
            "milestone": "M68.5",
            "ticket": "DAB-3679",
            "mode": "live-l1-preflight",
            "transport": transport,
            "overall_status": "PendingLive",
            "provenance": {"status": "PendingLive", "elyld_ok": False, "elymalloc_ok": False, "reasons": [reason]},
            "summary": {
                "total": len(checks),
                "present": 0,
                "missing": 0,
                "pending_live": len(checks),
            },
            "checks": checks,
        }

    checks: list[dict[str, Any]] = []

    for cid, label in (
        ("dev_dri", "/dev/dri"),
        ("dev_snd", "/dev/snd"),
        ("sys_pci_devices", "/sys/bus/pci/devices"),
    ):
        info = facts.get(cid) or {}
        if info.get("exists") and info.get("is_dir"):
            entries = _as_nonneg_int(info.get("entries")) or 0
            if entries > 0:
                checks.append(_preflight_item(cid, "Present", f"{label} directory present ({entries} entries)", entries=entries))
            else:
                checks.append(_preflight_item(cid, "Missing", f"{label} directory exists but is empty", entries=0))
        else:
            checks.append(_preflight_item(cid, "Missing", f"{label} directory absent"))

    for cid, label, rec in (
        ("sysctl_max_map_count", "/proc/sys/vm/max_map_count", RECOMMENDED_MAX_MAP_COUNT),
        (
            "sysctl_inotify_max_user_watches",
            "/proc/sys/fs/inotify/max_user_watches",
            RECOMMENDED_INOTIFY_WATCHES,
        ),
    ):
        info = facts.get(cid) or {}
        val = _parse_int_strict(str(info.get("raw", ""))) if info.get("exists") else None
        if val is not None:
            note = "meets recommended floor" if val >= rec else f"below recommended {rec}"
            checks.append(_preflight_item(cid, "Present", f"{label}={val} ({note})", value=val, recommended=rec))
        elif info.get("exists"):
            checks.append(_preflight_item(cid, "Missing", f"{label} unreadable or non-integer"))
        else:
            checks.append(_preflight_item(cid, "Missing", f"{label} absent"))

    probe = facts.get("elyld_probe") or {}
    if probe.get("timeout"):
        checks.append(_preflight_item("elyld_probe", "PendingLive", "elysia-elyld-probe timed out"))
    elif not probe.get("present"):
        checks.append(_preflight_item("elyld_probe", "Missing", "elysia-elyld-probe not found in PATH"))
    else:
        parsed = _parse_elyld_probe_output(str(probe.get("output", "")))
        rc = probe.get("rc")
        mi_ver = parsed["mi_version"]
        if (
            rc == 0
            and parsed["marker_ok"]
            and parsed["elymalloc"].lower() == "yes"
            and parsed["alloc_check"].lower() == "ok"
            and mi_ver is not None
            and mi_ver > 0
        ):
            checks.append(
                _preflight_item(
                    "elyld_probe",
                    "Present",
                    f"ELYLD_PROBE_OK elymalloc=yes mi_version={mi_ver} alloc_check=ok",
                    mi_version=mi_ver,
                )
            )
        else:
            reasons: list[str] = []
            if rc != 0:
                reasons.append(f"rc={rc}")
            if not parsed["marker_ok"]:
                reasons.append("missing ELYLD_PROBE_OK")
            if parsed["elymalloc"].lower() != "yes":
                reasons.append(f"elymalloc={parsed['elymalloc'] or 'unknown'}")
            if parsed["alloc_check"].lower() != "ok":
                reasons.append(f"alloc_check={parsed['alloc_check'] or 'unknown'}")
            if mi_ver is None or mi_ver <= 0:
                reasons.append(f"mi_version={mi_ver if mi_ver is not None else 'missing'} (requires > 0)")
            checks.append(
                _preflight_item(
                    "elyld_probe",
                    "Missing",
                    "elysia-elyld-probe --require-elymalloc failed: " + "; ".join(reasons),
                    mi_version=mi_ver,
                    rc=rc,
                )
            )

    ff_bin = facts.get("firefox_bin") or {}
    if ff_bin.get("found"):
        checks.append(_preflight_item("firefox_bin", "Present", f"found at {ff_bin.get('path', '')}", path=ff_bin.get("path", "")))
    else:
        checks.append(_preflight_item("firefox_bin", "Missing", "firefox binary not found"))

    elf = facts.get("firefox_elf_bindings") or {}
    if not ff_bin.get("found"):
        checks.append(_preflight_item("firefox_elf_bindings", "PendingLive", "firefox binary absent; ELF binding check deferred"))
    elif elf.get("pending_live"):
        checks.append(_preflight_item("firefox_elf_bindings", "PendingLive", str(elf.get("error", "ELF inspection unavailable"))))
    elif not elf.get("inspected"):
        checks.append(_preflight_item("firefox_elf_bindings", "Missing", str(elf.get("error", "ELF inspection failed"))))
    else:
        fallbacks = elf.get("fallback_linkers") or []
        has_elyld = elf.get("has_elyld") is True and not fallbacks
        has_elymalloc = elf.get("has_elymalloc") is True
        if has_elyld and has_elymalloc:
            checks.append(_preflight_item("firefox_elf_bindings", "Present", "ElyLD .comment and ElyMalloc dynamic binding detected"))
        else:
            gaps: list[str] = []
            if fallbacks:
                gaps.append(f"fallback linker(s): {', '.join(fallbacks)}")
            elif not elf.get("has_elyld"):
                gaps.append("missing ElyLD .comment marker")
            if not has_elymalloc:
                gaps.append("missing ElyMalloc ELF binding")
            checks.append(_preflight_item("firefox_elf_bindings", "Missing", "; ".join(gaps)))

    for cid, label in (
        ("pipewire_socket", "PipeWire socket"),
        ("wayland_socket", "Wayland compositor socket"),
        ("xdg_portal_socket", "XDG portal socket"),
    ):
        sinfo = facts.get(cid) or {}
        if sinfo.get("found") and sinfo.get("is_socket"):
            checks.append(_preflight_item(cid, "Present", f"{label} at {sinfo.get('path', '')}", path=sinfo.get("path", "")))
        elif sinfo.get("found"):
            checks.append(_preflight_item(cid, "Missing", f"{sinfo.get('path', '')} exists but is not a Unix socket"))
        else:
            checks.append(_preflight_item(cid, "Missing", f"{label} not found"))

    present_n = sum(1 for c in checks if c["status"] == "Present")
    missing_n = sum(1 for c in checks if c["status"] == "Missing")
    pending_n = sum(1 for c in checks if c["status"] == "PendingLive")
    if missing_n == 0 and pending_n == 0:
        overall = "Present"
    elif missing_n > 0:
        overall = "Missing"
    else:
        overall = "PendingLive"

    by_id = {c["id"]: c for c in checks}
    probe_ok = by_id["elyld_probe"]["status"] == "Present"
    elf_ok = by_id["firefox_elf_bindings"]["status"] == "Present"
    return {
        "schema": PREFLIGHT_SCHEMA,
        "schema_version": 1,
        "milestone": "M68.5",
        "ticket": "DAB-3679",
        "mode": "live-l1-preflight",
        "transport": transport,
        "overall_status": overall,
        "provenance": {
            "status": "Present" if (probe_ok and elf_ok) else ("PendingLive" if not probe_ok and by_id["elyld_probe"]["status"] == "PendingLive" else "Missing"),
            "elyld_ok": elf_ok,
            "elymalloc_ok": probe_ok,
            "reasons": [
                c["detail"]
                for c in (by_id["elyld_probe"], by_id["firefox_elf_bindings"])
                if c["status"] != "Present"
            ],
        },
        "summary": {
            "total": len(checks),
            "present": present_n,
            "missing": missing_n,
            "pending_live": pending_n,
        },
        "checks": checks,
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render report dict as clean Markdown without em/en dashes."""
    if report.get("mode") == "live-l1-preflight":
        lines = [
            "# M68.5 Firefox Live L1 Preflight Report (DAB-3679)",
            "",
            f"- Overall status: `{report['overall_status']}`",
            f"- Transport: `{report.get('transport', 'local')}`",
            f"- Checks: {report['summary']['present']}/{report['summary']['total']} Present "
            f"({report['summary']['missing']} Missing, {report['summary']['pending_live']} PendingLive)",
            "",
            "| Check | Status | Detail |",
            "| --- | --- | --- |",
        ]
        for item in report["checks"]:
            lines.append(f"| `{item['id']}` | `{item['status']}` | {item['detail']} |")
        lines.append("")
        return "\n".join(lines)

    lines = [
        "# M68.5 Firefox Golden Oracle Report (DAB-3679)",
        "",
        f"- Overall status: `{report['overall_status']}`",
        f"- Provenance status: `{report['provenance']['status']}`",
        f"- Scenarios: {report['summary']['passed']}/{report['summary']['total']} passed "
        f"({report['summary']['failed']} failed, {report['summary']['pending']} PendingLive)",
        "",
        "| Scenario | Status | Notes |",
        "| --- | --- | --- |",
    ]
    for item in report["scenarios"]:
        notes = "; ".join(item["reasons"]) if item["reasons"] else "ok"
        lines.append(f"| `{item['id']}` | `{item['status']}` | {notes} |")
    lines.append("")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run or verify the M68.5 Firefox Golden Oracle (DAB-3679)."
    )
    parser.add_argument(
        "--ratchet-file",
        type=pathlib.Path,
        default=pathlib.Path("formal/firefox-golden-ratchet.json"),
        help="Path to formal/firefox-golden-ratchet.json",
    )
    parser.add_argument(
        "--offline-fixture",
        type=pathlib.Path,
        default=None,
        help="Evaluate a JSON fixture offline without executing live commands",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Emit planned L1+ argv commands without executing subprocesses",
    )
    parser.add_argument(
        "--live-l1-preflight",
        action="store_true",
        help="Probe a live L1 target (read-only) for Firefox Golden Oracle prerequisites",
    )
    parser.add_argument(
        "--ssh-target",
        default=None,
        help="Optional SSH target ([user@]host) for --live-l1-preflight",
    )
    parser.add_argument(
        "--ssh-port",
        type=int,
        default=2222,
        help="SSH port for --live-l1-preflight (default: 2222)",
    )
    parser.add_argument(
        "--ssh-key",
        type=pathlib.Path,
        default=None,
        help="Optional SSH private key path for --live-l1-preflight",
    )
    parser.add_argument(
        "--probe-timeout",
        type=float,
        default=DEFAULT_PROBE_TIMEOUT_S,
        help="Bounded timeout in seconds for --live-l1-preflight commands",
    )
    parser.add_argument(
        "--wayland-socket",
        default=None,
        help="Override Wayland compositor socket path for --live-l1-preflight",
    )
    parser.add_argument(
        "--pipewire-socket",
        default=None,
        help="Override PipeWire socket path for --live-l1-preflight",
    )
    parser.add_argument(
        "--portal-socket",
        default=None,
        help="Override XDG portal socket path for --live-l1-preflight",
    )
    parser.add_argument(
        "--firefox-bin",
        default=None,
        help="Override Firefox binary path for --live-l1-preflight",
    )
    parser.add_argument(
        "--update-ratchet",
        action="store_true",
        help="Monotonically raise ratchet floors when all gates pass",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero if any scenario is PendingLive or failed",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Report output format",
    )
    parser.add_argument(
        "--output",
        type=pathlib.Path,
        default=None,
        help="Atomically write report to a non-symlink file path",
    )
    return parser


def run_dry_run_report(ratchet_path: pathlib.Path, ratchet: dict[str, Any]) -> dict[str, Any]:
    """Build deterministic dry-run report referencing PendingLive floors."""
    scenarios = [_pending(sid, "dry-run: live L1+ execution not invoked") for sid in SCENARIO_IDS]
    return {
        "schema_version": 1,
        "milestone": "M68.5",
        "ticket": "DAB-3679",
        "overall_status": "PendingLive",
        "mode": "dry-run",
        "provenance": {
            "status": "PendingLive",
            "elyld_ok": False,
            "elymalloc_ok": False,
            "reasons": ["dry-run: mandatory ElyLD/ElyMalloc live check not executed"],
        },
        "summary": {
            "total": len(scenarios),
            "passed": 0,
            "failed": 0,
            "pending": len(scenarios),
            "min_scenarios_passed": ratchet["min_scenarios_passed"],
        },
        "planned_commands": planned_l1_commands(ratchet_path),
        "scenarios": scenarios,
    }


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        ratchet = read_json_safe(args.ratchet_file)
        validate_ratchet(ratchet)
        if args.dry_run:
            report = run_dry_run_report(args.ratchet_file, ratchet)
            exit_code = 2 if args.strict else 0
        elif args.live_l1_preflight:
            if args.ssh_target is not None:
                facts = collect_ssh_preflight_facts(
                    args.ssh_target,
                    port=args.ssh_port,
                    ssh_key=args.ssh_key,
                    wayland_socket=args.wayland_socket,
                    pipewire_socket=args.pipewire_socket,
                    portal_socket=args.portal_socket,
                    firefox_bin=args.firefox_bin,
                    probe_timeout=args.probe_timeout,
                )
            else:
                facts = collect_local_preflight_facts(
                    wayland_socket=args.wayland_socket,
                    pipewire_socket=args.pipewire_socket,
                    portal_socket=args.portal_socket,
                    firefox_bin=args.firefox_bin,
                    probe_timeout=args.probe_timeout,
                )
            report = evaluate_preflight_facts(facts)
            if not args.strict or report["overall_status"] == "Present":
                exit_code = 0
            elif report["overall_status"] == "Missing":
                exit_code = 1
            else:
                exit_code = 2
        elif args.offline_fixture is not None:
            fixture = read_json_safe(args.offline_fixture)
            report = evaluate_fixture(fixture, ratchet)
            if args.update_ratchet:
                updated = compute_updated_ratchet(ratchet, report)
                atomic_write_text(
                    args.ratchet_file, json.dumps(updated, indent=2) + "\n"
                )
            if report["overall_status"] == "pass":
                exit_code = 0
            elif report["overall_status"] == "PendingLive":
                exit_code = 2 if args.strict else 0
            else:
                exit_code = 1
        else:
            # Live L1+ probe check uses argv-only subprocess invocation with zero shell.
            probe = subprocess.run(
                ["python3", "-W", "error", "-B", "scripts/verify-elyld-elymalloc-dogfood.py"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            ) if pathlib.Path("scripts/verify-elyld-elymalloc-dogfood.py").is_file() else None
            note = (
                "live L1+ harness helper missing; run --dry-run or --offline-fixture"
                if probe is None
                else f"live provenance helper exited {probe.returncode}; full L1+ capture pending"
            )
            report = run_dry_run_report(args.ratchet_file, ratchet)
            report["mode"] = "live-pending"
            report["provenance"]["reasons"] = [note]
            exit_code = 2 if args.strict else 0

        rendered = (
            render_markdown(report)
            if args.format == "markdown"
            else json.dumps(report, indent=2) + "\n"
        )
        if args.output is not None:
            atomic_write_text(args.output, rendered)
        else:
            sys.stdout.write(rendered)
        return exit_code
    except OracleError as exc:
        sys.stderr.write(f"firefox-golden-oracle: error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
