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


def render_markdown(report: dict[str, Any]) -> str:
    """Render report dict as clean Markdown without em/en dashes."""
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
