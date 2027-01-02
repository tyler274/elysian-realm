#!/usr/bin/env python3
"""Upstream C-ABI conformance orchestrator with ElyLD/ElyMalloc provenance gating (DAB-3675).

Coordinates upstream C test suites and in-tree Elysian Realm C-ABI facade suites across:
- openssl3 (evp_test, sslapitest, curl, openssh, elysian-openssl-abi)
- compression (zlib, bzip2, zstd, xz)
- systemd (libsystemd, libudev, systemctl, journalctl, elysian-libsystemd-abi)
- pipewire (pw-test, pactl, jack, elysian-libpipewire-abi)
- wayland_corelibs (wayland-tests, libxkbcommon, libxml2, dbus, fontations, harfrust, rav1d)

Uses pure Python 3 stdlib with shell=False for any live invocation and enforces
monotonic pass-rate ratchets via formal/cabi-conformance-ratchet.json.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "cabi-conformance-ratchet/v1"
REPORT_SCHEMA_VERSION = "cabi-conformance-report/v1"
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RATCHET_PATH = Path("formal/cabi-conformance-ratchet.json")
ALLOWED_STATUSES = ("PendingLive", "executed")
DISALLOWED_LINKERS = ("ld.bfd", "ld.lld", "gnu ld", "gold", "lld ", "mold")
DEFAULT_PENDING_FLOOR: dict[str, Any] = {
    "status": "PendingLive",
    "min_passed": 0,
    "min_pass_rate_pct": 0.0,
    "max_failed": None,
}
_SYMBOL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_LINE_COMMENT_RE = re.compile(r"//[^\n]*")


@dataclass(frozen=True)
class SuiteSpec:
    """Static definition of a single C-ABI conformance suite."""

    suite_id: str
    group: str
    ticket: str
    dropin: str
    probe_argv: tuple[str, ...]
    requires_elyld: bool = True
    requires_elymalloc: bool = True
    version_script: str | None = None
    expected_sonames: tuple[str, ...] = ()
    census_ref: str | None = None
    in_tree: bool = False


SUITES: tuple[SuiteSpec, ...] = (
    SuiteSpec("evp_test", "openssl3", "DAB-3672", "rustls-openssl-compat / rustyssl", ("evp_test",)),
    SuiteSpec(
        "sslapitest", "openssl3", "DAB-3672", "rustls-openssl-compat / rustyssl", ("sslapitest",)
    ),
    SuiteSpec("curl", "openssl3", "DAB-3672", "rustls-openssl-compat / rustyssl", ("curl", "--version")),
    SuiteSpec(
        "openssh", "openssl3", "DAB-3672", "rustls-openssl-compat / rustyssl", ("ssh", "-V")
    ),
    SuiteSpec("zlib", "compression", "DAB-3671", "zlib-rs (libz-rs-sys-cdylib)", ("zlib-test",)),
    SuiteSpec("bzip2", "compression", "DAB-3671", "libbzip2-rs", ("bzip2", "--test")),
    SuiteSpec("zstd", "compression", "DAB-3671", "ruzstd C-ABI shim", ("zstd", "--version")),
    SuiteSpec("xz", "compression", "DAB-3671", "lzma-rs C-ABI shim", ("xz", "--version")),
    SuiteSpec("libsystemd", "systemd", "DAB-3662", "elysian-libsystemd-abi", ("test-libsystemd",)),
    SuiteSpec("libudev", "systemd", "DAB-3661", "elysian-udevd", ("udevadm", "--version")),
    SuiteSpec(
        "systemctl", "systemd", "DAB-3662", "elysian-systemd-cli / elysian-init", ("systemctl", "--version")
    ),
    SuiteSpec(
        "journalctl", "systemd", "DAB-3662", "elysian-systemd-cli / elysian-journald", ("journalctl", "--version")
    ),
    SuiteSpec(
        "pw-test", "pipewire", "DAB-3660", "elysian-libpipewire-abi / elysian-pipewire-daemon", ("pw-test",)
    ),
    SuiteSpec("pactl", "pipewire", "DAB-3660", "elysian-pw-pulse", ("pactl", "--version")),
    SuiteSpec("jack", "pipewire", "DAB-3660", "elysian-libjack-abi", ("jack_lsp", "--help")),
    SuiteSpec("wayland-tests", "wayland_corelibs", "DAB-3666", "elysian-wayland-core", ("wayland-tests",)),
    SuiteSpec(
        "libxkbcommon", "wayland_corelibs", "DAB-3674", "elysian-wayland-core / xkbcommon-rs", ("xkbcli", "--version")
    ),
    SuiteSpec(
        "libxml2", "wayland_corelibs", "DAB-3673", "quick-xml / roxmltree C-ABI shim", ("xmllint", "--version")
    ),
    SuiteSpec("dbus", "wayland_corelibs", "DAB-3673", "zbus", ("dbus-send", "--help")),
    SuiteSpec(
        "fontations", "wayland_corelibs", "DAB-3674", "fontations (skrifa / read-fonts)", ("fontations-conformance",)
    ),
    SuiteSpec("harfrust", "wayland_corelibs", "DAB-3674", "harfrust", ("harfrust-conformance",)),
    SuiteSpec("rav1d", "wayland_corelibs", "DAB-3674", "rav1d", ("rav1d-conformance",)),
)

IN_TREE_CABI_SUITES: tuple[SuiteSpec, ...] = (
    SuiteSpec(
        "elysian-openssl-abi",
        "openssl3",
        "DAB-3672",
        "crates/compat/elysian-openssl-abi (OPENSSL_3.0.0..3.5.0, 534-symbol census)",
        ("cargo", "test", "-p", "elysian-openssl-abi", "--locked"),
        expected_sonames=("libssl.so.3", "libcrypto.so.3"),
        census_ref=(
            "m67-openssl-symbol-census.json: OPENSSL_3.0.0..3.5.0 "
            "(534 symbols; Cyrene L0: 79 binaries, Elysian L1: 29 binaries)"
        ),
        in_tree=True,
    ),
    SuiteSpec(
        "elysian-libpipewire-abi",
        "pipewire",
        "DAB-3660",
        "crates/audio/elysian-libpipewire-abi (libpipewire-0.3.map)",
        ("cargo", "test", "-p", "elysian-libpipewire-abi", "--locked"),
        version_script="crates/audio/elysian-libpipewire-abi/libpipewire-0.3.map",
        expected_sonames=("libpipewire-0.3.so.0",),
        in_tree=True,
    ),
    SuiteSpec(
        "elysian-libsystemd-abi",
        "systemd",
        "DAB-3662",
        "crates/os/elysian-libsystemd-abi (libsystemd.so.0)",
        ("cargo", "test", "-p", "elysian-libsystemd-abi", "--locked"),
        version_script="crates/os/elysian-libsystemd-abi/libsystemd.map",
        expected_sonames=("libsystemd.so.0",),
        in_tree=True,
    ),
)

ALL_SUITES: tuple[SuiteSpec, ...] = SUITES + IN_TREE_CABI_SUITES
SUITE_BY_ID: dict[str, SuiteSpec] = {s.suite_id: s for s in ALL_SUITES}
KNOWN_GROUPS: tuple[str, ...] = ("openssl3", "compression", "systemd", "pipewire", "wayland_corelibs")


def _is_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def _is_valid_pct(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and 0.0 <= float(val) <= 100.0


def validate_cli_path(path_str: str, label: str) -> None:
    if not path_str or "\x00" in path_str:
        raise ValueError(f"{label} must be a non-empty path without NUL bytes")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path_str):
        raise ValueError(f"{label} contains disallowed control characters")
    if ".." in Path(path_str).parts:
        raise ValueError(f"{label} must not contain '..' path traversal")


def _write_atomic(path_str: str, content: str) -> None:
    validate_cli_path(path_str, label="--output")
    dest = Path(path_str)
    if dest.is_symlink():
        raise ValueError(f"refusing symlink output path: {path_str}")
    parent = dest.parent
    parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".cabi-conf-", dir=str(parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, dest)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _escape_md(text: str) -> str:
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ").replace("`", "'")


def parse_elf64_comment(blob: bytes) -> list[str]:
    """Extract NUL-separated ASCII entries from an ELF64 .comment section without subprocesses."""
    if len(blob) < 64 or blob[:4] != b"\x7fELF":
        raise ValueError("not an ELF binary")
    ei_class = blob[4]
    ei_data = blob[5]
    if ei_class != 2:
        raise ValueError("only ELF64 binaries are supported by inline .comment parser")
    if ei_data == 1:
        endian = "<"
    elif ei_data == 2:
        endian = ">"
    else:
        raise ValueError("invalid ELF endianness byte")

    e_shoff = struct.unpack_from(f"{endian}Q", blob, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", blob, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64:
        return []
    table_end = e_shoff + e_shnum * e_shentsize
    if table_end > len(blob) or e_shstrndx >= e_shnum:
        raise ValueError("truncated ELF64 section header table")

    shstr_off = e_shoff + e_shstrndx * e_shentsize
    strtab_offset, strtab_size = struct.unpack_from(f"{endian}QQ", blob, shstr_off + 24)
    if strtab_offset + strtab_size > len(blob):
        raise ValueError("truncated ELF64 shstrtab")
    strtab = blob[strtab_offset : strtab_offset + strtab_size]

    for idx in range(e_shnum):
        ent = e_shoff + idx * e_shentsize
        sh_name = struct.unpack_from(f"{endian}I", blob, ent)[0]
        sh_offset, sh_size = struct.unpack_from(f"{endian}QQ", blob, ent + 24)
        if sh_name >= len(strtab):
            continue
        nul = strtab.find(b"\x00", sh_name)
        name_bytes = strtab[sh_name:nul] if nul != -1 else strtab[sh_name:]
        if name_bytes != b".comment":
            continue
        if sh_offset + sh_size > len(blob):
            raise ValueError("truncated ELF64 .comment section")
        raw = blob[sh_offset : sh_offset + sh_size]
        return [
            part.decode("ascii", errors="replace").strip()
            for part in raw.split(b"\x00")
            if part.strip()
        ]
    return []


def verify_elyld_linker_text(linker_text: str) -> tuple[bool, str]:
    """Validate that a linker provenance string identifies ElyLD and not GNU/LLD fallback."""
    normalized = linker_text.strip().lower()
    if not normalized:
        return False, "missing ElyLD linker provenance"
    for bad in DISALLOWED_LINKERS:
        if bad in normalized:
            return False, f"disallowed fallback linker detected: {linker_text!r}"
    if "elyld" not in normalized:
        return False, f"linker provenance does not identify ElyLD: {linker_text!r}"
    return True, "ok"


def verify_elymalloc_provenance(prov: Any) -> tuple[bool, str]:
    """Validate that ElyMalloc is active and mapped for the target process."""
    if not isinstance(prov, dict):
        return False, "missing elymalloc provenance object"
    if prov.get("allocator_active") is not True:
        return False, "elymalloc allocator_active is not true"
    mapped = str(prov.get("mapped_lib", "")).strip().lower()
    if "elymalloc" not in mapped:
        return False, f"mapped_lib does not identify ElyMalloc: {mapped!r}"
    return True, "ok"


def verify_provenance(
    prov: Any,
    require_elyld: bool,
    require_elymalloc: bool,
) -> tuple[bool, list[str]]:
    """Enforce mandatory ElyLD and ElyMalloc provenance checks for a tested suite."""
    errors: list[str] = []
    if not isinstance(prov, dict):
        if require_elyld or require_elymalloc:
            errors.append("missing provenance object")
        return not errors, errors

    if require_elyld:
        elyld_obj = prov.get("elyld")
        if not isinstance(elyld_obj, dict):
            errors.append("missing provenance.elyld object")
        else:
            linker_text = str(elyld_obj.get("linker", ""))
            ok, reason = verify_elyld_linker_text(linker_text)
            if not ok:
                errors.append(reason)

    if require_elymalloc:
        ok, reason = verify_elymalloc_provenance(prov.get("elymalloc"))
        if not ok:
            errors.append(reason)

    return not errors, errors


def parse_version_script_exports(path: Path) -> list[str]:
    """Parse global exported symbol names from a GNU linker version script (.map).

    Refuses symlinks, '..' path traversal, missing files, duplicate symbols, and
    malformed visibility blocks without invoking external subprocesses.
    """
    if ".." in path.parts:
        raise ValueError(f"version script path must not contain '..' traversal: {path}")
    if path.is_symlink():
        raise ValueError(f"refusing symlink version script path: {path}")
    if not path.is_file():
        raise ValueError(f"version script not found: {path}")

    raw = path.read_text(encoding="utf-8")
    cleaned = _LINE_COMMENT_RE.sub("", _BLOCK_COMMENT_RE.sub("", raw))

    exports: list[str] = []
    seen: set[str] = set()
    brace_depth = 0
    visibility: str | None = None
    token_buf: list[str] = []

    def _flush_symbol() -> None:
        raw_sym = "".join(token_buf).strip()
        token_buf.clear()
        if not raw_sym or visibility != "global" or raw_sym == "*":
            return
        if not _SYMBOL_RE.match(raw_sym):
            raise ValueError(f"invalid symbol name {raw_sym!r} in {path}")
        if raw_sym in seen:
            raise ValueError(f"duplicate global symbol {raw_sym!r} in {path}")
        seen.add(raw_sym)
        exports.append(raw_sym)

    for ch in cleaned:
        if ch == "{":
            token_buf.clear()
            brace_depth += 1
            visibility = None
        elif ch == "}":
            if brace_depth == 0:
                raise ValueError(f"unmatched '}}' in version script {path}")
            _flush_symbol()
            brace_depth -= 1
            visibility = None
        elif ch == ":":
            label = "".join(token_buf).strip()
            token_buf.clear()
            if brace_depth >= 1 and label in ("global", "local"):
                visibility = label
            elif brace_depth >= 1 and label:
                raise ValueError(f"unsupported visibility label {label!r} in {path}")
        elif ch == ";":
            if brace_depth >= 1:
                _flush_symbol()
            else:
                token_buf.clear()
        elif ch.isspace():
            if token_buf and token_buf[-1] != " ":
                token_buf.append(" ")
        else:
            token_buf.append(ch)

    if brace_depth != 0:
        raise ValueError(f"unclosed '{{' in version script {path}")
    return exports


def _inspect_version_script_count(spec: SuiteSpec, repo_root: Path = REPO_ROOT) -> int | None:
    if spec.version_script is None:
        return None
    full_path = repo_root / spec.version_script
    if full_path.is_symlink():
        raise ValueError(f"refusing symlink version script path: {full_path}")
    if not full_path.exists():
        return None
    return len(parse_version_script_exports(full_path))


def _suite_floor(ratchet: dict[str, Any], spec: SuiteSpec) -> dict[str, Any]:
    suites = ratchet["suites"]
    if spec.suite_id in suites:
        return suites[spec.suite_id]
    if spec.in_tree:
        return {
            "group": spec.group,
            **DEFAULT_PENDING_FLOOR,
        }
    raise KeyError(f"missing ratchet entry for suite: {spec.suite_id}")


def _validate_ratchet_entry(spec: SuiteSpec, entry: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(entry, dict):
        return [f"missing ratchet entry for suite: {spec.suite_id}"]
    if entry.get("group") != spec.group:
        errors.append(f"suite {spec.suite_id}: group {entry.get('group')!r} != {spec.group!r}")
    if entry.get("status") not in ALLOWED_STATUSES:
        errors.append(f"suite {spec.suite_id}: invalid status {entry.get('status')!r}")
    if not _is_nonneg_int(entry.get("min_passed")):
        errors.append(f"suite {spec.suite_id}: min_passed must be a non-negative integer")
    if not _is_valid_pct(entry.get("min_pass_rate_pct")):
        errors.append(f"suite {spec.suite_id}: min_pass_rate_pct must be in 0..=100")
    max_failed = entry.get("max_failed")
    if max_failed is not None and not _is_nonneg_int(max_failed):
        errors.append(f"suite {spec.suite_id}: max_failed must be null or non-negative integer")
    return errors


def validate_ratchet(doc: Any) -> list[str]:
    """Validate formal/cabi-conformance-ratchet.json structure and bounds."""
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["ratchet root must be a JSON object"]
    if doc.get("schema") != SCHEMA_VERSION:
        errors.append(f"invalid schema {doc.get('schema')!r} (expected {SCHEMA_VERSION!r})")
    for key in ("require_elyld_provenance", "require_elymalloc_provenance"):
        if not isinstance(doc.get(key), bool):
            errors.append(f"{key} must be a boolean")
    suites = doc.get("suites")
    if not isinstance(suites, dict):
        errors.append("missing suites object")
        return errors

    for spec in SUITES:
        errors.extend(_validate_ratchet_entry(spec, suites.get(spec.suite_id)))

    for spec in IN_TREE_CABI_SUITES:
        if spec.suite_id in suites:
            errors.extend(_validate_ratchet_entry(spec, suites[spec.suite_id]))

    for extra in suites:
        if extra not in SUITE_BY_ID:
            errors.append(f"unknown suite entry in ratchet: {extra}")
    return errors


def select_suites(group: str | None, suite_ids: list[str] | None) -> list[SuiteSpec]:
    """Filter the canonical suite registry by optional group and explicit suite ids."""
    if suite_ids:
        unknown = [sid for sid in suite_ids if sid not in SUITE_BY_ID]
        if unknown:
            raise ValueError(f"unknown suite id(s): {', '.join(unknown)}")
        selected = [SUITE_BY_ID[sid] for sid in suite_ids]
    else:
        selected = list(ALL_SUITES)
    if group is not None:
        if group not in KNOWN_GROUPS:
            raise ValueError(f"unknown group {group!r}; expected one of {', '.join(KNOWN_GROUPS)}")
        selected = [s for s in selected if s.group == group]
    return selected


def build_dry_run_report(
    ratchet: dict[str, Any],
    selected: list[SuiteSpec],
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    rows = []
    for spec in selected:
        floor = _suite_floor(ratchet, spec)
        row: dict[str, Any] = {
            "suite_id": spec.suite_id,
            "group": spec.group,
            "ticket": spec.ticket,
            "dropin": spec.dropin,
            "in_tree": spec.in_tree,
            "command": list(spec.probe_argv),
            "status": "DryRun",
            "floor_status": floor["status"],
            "min_passed": floor["min_passed"],
            "min_pass_rate_pct": floor["min_pass_rate_pct"],
            "requires_elyld": bool(ratchet["require_elyld_provenance"] and spec.requires_elyld),
            "requires_elymalloc": bool(
                ratchet["require_elymalloc_provenance"] and spec.requires_elymalloc
            ),
            "provenance_ok": None,
            "errors": [],
        }
        if spec.expected_sonames:
            row["expected_sonames"] = list(spec.expected_sonames)
        if spec.version_script is not None:
            row["version_script"] = spec.version_script
            row["version_script_exports"] = _inspect_version_script_count(spec, repo_root=repo_root)
        if spec.census_ref is not None:
            row["census_ref"] = spec.census_ref
        rows.append(row)
    return {
        "schema": REPORT_SCHEMA_VERSION,
        "mode": "dry-run",
        "verdict": "DRY_RUN_OK",
        "totals": {
            "selected": len(rows),
            "in_tree": sum(1 for r in rows if r["in_tree"]),
            "executed": 0,
            "pending_live": sum(1 for r in rows if r["floor_status"] == "PendingLive"),
            "failed": 0,
        },
        "suites": rows,
    }


def evaluate_fixture(
    ratchet: dict[str, Any],
    fixture: Any,
    selected: list[SuiteSpec],
    require_live: bool,
) -> dict[str, Any]:
    if not isinstance(fixture, dict) or not isinstance(fixture.get("results"), dict):
        raise ValueError("fixture must be a JSON object with a 'results' mapping")

    req_elyld = bool(ratchet["require_elyld_provenance"])
    req_elymalloc = bool(ratchet["require_elymalloc_provenance"])
    results_map: dict[str, Any] = fixture["results"]

    rows: list[dict[str, Any]] = []
    failed_count = 0
    executed_count = 0
    pending_count = 0

    for spec in selected:
        floor = _suite_floor(ratchet, spec)
        res = results_map.get(spec.suite_id)
        errors: list[str] = []
        status = "PendingLive"
        passed = 0
        failed = 0
        pass_rate_pct = 0.0
        provenance_ok: bool | None = None

        if res is None:
            if require_live or floor["status"] != "PendingLive":
                errors.append("missing live suite result")
                status = "FAIL"
            else:
                pending_count += 1
        elif not isinstance(res, dict):
            errors.append("suite result must be an object")
            status = "FAIL"
        else:
            res_status = res.get("status", "PendingLive")
            if res_status == "PendingLive":
                if require_live or floor["status"] != "PendingLive":
                    errors.append("suite is PendingLive while live execution is required")
                    status = "FAIL"
                else:
                    pending_count += 1
            elif res_status == "executed":
                executed_count += 1
                raw_passed = res.get("passed")
                raw_failed = res.get("failed")
                if not _is_nonneg_int(raw_passed) or not _is_nonneg_int(raw_failed):
                    errors.append("executed suite requires non-negative int passed/failed")
                    status = "FAIL"
                else:
                    passed = int(raw_passed)
                    failed = int(raw_failed)
                    total = passed + failed
                    pass_rate_pct = (passed * 100.0 / total) if total > 0 else 0.0

                    prov_ok, prov_errs = verify_provenance(
                        res.get("provenance"),
                        req_elyld and spec.requires_elyld,
                        req_elymalloc and spec.requires_elymalloc,
                    )
                    provenance_ok = prov_ok
                    errors.extend(prov_errs)

                    if passed < int(floor["min_passed"]):
                        errors.append(
                            f"passed {passed} < ratchet min_passed {floor['min_passed']}"
                        )
                    if pass_rate_pct < float(floor["min_pass_rate_pct"]):
                        errors.append(
                            f"pass_rate_pct {pass_rate_pct:.2f} < ratchet min_pass_rate_pct {floor['min_pass_rate_pct']}"
                        )
                    max_failed = floor.get("max_failed")
                    if max_failed is not None and failed > int(max_failed):
                        errors.append(f"failed {failed} > ratchet max_failed {max_failed}")
                    status = "PASS" if not errors else "FAIL"
            else:
                errors.append(f"unsupported result status: {res_status!r}")
                status = "FAIL"

        if status == "FAIL":
            failed_count += 1

        row: dict[str, Any] = {
            "suite_id": spec.suite_id,
            "group": spec.group,
            "ticket": spec.ticket,
            "dropin": spec.dropin,
            "in_tree": spec.in_tree,
            "status": status,
            "passed": passed,
            "failed": failed,
            "pass_rate_pct": round(pass_rate_pct, 2),
            "min_passed": floor["min_passed"],
            "min_pass_rate_pct": floor["min_pass_rate_pct"],
            "provenance_ok": provenance_ok,
            "errors": errors,
        }
        if spec.expected_sonames:
            row["expected_sonames"] = list(spec.expected_sonames)
        if spec.version_script is not None:
            row["version_script"] = spec.version_script
        if spec.census_ref is not None:
            row["census_ref"] = spec.census_ref
        rows.append(row)

    verdict = "PASS" if failed_count == 0 else "FAIL"
    return {
        "schema": REPORT_SCHEMA_VERSION,
        "mode": "offline-fixture",
        "verdict": verdict,
        "totals": {
            "selected": len(rows),
            "in_tree": sum(1 for r in rows if r["in_tree"]),
            "executed": executed_count,
            "pending_live": pending_count,
            "failed": failed_count,
        },
        "suites": rows,
    }


def run_live_probes(
    ratchet: dict[str, Any],
    selected: list[SuiteSpec],
    timeout_s: int,
    require_live: bool,
) -> dict[str, Any]:
    """Execute read-only argv-list probes for installed upstream test binaries (shell=False).

    In-tree Rust C-ABI crate suites stay PendingLive here because live verification
    must execute against cdylib artifacts linked with ElyLD and ElyMalloc rather than
    inspecting the host cargo binary.
    """
    results: dict[str, Any] = {}
    for spec in selected:
        if spec.in_tree:
            results[spec.suite_id] = {"status": "PendingLive"}
            continue
        exe = shutil.which(spec.probe_argv[0])
        if exe is None:
            results[spec.suite_id] = {"status": "PendingLive"}
            continue
        elf_path = Path(exe)
        if elf_path.is_symlink():
            elf_path = elf_path.resolve()
        linker_text = ""
        try:
            blob = elf_path.read_bytes()
            comments = parse_elf64_comment(blob)
            linker_text = " | ".join(comments)
        except (OSError, ValueError) as exc:
            linker_text = f"elf-parse-error: {exc}"

        try:
            proc = subprocess.run(
                [exe, *spec.probe_argv[1:]],
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
            )
            passed = 1 if proc.returncode == 0 else 0
            failed = 0 if proc.returncode == 0 else 1
        except (OSError, subprocess.TimeoutExpired):
            passed = 0
            failed = 1

        results[spec.suite_id] = {
            "status": "executed",
            "passed": passed,
            "failed": failed,
            "provenance": {
                "elyld": {"linker": linker_text},
                "elymalloc": {
                    "allocator_active": False,
                    "mapped_lib": "",
                },
            },
        }
    report = evaluate_fixture(ratchet, {"results": results}, selected, require_live=require_live)
    report["mode"] = "live"
    return report


def render_markdown(report: dict[str, Any]) -> str:
    totals = report["totals"]
    lines = [
        "# Upstream C-ABI Conformance Report (`M68.1`)",
        "",
        f"- **Mode**: `{report['mode']}`",
        f"- **Verdict**: **`{report['verdict']}`**",
        (
            f"- **Totals**: selected=`{totals['selected']}`, executed=`{totals['executed']}`, "
            f"pending_live=`{totals['pending_live']}`, failed=`{totals['failed']}`"
        ),
        "",
        "| Suite | Group | Ticket | Drop-in | Status | Floor (pass/rate) | Provenance | Detail |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in report["suites"]:
        prov = row.get("provenance_ok")
        prov_text = "pending" if prov is None else ("ok" if prov else "FAIL")
        detail = "; ".join(row.get("errors", [])) or "ok"
        lines.append(
            f"| `{_escape_md(row['suite_id'])}` "
            f"| `{_escape_md(row['group'])}` "
            f"| `{_escape_md(row['ticket'])}` "
            f"| {_escape_md(row['dropin'])} "
            f"| `{_escape_md(row['status'])}` "
            f"| `{row['min_passed']}` / `{row['min_pass_rate_pct']}%` "
            f"| `{prov_text}` "
            f"| {_escape_md(detail)} |"
        )
    in_tree_rows = [row for row in report["suites"] if row.get("in_tree")]
    if in_tree_rows:
        lines.extend(["", "## In-Tree C-ABI Targets", ""])
        for row in in_tree_rows:
            details: list[str] = []
            sonames = row.get("expected_sonames")
            if sonames:
                details.append("sonames=" + ", ".join(f"`{_escape_md(s)}`" for s in sonames))
            version_script = row.get("version_script")
            if version_script:
                export_count = row.get("version_script_exports")
                count_suffix = f" ({export_count} global symbols)" if export_count is not None else ""
                details.append(f"version_script=`{_escape_md(version_script)}`{count_suffix}")
            census_ref = row.get("census_ref")
            if census_ref:
                details.append(f"census={_escape_md(census_ref)}")
            lines.append(f"- **`{_escape_md(row['suite_id'])}`**: " + "; ".join(details))
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run or validate upstream C-ABI conformance suites with ElyLD/ElyMalloc provenance checks."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Emit suite execution plan and ratchet floors without invoking subprocesses.",
    )
    mode.add_argument(
        "--offline-fixture",
        help="Validate an offline JSON fixture against the conformance ratchet.",
    )
    mode.add_argument(
        "--live",
        action="store_true",
        help="Execute installed upstream probes using shell=False and inspect ELF provenance.",
    )
    parser.add_argument(
        "--ratchet",
        default=str(DEFAULT_RATCHET_PATH),
        help="Path to cabi-conformance-ratchet.json (default: formal/cabi-conformance-ratchet.json).",
    )
    parser.add_argument(
        "--group",
        choices=KNOWN_GROUPS,
        help="Restrict execution to one suite group.",
    )
    parser.add_argument(
        "--suite",
        action="append",
        dest="suites",
        help="Restrict execution to specific suite id(s); may be repeated.",
    )
    parser.add_argument(
        "--require-live",
        action="store_true",
        help="Fail closed when any selected suite remains PendingLive.",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=int,
        default=30,
        help="Per-probe timeout for --live mode (default: 30).",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    parser.add_argument(
        "--output",
        help="Optional atomic output file path (refuses symlinks and traversal).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        validate_cli_path(args.ratchet, label="--ratchet")
        ratchet_path = Path(args.ratchet)
        if ratchet_path.is_symlink():
            raise ValueError(f"refusing symlink ratchet path: {args.ratchet}")
        ratchet = json.loads(ratchet_path.read_text(encoding="utf-8"))
        ratchet_errors = validate_ratchet(ratchet)
        if ratchet_errors:
            for err in ratchet_errors:
                print(f"ratchet error: {err}", file=sys.stderr)
            return 2

        selected = select_suites(args.group, args.suites)
        if not selected:
            raise ValueError("no suites selected")

        if args.dry_run:
            report = build_dry_run_report(ratchet, selected)
        elif args.offline_fixture:
            validate_cli_path(args.offline_fixture, label="--offline-fixture")
            fix_path = Path(args.offline_fixture)
            if fix_path.is_symlink():
                raise ValueError(f"refusing symlink fixture path: {args.offline_fixture}")
            fixture = json.loads(fix_path.read_text(encoding="utf-8"))
            report = evaluate_fixture(ratchet, fixture, selected, require_live=args.require_live)
        else:
            if args.timeout_seconds <= 0 or args.timeout_seconds > 600:
                raise ValueError("--timeout-seconds must be in 1..=600")
            report = run_live_probes(
                ratchet, selected, timeout_s=args.timeout_seconds, require_live=args.require_live
            )

        rendered = (
            json.dumps(report, indent=2, sort_keys=False) + "\n"
            if args.format == "json"
            else render_markdown(report)
        )
        if args.output:
            _write_atomic(args.output, rendered)
        else:
            sys.stdout.write(rendered)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    return 0 if report["verdict"] in ("PASS", "DRY_RUN_OK") else 1


if __name__ == "__main__":
    raise SystemExit(main())
