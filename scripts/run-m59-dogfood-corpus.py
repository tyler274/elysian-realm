#!/usr/bin/env python3
"""Unified M59.3 live L1/L2 compat, corpus, and autonomous dogfood runner.

Covers all five M39/M44/M45/M49 closure suites for DAB-3472 with strict
argv-only execution (shell=False), path/symlink confinement, sanitized child
environments, bounded output capture, and honest status reporting (never
fabricating live L1/L2 pass counts or silicon measurements):

  1. win-gdk-compat       M39 Windows/DX12/GDK Mode-1/Mode-2 oracle
  2. hoyoverse-aagl       M44/M45 HoYoverse/AAGL profile & firewall baseline
  3. cross-os-app-corpus  M49.4 ELF64/PE64/Mach-O corpus & W^X oracle
  4. cross-os-ux-perf     M44.1 cross-OS UX/perf baseline (PendingLive)
  5. autonomous-dogfood   M28/M29/M45 L1 dogfood & shadow-parity verifiers

Subcommands:
  list       Print canonical five-suite inventory (--json for JSON).
  plan       Validate repo paths and emit exact argv command arrays (no exec).
  validate   Run offline baseline schema, firewall, and helper checks.
  run        Execute suites via cargo/python (--dry-run skips execution).
  self-test  Run built-in offline checks without invoking cargo.

Exit codes:
  0: all requested checks/suites passed (and zero skips under --strict)
  1: one or more checks or suites failed
  2: invalid CLI input, confinement violation, or skip under --strict
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = "elysian-m59-dogfood-corpus/v1"
LICENSE = "MIT OR Apache-2.0"

DEFAULT_WORK_DIR = "/agents/elysian/host/tmp/m59-dogfood-corpus"
DEFAULT_TIMEOUT_SECS = 900
MIN_TIMEOUT_SECS = 1
MAX_TIMEOUT_SECS = 7200
MAX_CAPTURE_BYTES = 8192

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_INCOMPLETE = 2

FORBIDDEN_PREFIXES = (
    "/etc/nixos",
    "/boot",
    "/efi",
    "/var/lib/sbctl",
    "/dev",
    "/proc",
    "/sys",
    "/rpool",
)

EXPECTED_HOYOVERSE_PROFILES = (
    "anime-game-launcher",
    "anime-games-launcher",
    "honkers-railway-launcher",
    "honkers-launcher",
    "sleepy-launcher",
    "wavey-launcher",
)

EXPECTED_HOYOVERSE_CHECKS = (
    "ntsync_unity_jobsystem_waits",
    "fast_veh_dual_gs_il2cpp_gc",
    "vk_gpl_shader_cache_confined",
    "drm_hdr10_vrr_pointer_lock",
    "media_foundation_pipewire_zero_xruns",
    "dualsense_xinput_hidraw_hotplug",
    "zfs_case_insensitive_prefix",
    "gtk4_tls_http2_launcher_net",
    "authentic_m7_15_lockdown_visibility",
)

EXPECTED_CORPUS_OS_ABIS = ("linux-elf", "win-pe64", "macos-macho")
EXPECTED_UX_METRICS = (
    "launch_latency_us",
    "frametime_p99_us",
    "frametime_p99_9_us",
    "audio_xruns",
    "peak_rss_mib",
    "io_throughput_mib_s",
    "wayland_pass_bps",
)

SAFE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "TERM")


class RunnerError(ValueError):
    """Raised on invalid CLI arguments, missing files, or confinement errors."""


@dataclass(frozen=True)
class SuiteSpec:
    """Declarative specification for one M59.3 verification suite."""

    name: str
    milestone: str
    tickets: tuple[str, ...]
    crates: tuple[str, ...]
    baselines: tuple[str, ...]
    helpers: tuple[str, ...]
    cargo_manifests: tuple[str, ...]
    live_status: str
    silicon_status: str
    description: str


SUITES: tuple[SuiteSpec, ...] = (
    SuiteSpec(
        name="win-gdk-compat",
        milestone="M39.5",
        tickets=("DAB-1720",),
        crates=(
            "crates/compat/elysian-win-abi",
            "crates/compat/elysian-dx12-runtime",
            "crates/compat/elysian-win-io-haptics",
            "crates/compat/elysian-win-gdk-oracle",
            "crates/compat/elysian-win-gdk-audit",
        ),
        baselines=("tests/win-gdk-oracle-baseline.json",),
        helpers=("scripts/run-win-gdk-oracle.py",),
        cargo_manifests=(
            "crates/compat/elysian-win-abi/Cargo.toml",
            "crates/compat/elysian-dx12-runtime/Cargo.toml",
            "crates/compat/elysian-win-io-haptics/Cargo.toml",
            "crates/compat/elysian-win-gdk-oracle/Cargo.toml",
            "crates/compat/elysian-win-gdk-audit/Cargo.toml",
        ),
        live_status="PendingLive",
        silicon_status="hardware-blocked: DAB-638",
        description="Windows/DX12/GDK Mode-1 synthetic oracle and Mode-2 confined policy",
    ),
    SuiteSpec(
        name="hoyoverse-aagl",
        milestone="M44/M45",
        tickets=("DAB-1861",),
        crates=("crates/compat/elysian-hoyoverse-oracle",),
        baselines=("tests/hoyoverse-win-compat-baseline.json",),
        helpers=("tests/test_hoyoverse_oracle.py",),
        cargo_manifests=("crates/compat/elysian-hoyoverse-oracle/Cargo.toml",),
        live_status="PendingLive",
        silicon_status="hardware-blocked: DAB-638",
        description="HoYoverse/AAGL 6-profile launcher matrix and M7.15 lockdown firewall",
    ),
    SuiteSpec(
        name="cross-os-app-corpus",
        milestone="M49.4",
        tickets=("DAB-3411",),
        crates=(
            "crates/os/elysian-app-corpus",
            "crates/os/elysian-app-corpus-oracle",
        ),
        baselines=("tests/cross-os-app-corpus-baseline.json",),
        helpers=(),
        cargo_manifests=(
            "crates/os/elysian-app-corpus/Cargo.toml",
            "crates/os/elysian-app-corpus-oracle/Cargo.toml",
        ),
        live_status="PendingLive",
        silicon_status="hardware-blocked: DAB-638",
        description="Cross-OS ELF64/PE64/Mach-O W^X corpus parsers and opt-in Mode-2 gate",
    ),
    SuiteSpec(
        name="cross-os-ux-perf",
        milestone="M44.1",
        tickets=("DAB-1843",),
        crates=("crates/os/elysian-app-corpus",),
        baselines=("tests/cross-os-ux-perf-baseline.json",),
        helpers=(),
        cargo_manifests=(),
        live_status="PendingLive",
        silicon_status="hardware-blocked: DAB-638",
        description="Cross-OS UX and performance baseline schema (zero fabricated entries)",
    ),
    SuiteSpec(
        name="autonomous-dogfood",
        milestone="M28/M29/M45",
        tickets=("DAB-1478", "DAB-1483"),
        crates=(
            "crates/os/elysian-l1-dogfood",
            "crates/os/elysian-dogfood-harness",
            "crates/os/elysian-dogfood-telemetry",
        ),
        baselines=(
            "tests/l1-dogfood-baseline.json",
            "tests/shadow-dogfood-parity.json",
        ),
        helpers=("scripts/verify-l1-dogfood.py",),
        cargo_manifests=(
            "crates/os/elysian-l1-dogfood/Cargo.toml",
            "crates/os/elysian-dogfood-harness/Cargo.toml",
            "crates/os/elysian-dogfood-telemetry/Cargo.toml",
        ),
        live_status="PendingLive",
        silicon_status="env-blocked: L1 user session",
        description="L1 sub-host dogfood isolation and read-only shadow parity verifiers",
    ),
)

SUITE_BY_NAME: dict[str, SuiteSpec] = {spec.name: spec for spec in SUITES}


def _has_prefix_boundary(path: str, prefix: str) -> bool:
    norm = path.rstrip("/") or "/"
    pref = prefix.rstrip("/") or "/"
    return norm == pref or norm.startswith(pref + "/")


def validate_confined_path(raw: str, label: str = "path") -> str:
    """Validate an absolute non-traversal path outside forbidden host roots."""
    if not isinstance(raw, str) or not raw:
        raise RunnerError(f"{label} must be a non-empty string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise RunnerError(f"{label} contains control characters")
    if "\\" in raw:
        raise RunnerError(f"{label} contains backslash")
    if not raw.startswith("/"):
        raise RunnerError(f"{label} must be absolute: {raw}")
    if ".." in raw.split("/"):
        raise RunnerError(f"{label} contains path traversal: {raw}")
    if "//" in raw or "/./" in raw or raw.endswith("/."):
        raise RunnerError(f"{label} is not normalized: {raw}")
    for forbidden in FORBIDDEN_PREFIXES:
        if _has_prefix_boundary(raw, forbidden):
            raise RunnerError(f"{label} targets forbidden host prefix {forbidden}: {raw}")
    candidate = Path(raw)
    if candidate.is_symlink():
        raise RunnerError(f"{label} must not be a symlink: {raw}")
    # Check existing ancestor symlinks only under non-system prefixes.
    cur = candidate
    while True:
        if cur.exists() and cur.is_symlink():
            raise RunnerError(f"{label} traverses symlink {cur}: {raw}")
        if cur == cur.parent:
            break
        cur = cur.parent
    return raw


def validate_timeout(timeout_secs: int) -> int:
    if isinstance(timeout_secs, bool) or not isinstance(timeout_secs, int):
        raise RunnerError("timeout must be an integer")
    if timeout_secs < MIN_TIMEOUT_SECS or timeout_secs > MAX_TIMEOUT_SECS:
        raise RunnerError(
            f"timeout must be in [{MIN_TIMEOUT_SECS}, {MAX_TIMEOUT_SECS}], got {timeout_secs}"
        )
    return timeout_secs


def select_suites(names: Sequence[str] | None) -> list[SuiteSpec]:
    if not names:
        return list(SUITES)
    selected: list[SuiteSpec] = []
    seen: set[str] = set()
    for name in names:
        if name not in SUITE_BY_NAME:
            raise RunnerError(f"unknown suite {name!r}; allowed: {', '.join(SUITE_BY_NAME)}")
        if name not in seen:
            selected.append(SUITE_BY_NAME[name])
            seen.add(name)
    return selected


def build_sanitized_env(work_dir: str, base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Build a minimal child environment without ambient secrets."""
    src = os.environ if base_env is None else base_env
    env: dict[str, str] = {}
    for key in SAFE_ENV_KEYS:
        val = src.get(key)
        if val:
            env[key] = val
    env.setdefault("PATH", "/usr/bin:/bin")
    env["TMPDIR"] = work_dir
    env["HOME"] = work_dir
    env["CARGO_TARGET_DIR"] = f"{work_dir.rstrip('/')}/target"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _truncate(text: str, limit: int = MAX_CAPTURE_BYTES) -> str:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= limit:
        return text
    return encoded[:limit].decode("utf-8", errors="replace") + "\n...[truncated]"


def run_cmd_argv(
    argv: Sequence[str],
    cwd: Path,
    timeout_secs: int,
    env: Mapping[str, str],
) -> dict[str, Any]:
    """Execute a command strictly with shell=False and bounded output capture."""
    if not argv or not all(isinstance(part, str) and "\x00" not in part for part in argv):
        raise RunnerError("argv must be a non-empty sequence of NUL-free strings")
    start = time.monotonic()
    try:
        proc = subprocess.run(
            list(argv),
            cwd=str(cwd),
            env=dict(env),
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_secs,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "argv": list(argv),
            "returncode": -1,
            "timed_out": True,
            "duration_ms": int((time.monotonic() - start) * 1000),
            "stdout": "",
            "stderr": f"command timed out after {timeout_secs}s",
        }
    return {
        "argv": list(argv),
        "returncode": proc.returncode,
        "timed_out": False,
        "duration_ms": int((time.monotonic() - start) * 1000),
        "stdout": _truncate(proc.stdout),
        "stderr": _truncate(proc.stderr),
    }


def _load_json_object(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise RunnerError(f"missing JSON baseline: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise RunnerError(f"expected JSON object in {path}")
    return data


def validate_win_gdk_baseline(data: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    if data.get("schema") != "elysian-win-gdk-oracle/v1":
        errors.append("win-gdk-compat: unexpected schema")
    if data.get("license") != LICENSE:
        errors.append("win-gdk-compat: license must be MIT OR Apache-2.0")
    m1 = data.get("mode1_synthetic")
    if not isinstance(m1, dict):
        errors.append("win-gdk-compat: missing mode1_synthetic")
    else:
        checks = m1.get("checks")
        if m1.get("status") != "pass":
            errors.append("win-gdk-compat: mode1_synthetic.status must be 'pass'")
        if not isinstance(checks, list) or len(checks) < 8:
            errors.append("win-gdk-compat: mode1_synthetic.checks must contain >= 8 entries")
        elif m1.get("check_count") != len(checks):
            errors.append("win-gdk-compat: check_count does not match len(checks)")
    m2 = data.get("mode2_external")
    if not isinstance(m2, dict):
        errors.append("win-gdk-compat: missing mode2_external")
    else:
        if m2.get("network_isolated") is not True:
            errors.append("win-gdk-compat: mode2_external.network_isolated must be true")
        if m2.get("read_only_bind") is not True:
            errors.append("win-gdk-compat: mode2_external.read_only_bind must be true")
        if m2.get("status") not in {"external_oracle_skipped", "passed"}:
            errors.append("win-gdk-compat: unexpected mode2_external.status")
    return errors


def validate_hoyoverse_baseline(data: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    if data.get("schema") != "hoyoverse-win-compat-baseline/v1":
        errors.append("hoyoverse-aagl: unexpected schema")
    if data.get("license") != LICENSE:
        errors.append("hoyoverse-aagl: license must be MIT OR Apache-2.0")
    if data.get("anti_cheat_bypass") is not False:
        errors.append("hoyoverse-aagl: anti_cheat_bypass must be false")
    if data.get("authentic_m7_15_lockdown") is not True:
        errors.append("hoyoverse-aagl: authentic_m7_15_lockdown must be true")
    if data.get("gpl3_aagl_code_copied") is not False:
        errors.append("hoyoverse-aagl: gpl3_aagl_code_copied must be false")
    if data.get("copyrighted_assets_committed") is not False:
        errors.append("hoyoverse-aagl: copyrighted_assets_committed must be false")
    if tuple(data.get("launcher_profiles") or ()) != EXPECTED_HOYOVERSE_PROFILES:
        errors.append("hoyoverse-aagl: launcher_profiles mismatch")
    m1 = data.get("mode1_synthetic")
    if not isinstance(m1, dict):
        errors.append("hoyoverse-aagl: missing mode1_synthetic")
    else:
        checks = m1.get("checks") or []
        names = tuple(c.get("name") for c in checks if isinstance(c, dict))
        if names != EXPECTED_HOYOVERSE_CHECKS:
            errors.append("hoyoverse-aagl: mode1_synthetic.checks mismatch")
        if m1.get("status") != "passed" or m1.get("passed") != 9 or m1.get("total") != 9:
            errors.append("hoyoverse-aagl: mode1_synthetic must report 9/9 passed")
        if m1.get("profiles_checked") != 6 or m1.get("pass_bps") != 10000:
            errors.append("hoyoverse-aagl: profiles_checked/pass_bps mismatch")
    m2 = data.get("mode2_external_blackbox")
    if not isinstance(m2, dict):
        errors.append("hoyoverse-aagl: missing mode2_external_blackbox")
    else:
        if m2.get("shader_cache_root") != "/agents/elysian/host/cache/":
            errors.append("hoyoverse-aagl: shader_cache_root must sit under /agents/elysian/host/cache/")
        if m2.get("zfs_prefix_root") != "agents/elysian/":
            errors.append("hoyoverse-aagl: zfs_prefix_root must be agents/elysian/")
        if m2.get("requires_case_insensitive_zfs") is not True:
            errors.append("hoyoverse-aagl: requires_case_insensitive_zfs must be true")
    hw = data.get("physical_hardware")
    if not isinstance(hw, dict):
        errors.append("hoyoverse-aagl: missing physical_hardware")
    else:
        for key in ("rtx_4090_10de_2684_hdr_vrr", "dualsense_hidraw_silicon"):
            entry = hw.get(key)
            if not isinstance(entry, dict) or entry.get("status") != "hardware_blocked":
                errors.append(f"hoyoverse-aagl: physical_hardware.{key} must be hardware_blocked")
    return errors


def validate_corpus_baseline(data: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    if data.get("schema_version") != 1:
        errors.append("cross-os-app-corpus: schema_version must be 1")
    if data.get("copyrighted_binaries_committed") is not False:
        errors.append("cross-os-app-corpus: copyrighted_binaries_committed must be false")
    if data.get("lgpl_or_gpl_source_copied") is not False:
        errors.append("cross-os-app-corpus: lgpl_or_gpl_source_copied must be false")
    m1 = data.get("mode1_ci_deterministic")
    if not isinstance(m1, dict):
        errors.append("cross-os-app-corpus: missing mode1_ci_deterministic")
    else:
        for key in ("linux_elf64", "windows_pe64", "macos_macho"):
            if not isinstance(m1.get(key), dict) or not m1[key]:
                errors.append(f"cross-os-app-corpus: missing mode1_ci_deterministic.{key}")
    m2 = data.get("mode2_external_release_runner")
    if not isinstance(m2, dict):
        errors.append("cross-os-app-corpus: missing mode2_external_release_runner")
    else:
        if m2.get("default_opt_in") is not False:
            errors.append("cross-os-app-corpus: default_opt_in must be false")
        if "DAB-638" not in str(m2.get("gpu_silicon_validation", "")):
            errors.append("cross-os-app-corpus: gpu_silicon_validation must reference DAB-638")
    return errors


def validate_ux_perf_baseline(data: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    if data.get("schema") != "elysian-cross-os-ux-perf-baseline/v1":
        errors.append("cross-os-ux-perf: unexpected schema")
    cache_root = data.get("cache_root")
    if not isinstance(cache_root, str) or not _has_prefix_boundary(
        cache_root, "/agents/elysian/host/cache"
    ):
        errors.append("cross-os-ux-perf: cache_root must sit under /agents/elysian/host/cache")
    if data.get("network_enabled") is not False:
        errors.append("cross-os-ux-perf: network_enabled must be false")
    if data.get("read_only_cache") is not True:
        errors.append("cross-os-ux-perf: read_only_cache must be true")
    if data.get("in_tree_third_party_binaries") != 0:
        errors.append("cross-os-ux-perf: in_tree_third_party_binaries must be 0")
    if tuple(data.get("os_abis") or ()) != EXPECTED_CORPUS_OS_ABIS:
        errors.append("cross-os-ux-perf: os_abis mismatch")
    if tuple(data.get("tracked_metrics") or ()) != EXPECTED_UX_METRICS:
        errors.append("cross-os-ux-perf: tracked_metrics mismatch")
    entries = data.get("entries")
    if not isinstance(entries, list):
        errors.append("cross-os-ux-perf: entries must be a list")
    elif not entries and str(data.get("live_l1_l2_status", "")).lower() in {"pass", "passed"}:
        errors.append("cross-os-ux-perf: cannot claim passed live_l1_l2_status with empty entries")
    if "dab_638" not in str(data.get("silicon_gate_status", "")).lower():
        errors.append("cross-os-ux-perf: silicon_gate_status must reference dab_638")
    return errors


def validate_shadow_parity_baseline(data: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    if data.get("schema") != "shadow-dogfood-parity/v1":
        errors.append("autonomous-dogfood: unexpected shadow parity schema")
    if data.get("shadow_mode") is not True:
        errors.append("autonomous-dogfood: shadow_mode must be true")
    if data.get("outbound_writes_allowed") is not False:
        errors.append("autonomous-dogfood: outbound_writes_allowed must be false")
    if data.get("outbound_writes_executed") != 0:
        errors.append("autonomous-dogfood: outbound_writes_executed must be 0")
    req_days = data.get("required_live_clean_days")
    cur_days = data.get("consecutive_live_clean_days")
    if not isinstance(req_days, int) or req_days < 7:
        errors.append("autonomous-dogfood: required_live_clean_days must be >= 7")
    if data.get("live_seven_day_verified") is True and (
        not isinstance(cur_days, int) or cur_days < req_days
    ):
        errors.append("autonomous-dogfood: live_seven_day_verified=true requires enough clean days")
    scopes = data.get("scopes")
    if not isinstance(scopes, list) or not scopes:
        errors.append("autonomous-dogfood: scopes must be a non-empty list")
    else:
        for scope in scopes:
            if not isinstance(scope, dict):
                errors.append("autonomous-dogfood: scope entry must be an object")
                continue
            if scope.get("inbound_only") is not True or scope.get("shadow_mode") is not True:
                errors.append(
                    f"autonomous-dogfood: scope {scope.get('id')!r} must stay inbound_only shadow_mode"
                )
    return errors


def validate_suite_paths(root: Path, spec: SuiteSpec) -> list[str]:
    missing: list[str] = []
    for rel in (*spec.crates, *spec.baselines, *spec.helpers, *spec.cargo_manifests):
        if not (root / rel).exists():
            missing.append(rel)
    return missing


def build_suite_commands(spec: SuiteSpec, python_bin: str) -> list[list[str]]:
    cmds: list[list[str]] = []
    for helper in spec.helpers:
        if helper.endswith("run-win-gdk-oracle.py"):
            cmds.append([python_bin, "-W", "error", "-B", helper, "--self-test"])
        elif helper.endswith("verify-l1-dogfood.py"):
            cmds.append(
                [
                    python_bin,
                    "-W",
                    "error",
                    "-B",
                    helper,
                    "--baseline",
                    "tests/l1-dogfood-baseline.json",
                ]
            )
        elif helper.endswith(".py"):
            cmds.append([python_bin, "-W", "error", "-B", "-m", "unittest", "-v", helper])
    for manifest in spec.cargo_manifests:
        cmds.append(["cargo", "test", "--manifest-path", manifest])
    return cmds


def validate_suite(
    root: Path,
    spec: SuiteSpec,
    python_bin: str,
    timeout_secs: int,
    work_dir: str,
) -> dict[str, Any]:
    missing = validate_suite_paths(root, spec)
    errors: list[str] = [f"{spec.name}: missing path {p}" for p in missing]
    helper_runs: list[dict[str, Any]] = []

    if not missing:
        if spec.name == "win-gdk-compat":
            errors.extend(
                validate_win_gdk_baseline(_load_json_object(root / spec.baselines[0]))
            )
        elif spec.name == "hoyoverse-aagl":
            errors.extend(
                validate_hoyoverse_baseline(_load_json_object(root / spec.baselines[0]))
            )
        elif spec.name == "cross-os-app-corpus":
            errors.extend(validate_corpus_baseline(_load_json_object(root / spec.baselines[0])))
        elif spec.name == "cross-os-ux-perf":
            errors.extend(validate_ux_perf_baseline(_load_json_object(root / spec.baselines[0])))
        elif spec.name == "autonomous-dogfood":
            errors.extend(
                validate_shadow_parity_baseline(
                    _load_json_object(root / "tests/shadow-dogfood-parity.json")
                )
            )

        env = build_sanitized_env(work_dir)
        for cmd in build_suite_commands(spec, python_bin):
            if cmd[0] == "cargo":
                continue
            res = run_cmd_argv(cmd, cwd=root, timeout_secs=timeout_secs, env=env)
            helper_runs.append(res)
            if res["returncode"] != 0:
                errors.append(
                    f"{spec.name}: helper failed ({' '.join(cmd)}): rc={res['returncode']}"
                )

    return {
        "suite": spec.name,
        "milestone": spec.milestone,
        "tickets": list(spec.tickets),
        "mode1_offline": "pass" if not errors else "fail",
        "mode2_external": "skipped_absent",
        "live_l1_l2": spec.live_status,
        "silicon_hardware": spec.silicon_status,
        "errors": errors,
        "helper_runs": helper_runs,
    }


def make_plan(
    root: Path,
    specs: Sequence[SuiteSpec],
    work_dir: str,
    external_corpus_dir: str | None,
    python_bin: str,
) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    missing_total: list[str] = []
    for spec in specs:
        missing = validate_suite_paths(root, spec)
        missing_total.extend(f"{spec.name}: {m}" for m in missing)
        entries.append(
            {
                "suite": spec.name,
                "milestone": spec.milestone,
                "tickets": list(spec.tickets),
                "missing_paths": missing,
                "commands": build_suite_commands(spec, python_bin),
                "live_l1_l2": spec.live_status,
                "silicon_hardware": spec.silicon_status,
            }
        )
    return {
        "schema": SCHEMA,
        "action": "plan",
        "work_dir": work_dir,
        "external_corpus_dir": external_corpus_dir,
        "mode2_external": "configured" if external_corpus_dir else "skipped_absent",
        "missing_paths": missing_total,
        "suites": entries,
    }


def run_suites(
    root: Path,
    specs: Sequence[SuiteSpec],
    work_dir: str,
    timeout_secs: int,
    external_corpus_dir: str | None,
    dry_run: bool,
    strict: bool,
    python_bin: str,
) -> tuple[dict[str, Any], int]:
    cargo_bin = shutil.which("cargo")
    env = build_sanitized_env(work_dir)
    results: list[dict[str, Any]] = []
    any_failed = False
    any_skipped = False

    for spec in specs:
        missing = validate_suite_paths(root, spec)
        if missing:
            any_failed = True
            results.append(
                {
                    "suite": spec.name,
                    "status": "fail",
                    "reason": f"missing paths: {', '.join(missing)}",
                    "live_l1_l2": spec.live_status,
                    "silicon_hardware": spec.silicon_status,
                    "runs": [],
                }
            )
            continue

        cmds = build_suite_commands(spec, python_bin)
        if dry_run:
            results.append(
                {
                    "suite": spec.name,
                    "status": "dry_run",
                    "commands": cmds,
                    "mode2_external": "configured" if external_corpus_dir else "skipped_absent",
                    "live_l1_l2": spec.live_status,
                    "silicon_hardware": spec.silicon_status,
                    "runs": [],
                }
            )
            continue

        runs: list[dict[str, Any]] = []
        suite_failed = False
        suite_skipped = False
        for cmd in cmds:
            if cmd[0] == "cargo" and cargo_bin is None:
                suite_skipped = True
                any_skipped = True
                runs.append(
                    {
                        "argv": cmd,
                        "status": "skipped",
                        "reason": "cargo not found on PATH",
                    }
                )
                continue
            res = run_cmd_argv(cmd, cwd=root, timeout_secs=timeout_secs, env=env)
            runs.append(res)
            if res["returncode"] != 0:
                suite_failed = True

        if not external_corpus_dir:
            suite_skipped = True
            any_skipped = True

        if suite_failed:
            any_failed = True
            status = "fail"
        elif suite_skipped:
            status = "partial_skipped"
        else:
            status = "pass"

        results.append(
            {
                "suite": spec.name,
                "status": status,
                "mode2_external": "configured" if external_corpus_dir else "skipped_absent",
                "live_l1_l2": spec.live_status,
                "silicon_hardware": spec.silicon_status,
                "runs": runs,
            }
        )

    report = {
        "schema": SCHEMA,
        "action": "run",
        "dry_run": dry_run,
        "strict": strict,
        "work_dir": work_dir,
        "external_corpus_dir": external_corpus_dir,
        "suites": results,
    }
    if any_failed:
        return report, EXIT_FAIL
    if strict and any_skipped and not dry_run:
        return report, EXIT_INCOMPLETE
    return report, EXIT_PASS


def run_self_test(root: Path, python_bin: str) -> int:
    work_dir = DEFAULT_WORK_DIR
    reports = [
        validate_suite(root, spec, python_bin, 60, work_dir) for spec in SUITES
    ]
    bad = [r for r in reports if r["mode1_offline"] != "pass"]
    if bad:
        for item in bad:
            for err in item["errors"]:
                print(f"FAIL: {err}", file=sys.stderr)
        return EXIT_FAIL
    print(
        f"run-m59-dogfood-corpus: SELF_TEST_OK "
        f"(suites={len(reports)}/{len(SUITES)}, mode2=skipped_absent, live_l1_l2=PendingLive)"
    )
    return EXIT_PASS


def _emit(payload: Any, as_json: bool, text_lines: Sequence[str]) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for line in text_lines:
            print(line)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="List canonical M59.3 suites")
    p_list.add_argument("--json", action="store_true")

    p_plan = sub.add_parser("plan", help="Validate paths and emit argv command arrays")
    p_plan.add_argument("--root", type=Path, default=ROOT)
    p_plan.add_argument("--suite", action="append", dest="suites")
    p_plan.add_argument("--work-dir", default=DEFAULT_WORK_DIR)
    p_plan.add_argument("--external-corpus-dir")
    p_plan.add_argument("--json", action="store_true")

    p_val = sub.add_parser("validate", help="Run offline baseline and helper validations")
    p_val.add_argument("--root", type=Path, default=ROOT)
    p_val.add_argument("--suite", action="append", dest="suites")
    p_val.add_argument("--work-dir", default=DEFAULT_WORK_DIR)
    p_val.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECS)
    p_val.add_argument("--json", action="store_true")

    p_run = sub.add_parser("run", help="Run selected suites (argv-only, shell=False)")
    p_run.add_argument("--root", type=Path, default=ROOT)
    p_run.add_argument("--suite", action="append", dest="suites")
    p_run.add_argument("--work-dir", default=DEFAULT_WORK_DIR)
    p_run.add_argument("--external-corpus-dir")
    p_run.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECS)
    p_run.add_argument("--dry-run", action="store_true")
    p_run.add_argument("--strict", action="store_true")
    p_run.add_argument("--json", action="store_true")

    p_st = sub.add_parser("self-test", help="Run built-in offline verification")
    p_st.add_argument("--root", type=Path, default=ROOT)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    python_bin = sys.executable or "python3"

    try:
        if args.command == "list":
            payload = {
                "schema": SCHEMA,
                "suites": [
                    {
                        "name": s.name,
                        "milestone": s.milestone,
                        "tickets": list(s.tickets),
                        "live_l1_l2": s.live_status,
                        "silicon_hardware": s.silicon_status,
                        "description": s.description,
                    }
                    for s in SUITES
                ],
            }
            lines = [
                f"{s.name:22} {s.milestone:12} {s.live_status:11} {s.description}"
                for s in SUITES
            ]
            _emit(payload, args.json, lines)
            return EXIT_PASS

        if args.command == "self-test":
            return run_self_test(args.root, python_bin)

        work_dir = validate_confined_path(args.work_dir, "work-dir")
        ext_dir = (
            validate_confined_path(args.external_corpus_dir, "external-corpus-dir")
            if getattr(args, "external_corpus_dir", None)
            else None
        )
        specs = select_suites(args.suites)

        if args.command == "plan":
            plan = make_plan(args.root, specs, work_dir, ext_dir, python_bin)
            lines = [
                f"{entry['suite']:22} cmds={len(entry['commands'])} "
                f"missing={len(entry['missing_paths'])} live={entry['live_l1_l2']}"
                for entry in plan["suites"]
            ]
            _emit(plan, args.json, lines)
            return EXIT_FAIL if plan["missing_paths"] else EXIT_PASS

        timeout_secs = validate_timeout(args.timeout)

        if args.command == "validate":
            reports = [
                validate_suite(args.root, s, python_bin, timeout_secs, work_dir)
                for s in specs
            ]
            ok = all(r["mode1_offline"] == "pass" for r in reports)
            payload = {
                "schema": SCHEMA,
                "action": "validate",
                "passed": ok,
                "mode2_external": "skipped_absent",
                "suites": reports,
            }
            lines = [
                f"{r['mode1_offline'].upper():4} {r['suite']:22} "
                f"mode2={r['mode2_external']} live={r['live_l1_l2']} hw={r['silicon_hardware']}"
                for r in reports
            ]
            _emit(payload, args.json, lines)
            return EXIT_PASS if ok else EXIT_FAIL

        if args.command == "run":
            report, code = run_suites(
                args.root,
                specs,
                work_dir,
                timeout_secs,
                ext_dir,
                args.dry_run,
                args.strict,
                python_bin,
            )
            lines = [
                f"{r['status'].upper():15} {r['suite']:22} live={r['live_l1_l2']}"
                for r in report["suites"]
            ]
            _emit(report, args.json, lines)
            return code

        raise RunnerError(f"unknown command: {args.command}")
    except RunnerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INCOMPLETE


if __name__ == "__main__":
    raise SystemExit(main())
