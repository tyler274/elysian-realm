#!/usr/bin/env python3
"""Unified M62.4 nested virtualization, fault-lab, and cutover gate runner (DAB-3491).

Orchestrates existing M62.4 Python oracles and root-workspace Rust crates with
strict argv-only execution (shell=False), path/symlink confinement, bounded
timeouts, sanitized child environments, and honest status reporting (never
fabricating pass counts):

  1. elysian-nested-virt-oracle   L0->L1->L2 nested KVM oracle + crate proofs
  2. elysian-fault-lab            Nested L1/L2 fault-injection lab + baseline gate
  3. elysian-nested-overhead-bench  Zen 5 L0/L1/L2 nested-SVM overhead bench crate
  4. elysian-cutover-gate         Pre-cutover readiness gate + 3-device matrix
  5. elysian-cutover-preflight    Zero-mutation cutover preflight verifier

Subcommands:
  list       Print canonical suite inventory (JSON with --json).
  plan       Validate all suite paths and emit exact command arrays (no exec).
  self-test  Run offline pure-Python checks and baselines (zero Rust/QEMU exec).
  run        Execute selected suites (supports --dry-run to emit plan only).

Exit codes:
  0: all executed steps passed (and no skips under --strict)
  1: one or more executed steps failed
  2: invalid CLI input, confinement violation, or skipped step under --strict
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
import tempfile
import time
from typing import Any, Mapping, Sequence

SCHEMA = "elysian-m62-nested-virt/v1"
DEFAULT_WORK_DIR = "/agents/elysian/host/tmp/m62-nested-virt"
VM_DISK_PREFIX = "/agents/elysian/vms/"
DEFAULT_DISK_PATH = "/agents/elysian/vms/l1-fault-lab/root.qcow2"
DEFAULT_MAX_BUDGET = 32
DEFAULT_TIMEOUT_SECS = 900
MIN_TIMEOUT_SECS = 1
MAX_TIMEOUT_SECS = 7200
MAX_BUDGET = 1024
MAX_CAPTURE_BYTES = 8192

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_INCOMPLETE = 2

FORBIDDEN_PREFIXES = (
    "/etc/nixos",
    "/boot",
    "/efi",
    "/var/lib/sbctl",
    "/dev/sdd",
)

ALLOWED_SUITES = (
    "elysian-nested-virt-oracle",
    "elysian-fault-lab",
    "elysian-nested-overhead-bench",
    "elysian-cutover-gate",
    "elysian-cutover-preflight",
)

ALLOWED_VENDORS = ("amd", "intel", "auto")


class RunnerError(ValueError):
    """Raised on invalid CLI arguments, missing files, or confinement failures."""


@dataclass(frozen=True)
class CommandStep:
    """One argv-only command belonging to an M62.4 suite."""

    name: str
    argv: tuple[str, ...]
    env_extra: tuple[tuple[str, str], ...] = ()
    requires_cargo: bool = False
    requires_nightly: bool = False
    requires_kani: bool = False
    requires_live: bool = False
    offline: bool = False
    expected_rcs: tuple[int, ...] = (0,)
    skip_reason: str | None = None


@dataclass(frozen=True)
class SuiteSpec:
    """Static definition of an M62.4 suite."""

    id: str
    kind: str
    required_paths: tuple[str, ...]
    description: str


SUITE_SPECS: tuple[SuiteSpec, ...] = (
    SuiteSpec(
        id="elysian-nested-virt-oracle",
        kind="workspace-rust+python",
        required_paths=(
            "Cargo.toml",
            "nix/packages/elysian-oracles/elysian_nested_virt_oracle.py",
            "nix/packages/elysian-oracles/test_nested_virt_oracle.py",
            "crates/virt/elysian-nested-virt-oracle/Cargo.toml",
            "crates/virt/elysian-nested-virt-oracle/src/lib.rs",
        ),
        description="L0->L1->L2 nested KVM oracle, host probe, serial validator, and Rust matrix crate",
    ),
    SuiteSpec(
        id="elysian-fault-lab",
        kind="workspace-rust+python",
        required_paths=(
            "Cargo.toml",
            "scripts/run-nested-fault-lab.py",
            "scripts/test_run_nested_fault_lab.py",
            "tests/nested-fault-lab-baseline.json",
            "crates/virt/elysian-fault-lab/Cargo.toml",
            "crates/virt/elysian-fault-lab/src/lib.rs",
        ),
        description="Nested L1/L2 fault-injection lab runner, baseline validator, and Rust budget crate",
    ),
    SuiteSpec(
        id="elysian-nested-overhead-bench",
        kind="workspace-rust",
        required_paths=(
            "Cargo.toml",
            "crates/virt/elysian-nested-overhead-bench/Cargo.toml",
            "crates/virt/elysian-nested-overhead-bench/src/lib.rs",
        ),
        description="Zen 5 L0 vs L1 vs L2 nested-SVM overhead benchmark harness crate",
    ),
    SuiteSpec(
        id="elysian-cutover-gate",
        kind="workspace-rust",
        required_paths=(
            "Cargo.toml",
            "crates/os/elysian-cutover-gate/Cargo.toml",
            "crates/os/elysian-cutover-gate/src/lib.rs",
        ),
        description="Pre-cutover readiness gate, VFIO/USB denylist, and 3-device simulation matrix",
    ),
    SuiteSpec(
        id="elysian-cutover-preflight",
        kind="workspace-rust",
        required_paths=(
            "Cargo.toml",
            "crates/os/elysian-cutover-preflight/Cargo.toml",
            "crates/os/elysian-cutover-preflight/src/lib.rs",
        ),
        description="Zero-mutation 3-device cutover preflight verifier and AtomicCutoverLatch",
    ),
)

SUITE_BY_ID: dict[str, SuiteSpec] = {spec.id: spec for spec in SUITE_SPECS}


def _has_prefix_boundary(path_str: str, prefix: str) -> bool:
    return path_str == prefix or path_str.startswith(prefix + "/")


def _reject_bad_path(raw: str, label: str) -> None:
    if not raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise RunnerError(f"{label}: empty or control-character path")
    if ".." in raw.split("/"):
        raise RunnerError(f"{label}: path traversal rejected: {raw}")
    norm = os.path.normpath(raw)
    if norm.startswith("/"):
        for forbidden in FORBIDDEN_PREFIXES:
            if _has_prefix_boundary(norm, forbidden):
                raise RunnerError(f"{label}: forbidden prefix {forbidden}: {raw}")


def _check_no_symlink_ancestors(path: Path, label: str) -> None:
    if path.is_symlink():
        raise RunnerError(f"{label}: symlink rejected: {path}")
    cur = path
    while True:
        if cur.exists() or cur.is_symlink():
            if cur.is_symlink():
                raise RunnerError(f"{label}: symlink ancestor rejected: {cur}")
            break
        parent = cur.parent
        if parent == cur:
            break
        cur = parent


def validate_repo_root(repo_root: Path) -> Path:
    _reject_bad_path(str(repo_root), "repo_root")
    if repo_root.is_symlink():
        raise RunnerError(f"repo_root: symlink rejected: {repo_root}")
    resolved = repo_root.resolve(strict=True)
    if not resolved.is_dir():
        raise RunnerError(f"repo_root: not a directory: {resolved}")
    return resolved


def validate_work_dir(raw: str) -> Path:
    _reject_bad_path(raw, "work_dir")
    p = Path(raw)
    if not p.is_absolute():
        p = Path.cwd() / p
    _check_no_symlink_ancestors(p, "work_dir")
    norm = os.path.normpath(str(p))
    for forbidden in FORBIDDEN_PREFIXES:
        if _has_prefix_boundary(norm, forbidden):
            raise RunnerError(f"work_dir: forbidden prefix {forbidden}: {norm}")
    return Path(norm)


def validate_output_path(raw: str) -> Path:
    _reject_bad_path(raw, "out")
    p = Path(raw)
    if not p.is_absolute():
        p = Path.cwd() / p
    _check_no_symlink_ancestors(p, "out")
    norm = os.path.normpath(str(p))
    for forbidden in FORBIDDEN_PREFIXES:
        if _has_prefix_boundary(norm, forbidden):
            raise RunnerError(f"out: forbidden prefix {forbidden}: {norm}")
    return Path(norm)


def validate_vm_disk_path(raw: str) -> str:
    if not raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise RunnerError("disk: empty or control-character path")
    if not raw.startswith(VM_DISK_PREFIX):
        raise RunnerError(f"disk: path must start with {VM_DISK_PREFIX}: {raw!r}")
    rel = raw[len(VM_DISK_PREFIX) :]
    if not rel or rel.endswith("/"):
        raise RunnerError(f"disk: invalid disk path: {raw!r}")
    for seg in rel.split("/"):
        if not seg or seg in (".", ".."):
            raise RunnerError(f"disk: traversal or empty segment rejected: {raw!r}")
    _check_no_symlink_ancestors(Path(raw), "disk")
    return raw


def validate_executable_override(raw: str, label: str) -> str:
    _reject_bad_path(raw, label)
    p = Path(raw)
    if p.is_symlink():
        raise RunnerError(f"{label}: symlink executable rejected: {raw}")
    if not p.is_file() or not os.access(p, os.X_OK):
        raise RunnerError(f"{label}: executable not found or not executable: {raw}")
    return str(p.resolve(strict=True))


def validate_existing_file(raw: str, label: str) -> str:
    _reject_bad_path(raw, label)
    p = Path(raw)
    if not p.is_absolute():
        raise RunnerError(f"{label}: path must be absolute: {raw!r}")
    if p.is_symlink():
        raise RunnerError(f"{label}: symlink rejected: {raw}")
    _check_no_symlink_ancestors(p, label)
    if not p.is_file():
        raise RunnerError(f"{label}: file not found: {raw}")
    return str(p.resolve(strict=True))


def validate_selected_suites(selected: Sequence[str] | None) -> list[str]:
    if not selected:
        return list(ALLOWED_SUITES)
    out: list[str] = []
    seen: set[str] = set()
    for name in selected:
        if name not in SUITE_BY_ID:
            raise RunnerError(
                f"unknown suite {name!r}; expected one of: {', '.join(ALLOWED_SUITES)}"
            )
        if name not in seen:
            seen.add(name)
            out.append(name)
    return out


def validate_suite_paths(repo_root: Path, suite_ids: Sequence[str]) -> list[str]:
    errors: list[str] = []
    for sid in suite_ids:
        spec = SUITE_BY_ID[sid]
        for rel in spec.required_paths:
            full = repo_root / rel
            if full.is_symlink():
                errors.append(f"{sid}: required path is a symlink: {rel}")
            elif not full.is_file():
                errors.append(f"{sid}: missing required path: {rel}")
    return errors


def _workspace_rust_steps(
    prefix: str,
    package: str,
    root_manifest: str,
    cargo_bin: str,
    with_formal: bool,
) -> list[CommandStep]:
    steps = [
        CommandStep(
            name=f"{prefix}-crate-test",
            argv=(
                cargo_bin,
                "test",
                "--locked",
                "--manifest-path",
                root_manifest,
                "-p",
                package,
            ),
            requires_cargo=True,
        ),
    ]
    if with_formal:
        steps.extend(
            [
                CommandStep(
                    name=f"{prefix}-miri",
                    argv=(
                        cargo_bin,
                        "+nightly",
                        "miri",
                        "test",
                        "--locked",
                        "--manifest-path",
                        root_manifest,
                        "-p",
                        package,
                        "--lib",
                    ),
                    env_extra=(
                        ("MIRIFLAGS", "-Zmiri-tree-borrows -Zmiri-strict-provenance"),
                    ),
                    requires_cargo=True,
                    requires_nightly=True,
                ),
                CommandStep(
                    name=f"{prefix}-loom",
                    argv=(
                        cargo_bin,
                        "test",
                        "--locked",
                        "--release",
                        "--manifest-path",
                        root_manifest,
                        "-p",
                        package,
                        "--lib",
                    ),
                    env_extra=(
                        ("RUSTFLAGS", "--cfg loom"),
                        ("LOOM_MAX_PREEMPTIONS", "2"),
                    ),
                    requires_cargo=True,
                ),
                CommandStep(
                    name=f"{prefix}-kani",
                    argv=(
                        cargo_bin,
                        "+nightly",
                        "kani",
                        "--manifest-path",
                        root_manifest,
                        "-p",
                        package,
                        "--solver",
                        "cadical",
                        "--output-format=terse",
                    ),
                    requires_cargo=True,
                    requires_kani=True,
                ),
            ]
        )
    return steps


def build_suite_steps(
    suite_id: str,
    repo_root: Path,
    work_dir: Path,
    *,
    python_bin: str = sys.executable,
    cargo_bin: str = "cargo",
    disk_path: str = DEFAULT_DISK_PATH,
    max_budget: int = DEFAULT_MAX_BUDGET,
    l1_kernel: str | None = None,
    l1_initrd: str | None = None,
    serial_log: str | None = None,
    vendor: str = "amd",
    allow_tcg: bool = False,
    with_formal: bool = False,
) -> list[CommandStep]:
    """Build exact argv-only command steps for one M62.4 suite."""
    root_manifest = str(repo_root / "Cargo.toml")

    if suite_id == "elysian-nested-virt-oracle":
        oracle_dir = str(repo_root / "nix/packages/elysian-oracles")
        oracle = str(repo_root / "nix/packages/elysian-oracles/elysian_nested_virt_oracle.py")
        plan_out = str(work_dir / "nvirt-plan.json")
        probe_out = str(work_dir / "nvirt-probe.json")
        run_out = str(work_dir / "nvirt-run.json")
        steps = [
            CommandStep(
                name="nvirt-oracle-plan",
                argv=(python_bin, "-W", "error", "-B", oracle, "plan", "--out", plan_out),
                offline=True,
            ),
            CommandStep(
                name="nvirt-oracle-probe-host",
                argv=(python_bin, "-W", "error", "-B", oracle, "probe-host", "--out", probe_out),
                offline=True,
                # probe-host exits 2 when L0 host lacks /dev/kvm, QEMU, or nested=1.
                expected_rcs=(0, 2),
            ),
            CommandStep(
                name="nvirt-oracle-unittest",
                argv=(
                    python_bin,
                    "-W",
                    "error",
                    "-B",
                    "-m",
                    "unittest",
                    "discover",
                    "-s",
                    oracle_dir,
                    "-p",
                    "test_nested_virt_oracle.py",
                ),
                offline=True,
            ),
        ]
        if serial_log is not None:
            steps.append(
                CommandStep(
                    name="nvirt-oracle-validate-serial",
                    argv=(
                        python_bin,
                        "-W",
                        "error",
                        "-B",
                        oracle,
                        "run",
                        "--serial-log",
                        serial_log,
                        "--out",
                        run_out,
                    ),
                    offline=True,
                    # Oracle returns 2 when host probe or L2 stage is honestly skipped.
                    expected_rcs=(0, 2),
                )
            )
        elif l1_kernel is not None and l1_initrd is not None:
            argv = [
                python_bin,
                "-W",
                "error",
                "-B",
                oracle,
                "run",
                "--l1-kernel",
                l1_kernel,
                "--l1-initrd",
                l1_initrd,
                "--vendor",
                vendor,
                "--out",
                run_out,
            ]
            if allow_tcg:
                argv.append("--allow-tcg")
            steps.append(
                CommandStep(
                    name="nvirt-oracle-live-l2",
                    argv=tuple(argv),
                    requires_live=True,
                    expected_rcs=(0, 2),
                )
            )
        else:
            steps.append(
                CommandStep(
                    name="nvirt-oracle-live-l2",
                    argv=(python_bin, "-W", "error", "-B", oracle, "run", "--out", run_out),
                    requires_live=True,
                    expected_rcs=(0, 2),
                    skip_reason="skipped:no-l1-guest-image",
                )
            )
        steps.extend(
            _workspace_rust_steps(
                "nvirt",
                "elysian-nested-virt-oracle",
                root_manifest,
                cargo_bin,
                with_formal,
            )
        )
        return steps

    if suite_id == "elysian-fault-lab":
        scripts_dir = str(repo_root / "scripts")
        lab = str(repo_root / "scripts/run-nested-fault-lab.py")
        baseline = str(repo_root / "tests/nested-fault-lab-baseline.json")
        steps = [
            CommandStep(
                name="fault-lab-baseline",
                argv=(python_bin, "-W", "error", "-B", lab, "--check-baseline", baseline),
                offline=True,
            ),
            CommandStep(
                name="fault-lab-probe",
                argv=(python_bin, "-W", "error", "-B", lab, "--mode", "probe"),
                offline=True,
            ),
            CommandStep(
                name="fault-lab-plan",
                argv=(
                    python_bin,
                    "-W",
                    "error",
                    "-B",
                    lab,
                    "--mode",
                    "plan",
                    "--disk",
                    disk_path,
                    "--max-budget",
                    str(max_budget),
                ),
                offline=True,
            ),
            CommandStep(
                name="fault-lab-unittest",
                argv=(
                    python_bin,
                    "-W",
                    "error",
                    "-B",
                    "-m",
                    "unittest",
                    "discover",
                    "-s",
                    scripts_dir,
                    "-p",
                    "test_run_nested_fault_lab.py",
                ),
                offline=True,
            ),
        ]
        steps.extend(
            _workspace_rust_steps(
                "fault-lab",
                "elysian-fault-lab",
                root_manifest,
                cargo_bin,
                with_formal,
            )
        )
        return steps

    if suite_id == "elysian-nested-overhead-bench":
        return _workspace_rust_steps(
            "nested-overhead",
            "elysian-nested-overhead-bench",
            root_manifest,
            cargo_bin,
            with_formal,
        )

    if suite_id == "elysian-cutover-gate":
        return _workspace_rust_steps(
            "cutover-gate",
            "elysian-cutover-gate",
            root_manifest,
            cargo_bin,
            with_formal,
        )

    if suite_id == "elysian-cutover-preflight":
        return _workspace_rust_steps(
            "cutover-preflight",
            "elysian-cutover-preflight",
            root_manifest,
            cargo_bin,
            with_formal,
        )

    raise RunnerError(f"unknown suite {suite_id!r}")


def _tail_text(raw: str | bytes | None) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        return raw[-MAX_CAPTURE_BYTES:].decode("utf-8", errors="replace")
    return raw[-MAX_CAPTURE_BYTES:]


def build_child_env(work_dir: Path, extra: Sequence[tuple[str, str]] = ()) -> dict[str, str]:
    tmp_dir = work_dir / "tmp"
    target_dir = work_dir / "target"
    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LC_ALL": "C",
        "LANG": "C",
        "TMPDIR": str(tmp_dir),
        "CARGO_TARGET_DIR": str(target_dir),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    home = os.environ.get("HOME")
    if home:
        env["HOME"] = home
    for key in ("CARGO_HOME", "RUSTUP_HOME"):
        val = os.environ.get(key)
        if val:
            env[key] = val
    for k, v in extra:
        env[k] = v
    return env


def _write_json_atomic(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".m62-nvirt-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _run_step(
    step: CommandStep,
    repo_root: Path,
    work_dir: Path,
    timeout_secs: int,
) -> dict[str, Any]:
    env = build_child_env(work_dir, step.env_extra)
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            list(step.argv),
            cwd=str(repo_root),
            env=env,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_secs,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return {
            "name": step.name,
            "argv": list(step.argv),
            "status": "fail",
            "reason": "timeout",
            "returncode": None,
            "elapsed_ms": elapsed_ms,
            "stdout_tail": _tail_text(exc.stdout),
            "stderr_tail": _tail_text(exc.stderr),
        }
    except OSError as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return {
            "name": step.name,
            "argv": list(step.argv),
            "status": "fail",
            "reason": f"exec_error:{exc.errno}",
            "returncode": None,
            "elapsed_ms": elapsed_ms,
            "stdout_tail": "",
            "stderr_tail": _tail_text(str(exc)),
        }
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    ok = proc.returncode in step.expected_rcs
    return {
        "name": step.name,
        "argv": list(step.argv),
        "status": "pass" if ok else "fail",
        "reason": None if ok else f"exit_{proc.returncode}",
        "returncode": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "stdout_tail": _tail_text(proc.stdout),
        "stderr_tail": _tail_text(proc.stderr),
    }


def _aggregate_suite_status(step_results: Sequence[dict[str, Any]]) -> str:
    statuses = [s["status"] for s in step_results]
    if any(st == "fail" for st in statuses):
        return "fail"
    if statuses and all(st == "pass" for st in statuses):
        return "pass"
    if statuses and all(st == "planned" for st in statuses):
        return "planned"
    if any(st.startswith("skipped:") for st in statuses):
        return next(st for st in statuses if st.startswith("skipped:"))
    return "planned"


def execute_mode(
    mode: str,
    repo_root: Path,
    work_dir: Path,
    suite_ids: Sequence[str],
    *,
    cargo_bin: str = "cargo",
    disk_path: str = DEFAULT_DISK_PATH,
    max_budget: int = DEFAULT_MAX_BUDGET,
    l1_kernel: str | None = None,
    l1_initrd: str | None = None,
    serial_log: str | None = None,
    vendor: str = "amd",
    allow_tcg: bool = False,
    with_formal: bool = False,
    timeout_secs: int = DEFAULT_TIMEOUT_SECS,
    strict: bool = False,
) -> tuple[dict[str, Any], int]:
    """Plan, self-test, or execute selected M62.4 suites."""
    path_errors = validate_suite_paths(repo_root, suite_ids)
    if path_errors:
        raise RunnerError("; ".join(path_errors))

    if mode in ("self-test", "run"):
        (work_dir / "tmp").mkdir(parents=True, exist_ok=True)
        (work_dir / "target").mkdir(parents=True, exist_ok=True)

    cargo_available = cargo_bin if os.path.isabs(cargo_bin) else shutil.which(cargo_bin)
    suites_report: list[dict[str, Any]] = []
    for sid in suite_ids:
        steps = build_suite_steps(
            sid,
            repo_root,
            work_dir,
            cargo_bin=cargo_bin,
            disk_path=disk_path,
            max_budget=max_budget,
            l1_kernel=l1_kernel,
            l1_initrd=l1_initrd,
            serial_log=serial_log,
            vendor=vendor,
            allow_tcg=allow_tcg,
            with_formal=with_formal,
        )
        step_results: list[dict[str, Any]] = []
        for step in steps:
            if mode == "plan":
                step_results.append(
                    {
                        "name": step.name,
                        "argv": list(step.argv),
                        "env_extra": dict(step.env_extra),
                        "offline": step.offline,
                        "requires_cargo": step.requires_cargo,
                        "requires_live": step.requires_live,
                        "status": "planned",
                        "reason": None,
                        "returncode": None,
                        "elapsed_ms": 0,
                    }
                )
            elif mode == "self-test":
                if step.offline:
                    step_results.append(_run_step(step, repo_root, work_dir, timeout_secs))
                else:
                    status = (
                        step.skip_reason
                        if step.skip_reason
                        else (
                            "skipped:requires-live-l1-image"
                            if step.requires_live
                            else "skipped:requires-cargo-toolchain"
                        )
                    )
                    step_results.append(
                        {
                            "name": step.name,
                            "argv": list(step.argv),
                            "status": status,
                            "reason": "offline self-test mode skips Rust/live steps",
                            "returncode": None,
                            "elapsed_ms": 0,
                        }
                    )
            else:
                if step.skip_reason is not None:
                    step_results.append(
                        {
                            "name": step.name,
                            "argv": list(step.argv),
                            "status": step.skip_reason,
                            "reason": "pass --l1-kernel and --l1-initrd or --serial-log",
                            "returncode": None,
                            "elapsed_ms": 0,
                        }
                    )
                elif step.requires_cargo and not cargo_available:
                    step_results.append(
                        {
                            "name": step.name,
                            "argv": list(step.argv),
                            "status": "skipped:requires-cargo-toolchain",
                            "reason": f"cargo binary not found: {cargo_bin}",
                            "returncode": None,
                            "elapsed_ms": 0,
                        }
                    )
                else:
                    step_results.append(_run_step(step, repo_root, work_dir, timeout_secs))
        suites_report.append(
            {
                "id": sid,
                "kind": SUITE_BY_ID[sid].kind,
                "status": _aggregate_suite_status(step_results),
                "steps": step_results,
            }
        )

    all_steps = [st for suite in suites_report for st in suite["steps"]]
    counts = {
        "suites_total": len(suites_report),
        "suites_passed": sum(1 for s in suites_report if s["status"] == "pass"),
        "suites_failed": sum(1 for s in suites_report if s["status"] == "fail"),
        "suites_skipped": sum(1 for s in suites_report if s["status"].startswith("skipped:")),
        "suites_planned": sum(1 for s in suites_report if s["status"] == "planned"),
        "steps_total": len(all_steps),
        "steps_passed": sum(1 for st in all_steps if st["status"] == "pass"),
        "steps_failed": sum(1 for st in all_steps if st["status"] == "fail"),
        "steps_skipped": sum(1 for st in all_steps if st["status"].startswith("skipped:")),
    }

    report: dict[str, Any] = {
        "schema": SCHEMA,
        "mode": mode,
        "repo_root": str(repo_root),
        "work_dir": str(work_dir),
        "disk_path": disk_path,
        "max_budget": max_budget,
        "vendor": vendor,
        "with_formal": with_formal,
        "counts": counts,
        "suites": suites_report,
    }

    if counts["steps_failed"] > 0:
        return report, EXIT_FAIL
    if strict and counts["steps_skipped"] > 0:
        return report, EXIT_INCOMPLETE
    return report, EXIT_PASS


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "mode",
        choices=("list", "plan", "self-test", "run"),
        help="Execution mode.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=_default_repo_root(),
        help="Path to elysian-realm checkout (default: parent of scripts/).",
    )
    parser.add_argument(
        "--work-dir",
        default=DEFAULT_WORK_DIR,
        help=f"Scratch/artifact directory (default: {DEFAULT_WORK_DIR}).",
    )
    parser.add_argument(
        "--suite",
        action="append",
        dest="suites",
        help="Restrict to named M62.4 suite (repeatable).",
    )
    parser.add_argument(
        "--cargo-bin",
        default="cargo",
        help="Cargo binary name or absolute path (default: cargo).",
    )
    parser.add_argument(
        "--disk",
        default=DEFAULT_DISK_PATH,
        help=f"VM disk path strictly under {VM_DISK_PREFIX} (default: {DEFAULT_DISK_PATH}).",
    )
    parser.add_argument(
        "--max-budget",
        type=int,
        default=DEFAULT_MAX_BUDGET,
        help=f"Fault-lab max budget (1..={MAX_BUDGET}, default: {DEFAULT_MAX_BUDGET}).",
    )
    parser.add_argument(
        "--l1-kernel",
        default=None,
        help="Optional absolute path to L1 guest kernel for live nested-virt run.",
    )
    parser.add_argument(
        "--l1-initrd",
        default=None,
        help="Optional absolute path to L1 guest initrd for live nested-virt run.",
    )
    parser.add_argument(
        "--serial-log",
        default=None,
        help="Optional absolute path to captured L1/L2 serial log for offline oracle scoring.",
    )
    parser.add_argument(
        "--vendor",
        choices=ALLOWED_VENDORS,
        default="amd",
        help="Target CPU virtualization vendor for live oracle run (default: amd).",
    )
    parser.add_argument(
        "--allow-tcg",
        action="store_true",
        help="Pass --allow-tcg when launching the nested-virt oracle.",
    )
    parser.add_argument(
        "--with-formal",
        action="store_true",
        help="Include Miri, Loom, and Kani formal steps in plan/run.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate inputs and emit planned command arrays without executing commands.",
    )
    parser.add_argument(
        "--timeout-secs",
        type=int,
        default=DEFAULT_TIMEOUT_SECS,
        help=f"Per-command timeout in seconds ({MIN_TIMEOUT_SECS}..={MAX_TIMEOUT_SECS}).",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Optional path to atomically write JSON report.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON report to stdout.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit 2 when any selected step is skipped.",
    )
    args = parser.parse_args(argv)

    try:
        if not (MIN_TIMEOUT_SECS <= args.timeout_secs <= MAX_TIMEOUT_SECS):
            raise RunnerError(
                f"timeout_secs must be in {MIN_TIMEOUT_SECS}..={MAX_TIMEOUT_SECS}, got {args.timeout_secs}"
            )
        if not (1 <= args.max_budget <= MAX_BUDGET):
            raise RunnerError(
                f"max_budget must be in 1..={MAX_BUDGET}, got {args.max_budget}"
            )
        repo_root = validate_repo_root(args.repo_root)
        suite_ids = validate_selected_suites(args.suites)
        if args.mode == "list":
            payload: dict[str, Any] = {
                "schema": SCHEMA,
                "mode": "list",
                "suites": [
                    {
                        "id": SUITE_BY_ID[sid].id,
                        "kind": SUITE_BY_ID[sid].kind,
                        "required_paths": list(SUITE_BY_ID[sid].required_paths),
                        "description": SUITE_BY_ID[sid].description,
                    }
                    for sid in suite_ids
                ],
            }
            if args.out is not None:
                _write_json_atomic(validate_output_path(args.out), payload)
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                for entry in payload["suites"]:
                    print(f"{entry['id']} ({entry['kind']}): {entry['description']}")
            return EXIT_PASS

        if bool(args.l1_kernel) != bool(args.l1_initrd):
            raise RunnerError("--l1-kernel and --l1-initrd must be provided together")
        if args.serial_log and args.l1_kernel:
            raise RunnerError("--serial-log cannot be combined with --l1-kernel/--l1-initrd")

        work_dir = validate_work_dir(args.work_dir)
        out_path = validate_output_path(args.out) if args.out is not None else None
        disk_path = validate_vm_disk_path(args.disk)
        cargo_bin = args.cargo_bin
        if os.sep in cargo_bin or (os.altsep and os.altsep in cargo_bin):
            cargo_bin = validate_executable_override(cargo_bin, "cargo_bin")
        l1_kernel = (
            validate_existing_file(args.l1_kernel, "l1_kernel")
            if args.l1_kernel is not None
            else None
        )
        l1_initrd = (
            validate_existing_file(args.l1_initrd, "l1_initrd")
            if args.l1_initrd is not None
            else None
        )
        serial_log = (
            validate_existing_file(args.serial_log, "serial_log")
            if args.serial_log is not None
            else None
        )

        effective_mode = "plan" if args.dry_run else args.mode
        report, rc = execute_mode(
            effective_mode,
            repo_root,
            work_dir,
            suite_ids,
            cargo_bin=cargo_bin,
            disk_path=disk_path,
            max_budget=args.max_budget,
            l1_kernel=l1_kernel,
            l1_initrd=l1_initrd,
            serial_log=serial_log,
            vendor=args.vendor,
            allow_tcg=args.allow_tcg,
            with_formal=args.with_formal,
            timeout_secs=args.timeout_secs,
            strict=args.strict,
        )
        if args.dry_run:
            report["dry_run"] = True
        if out_path is not None:
            _write_json_atomic(out_path, report)
    except RunnerError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_INCOMPLETE

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        c = report["counts"]
        print(
            f"m62-nested-virt ({effective_mode}): suites={c['suites_total']} "
            f"pass={c['suites_passed']} fail={c['suites_failed']} "
            f"skipped={c['suites_skipped']} planned={c['suites_planned']} "
            f"steps_pass={c['steps_passed']} steps_fail={c['steps_failed']} "
            f"steps_skipped={c['steps_skipped']}"
        )
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
