#!/usr/bin/env python3
"""Unified M62.1 Live-L1 conformance runner for elysian-realm (DAB-3488).

Covers all five M62.1 conformance suites with strict argv-only execution
(shell=False), path/symlink confinement, bounded timeouts, sanitized child
environments, and honest status reporting (never fabricating pass counts):

  1. elysian-uutils-conformance  Standalone Rust CLI + differential compat suite
  2. elysian-relibc-verify       Standalone Rust relibc ld_so/mem/TLS verifier
  3. elysian-libc-oracle         Multi-libc 4x6 differential harness + tests
  4. elygit-tap-harness          Workspace TAP harness + monotonic ratchet
  5. elysian-dev-qa              Workspace declarative dev-QA probe suite

Subcommands:
  list       Print canonical suite inventory (JSON with --json).
  plan       Validate all suite paths and emit exact command arrays (no exec).
  self-test  Run offline pure-Python self-tests and ratchets (zero Rust build).
  run        Execute all selected suites inside a live L1 VM (or host with cargo).

Exit codes:
  0: all executed suites passed (and no skips under --strict)
  1: one or more suites failed
  2: invalid CLI input, confinement violation, or skipped suite under --strict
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

SCHEMA = "elysian-m62-conformance/v1"
DEFAULT_WORK_DIR = "/agents/elysian/host/tmp/m62-conformance"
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
    "/dev/sdd",
)

ALLOWED_SUITES = (
    "elysian-uutils-conformance",
    "elysian-relibc-verify",
    "elysian-libc-oracle",
    "elygit-tap-harness",
    "elysian-dev-qa",
)


class ConformanceError(ValueError):
    """Raised on invalid CLI arguments, missing files, or confinement failures."""


@dataclass(frozen=True)
class CommandStep:
    """One argv-only command belonging to an M62.1 suite."""

    name: str
    argv: tuple[str, ...]
    env_extra: tuple[tuple[str, str], ...] = ()
    requires_cargo: bool = False
    requires_nightly: bool = False
    requires_kani: bool = False
    requires_elygit: bool = False
    offline: bool = False
    expected_rcs: tuple[int, ...] = (0,)


@dataclass(frozen=True)
class SuiteSpec:
    """Static definition of an M62.1 conformance suite."""

    id: str
    kind: str
    required_paths: tuple[str, ...]
    description: str


SUITE_SPECS: tuple[SuiteSpec, ...] = (
    SuiteSpec(
        id="elysian-uutils-conformance",
        kind="standalone-rust+python",
        required_paths=(
            "crates/os/elysian-uutils-conformance/Cargo.toml",
            "crates/os/elysian-uutils-conformance/src/main.rs",
            "scripts/run-uutils-compat-suite.py",
        ),
        description="Tiered uutils coreutils policy validator, CLI self-test, and differential GNU parity suite",
    ),
    SuiteSpec(
        id="elysian-relibc-verify",
        kind="standalone-rust",
        required_paths=(
            "crates/os/elysian-relibc-verify/Cargo.toml",
            "crates/os/elysian-relibc-verify/src/lib.rs",
        ),
        description="Pure-safe relibc ld_so, string/memory, ring-buffer, and TLS once-init verifier",
    ),
    SuiteSpec(
        id="elysian-libc-oracle",
        kind="python",
        required_paths=(
            "nix/packages/elysian-oracles/elysian_libc_oracle.py",
            "nix/packages/elysian-oracles/test_libc_oracle.py",
        ),
        description="Multi-libc 4x6 differential harness (glibc, musl, eyra, elysian-relibc)",
    ),
    SuiteSpec(
        id="elygit-tap-harness",
        kind="workspace-rust+python",
        required_paths=(
            "Cargo.toml",
            "crates/build/elygit-tap-harness/Cargo.toml",
            "crates/xtask/src/batch3.rs",
            "formal/elygit-tap-ratchet.json",
        ),
        description="Zero-C TAP 13/14 parser, upstream Git catalog ratchet, and cutover gate",
    ),
    SuiteSpec(
        id="elysian-dev-qa",
        kind="workspace-rust",
        required_paths=(
            "Cargo.toml",
            "crates/os/elysian-dev-qa/Cargo.toml",
            "crates/os/elysian-dev-qa/src/lib.rs",
        ),
        description="Declarative user/developer QA probe suite, metrics scorer, and Mode 2 runner",
    ),
)

SUITE_BY_ID: dict[str, SuiteSpec] = {spec.id: spec for spec in SUITE_SPECS}


def _has_prefix_boundary(path_str: str, prefix: str) -> bool:
    return path_str == prefix or path_str.startswith(prefix + "/")


def _reject_bad_path(raw: str, label: str) -> None:
    if not raw or "\x00" in raw:
        raise ConformanceError(f"{label}: empty or NUL-containing path")
    parts = raw.split("/")
    if ".." in parts:
        raise ConformanceError(f"{label}: path traversal rejected: {raw}")
    norm = os.path.normpath(raw)
    if norm.startswith("/"):
        for forbidden in FORBIDDEN_PREFIXES:
            if _has_prefix_boundary(norm, forbidden):
                raise ConformanceError(f"{label}: forbidden prefix {forbidden}: {raw}")


def _check_no_symlink_ancestors(path: Path, label: str) -> None:
    if path.is_symlink():
        raise ConformanceError(f"{label}: symlink rejected: {path}")
    cur = path
    while True:
        if cur.exists() or cur.is_symlink():
            if cur.is_symlink():
                raise ConformanceError(f"{label}: symlink ancestor rejected: {cur}")
            break
        parent = cur.parent
        if parent == cur:
            break
        cur = parent


def validate_repo_root(repo_root: Path) -> Path:
    _reject_bad_path(str(repo_root), "repo_root")
    if repo_root.is_symlink():
        raise ConformanceError(f"repo_root: symlink rejected: {repo_root}")
    resolved = repo_root.resolve(strict=True)
    if not resolved.is_dir():
        raise ConformanceError(f"repo_root: not a directory: {resolved}")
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
            raise ConformanceError(f"work_dir: forbidden prefix {forbidden}: {norm}")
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
            raise ConformanceError(f"out: forbidden prefix {forbidden}: {norm}")
    return Path(norm)


def validate_executable_override(raw: str, label: str) -> str:
    _reject_bad_path(raw, label)
    p = Path(raw)
    if p.is_symlink():
        raise ConformanceError(f"{label}: symlink executable rejected: {raw}")
    if not p.is_file() or not os.access(p, os.X_OK):
        raise ConformanceError(f"{label}: executable not found or not executable: {raw}")
    return str(p.resolve(strict=True))


def validate_existing_file(raw: str, label: str) -> str:
    _reject_bad_path(raw, label)
    p = Path(raw)
    if p.is_symlink():
        raise ConformanceError(f"{label}: symlink rejected: {raw}")
    if not p.is_file():
        raise ConformanceError(f"{label}: file not found: {raw}")
    return str(p.resolve(strict=True))


def validate_selected_suites(selected: Sequence[str] | None) -> list[str]:
    if not selected:
        return list(ALLOWED_SUITES)
    out: list[str] = []
    seen: set[str] = set()
    for name in selected:
        if name not in SUITE_BY_ID:
            raise ConformanceError(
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


def build_suite_steps(
    suite_id: str,
    repo_root: Path,
    work_dir: Path,
    *,
    python_bin: str = sys.executable,
    cargo_bin: str = "cargo",
    elygit_bin: str | None = None,
    uutils_baseline: str | None = None,
    with_formal: bool = False,
) -> list[CommandStep]:
    """Build exact argv-only command steps for one M62.1 suite."""
    if suite_id == "elysian-uutils-conformance":
        manifest = str(repo_root / "crates/os/elysian-uutils-conformance/Cargo.toml")
        compat_script = str(repo_root / "scripts/run-uutils-compat-suite.py")
        steps = [
            CommandStep(
                name="uutils-compat-self-test",
                argv=(python_bin, "-W", "error", "-B", compat_script, "--self-test"),
                offline=True,
            ),
            CommandStep(
                name="uutils-crate-test",
                argv=(cargo_bin, "test", "--manifest-path", manifest),
                requires_cargo=True,
            ),
            CommandStep(
                name="uutils-cli-self-test",
                argv=(cargo_bin, "run", "--manifest-path", manifest, "--", "self-test"),
                requires_cargo=True,
            ),
        ]
        if uutils_baseline is not None:
            steps.append(
                CommandStep(
                    name="uutils-compat-baseline",
                    argv=(
                        python_bin,
                        "-W",
                        "error",
                        "-B",
                        compat_script,
                        "--baseline",
                        uutils_baseline,
                    ),
                    offline=False,
                )
            )
        if with_formal:
            steps.extend(
                [
                    CommandStep(
                        name="uutils-miri",
                        argv=(
                            cargo_bin,
                            "+nightly",
                            "miri",
                            "test",
                            "--manifest-path",
                            manifest,
                            "--lib",
                        ),
                        env_extra=(
                            ("MIRIFLAGS", "-Zmiri-tree-borrows -Zmiri-strict-provenance"),
                        ),
                        requires_cargo=True,
                        requires_nightly=True,
                    ),
                    CommandStep(
                        name="uutils-kani",
                        argv=(
                            cargo_bin,
                            "+nightly",
                            "kani",
                            "--manifest-path",
                            manifest,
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

    if suite_id == "elysian-relibc-verify":
        manifest = str(repo_root / "crates/os/elysian-relibc-verify/Cargo.toml")
        steps = [
            CommandStep(
                name="relibc-verify-test",
                argv=(
                    cargo_bin,
                    "test",
                    "--manifest-path",
                    manifest,
                    "--target",
                    "x86_64-unknown-linux-gnu",
                ),
                requires_cargo=True,
            ),
        ]
        if with_formal:
            steps.extend(
                [
                    CommandStep(
                        name="relibc-verify-miri",
                        argv=(
                            cargo_bin,
                            "+nightly",
                            "miri",
                            "test",
                            "--manifest-path",
                            manifest,
                            "--target",
                            "x86_64-unknown-linux-gnu",
                        ),
                        env_extra=(
                            ("MIRIFLAGS", "-Zmiri-tree-borrows -Zmiri-strict-provenance"),
                        ),
                        requires_cargo=True,
                        requires_nightly=True,
                    ),
                    CommandStep(
                        name="relibc-verify-loom",
                        argv=(
                            cargo_bin,
                            "test",
                            "--release",
                            "--manifest-path",
                            manifest,
                            "--target",
                            "x86_64-unknown-linux-gnu",
                        ),
                        env_extra=(
                            ("RUSTFLAGS", "--cfg loom"),
                            ("LOOM_MAX_PREEMPTIONS", "2"),
                        ),
                        requires_cargo=True,
                    ),
                    CommandStep(
                        name="relibc-verify-kani",
                        argv=(
                            cargo_bin,
                            "+nightly",
                            "kani",
                            "--manifest-path",
                            manifest,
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

    if suite_id == "elysian-libc-oracle":
        oracle = str(repo_root / "nix/packages/elysian-oracles/elysian_libc_oracle.py")
        plan_out = str(work_dir / "elysian-libc-oracle.json")
        oracle_dir = str(repo_root / "nix/packages/elysian-oracles")
        return [
            CommandStep(
                name="libc-oracle-self-test",
                argv=(python_bin, "-W", "error", "-B", oracle, "self-test"),
                offline=True,
            ),
            CommandStep(
                name="libc-oracle-plan",
                argv=(python_bin, "-W", "error", "-B", oracle, "plan", "--out", plan_out, "--quiet"),
                offline=True,
                # elysian-libc-oracle plan intentionally exits 2 (planned, no silent skips).
                expected_rcs=(2,),
            ),
            CommandStep(
                name="libc-oracle-unittest",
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
                    "test_libc_oracle.py",
                ),
                offline=True,
            ),
        ]

    if suite_id == "elygit-tap-harness":
        root_manifest = str(repo_root / "Cargo.toml")
        baseline = str(repo_root / "formal/elygit-tap-ratchet.json")
        steps = [
            CommandStep(
                name="elygit-tap-ratchet",
                argv=(
                    cargo_bin,
                    "run",
                    "--locked",
                    "--manifest-path",
                    root_manifest,
                    "-p",
                    "xtask",
                    "--",
                    "elygit-tap-ratchet",
                    "--baseline",
                    baseline,
                    "--json",
                ),
                requires_cargo=True,
            ),
            CommandStep(
                name="elygit-tap-crate-test",
                argv=(
                    cargo_bin,
                    "test",
                    "--locked",
                    "--manifest-path",
                    root_manifest,
                    "-p",
                    "elygit-tap-harness",
                ),
                requires_cargo=True,
            ),
        ]
        if elygit_bin is not None:
            observed = str(work_dir / "elygit-tap-observed.json")
            steps.append(
                CommandStep(
                    name="elygit-posix-suites",
                    argv=(
                        cargo_bin,
                        "run",
                        "--locked",
                        "--manifest-path",
                        root_manifest,
                        "-p",
                        "xtask",
                        "--",
                        "elygit-tap-ratchet",
                        "--baseline",
                        baseline,
                        "--run-posix-suites",
                        "--elygit",
                        elygit_bin,
                        "--write-observed",
                        observed,
                        "--json",
                    ),
                    requires_cargo=True,
                    requires_elygit=True,
                )
            )
        if with_formal:
            steps.extend(
                [
                    CommandStep(
                        name="elygit-tap-miri",
                        argv=(
                            cargo_bin,
                            "+nightly",
                            "miri",
                            "test",
                            "--locked",
                            "--manifest-path",
                            root_manifest,
                            "-p",
                            "elygit-tap-harness",
                            "--lib",
                        ),
                        env_extra=(
                            ("MIRIFLAGS", "-Zmiri-tree-borrows -Zmiri-strict-provenance"),
                        ),
                        requires_cargo=True,
                        requires_nightly=True,
                    ),
                    CommandStep(
                        name="elygit-tap-loom",
                        argv=(
                            cargo_bin,
                            "test",
                            "--locked",
                            "--release",
                            "--manifest-path",
                            root_manifest,
                            "-p",
                            "elygit-tap-harness",
                            "--lib",
                        ),
                        env_extra=(
                            ("RUSTFLAGS", "--cfg loom"),
                            ("LOOM_MAX_PREEMPTIONS", "2"),
                        ),
                        requires_cargo=True,
                    ),
                    CommandStep(
                        name="elygit-tap-kani",
                        argv=(
                            cargo_bin,
                            "+nightly",
                            "kani",
                            "--manifest-path",
                            root_manifest,
                            "-p",
                            "elygit-tap-harness",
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

    if suite_id == "elysian-dev-qa":
        root_manifest = str(repo_root / "Cargo.toml")
        steps = [
            CommandStep(
                name="dev-qa-crate-test",
                argv=(
                    cargo_bin,
                    "test",
                    "--locked",
                    "--manifest-path",
                    root_manifest,
                    "-p",
                    "elysian-dev-qa",
                ),
                requires_cargo=True,
            ),
        ]
        if with_formal:
            steps.extend(
                [
                    CommandStep(
                        name="dev-qa-miri",
                        argv=(
                            cargo_bin,
                            "+nightly",
                            "miri",
                            "test",
                            "--locked",
                            "--manifest-path",
                            root_manifest,
                            "-p",
                            "elysian-dev-qa",
                            "--lib",
                        ),
                        env_extra=(
                            ("MIRIFLAGS", "-Zmiri-tree-borrows -Zmiri-strict-provenance"),
                        ),
                        requires_cargo=True,
                        requires_nightly=True,
                    ),
                    CommandStep(
                        name="dev-qa-loom",
                        argv=(
                            cargo_bin,
                            "test",
                            "--locked",
                            "--release",
                            "--manifest-path",
                            root_manifest,
                            "-p",
                            "elysian-dev-qa",
                            "--lib",
                        ),
                        env_extra=(
                            ("RUSTFLAGS", "--cfg loom"),
                            ("LOOM_MAX_PREEMPTIONS", "2"),
                        ),
                        requires_cargo=True,
                    ),
                    CommandStep(
                        name="dev-qa-kani",
                        argv=(
                            cargo_bin,
                            "+nightly",
                            "kani",
                            "--manifest-path",
                            root_manifest,
                            "-p",
                            "elysian-dev-qa",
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

    raise ConformanceError(f"unknown suite {suite_id!r}")


def _tail_text(raw: str | bytes | None) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        data = raw[-MAX_CAPTURE_BYTES:]
        return data.decode("utf-8", errors="replace")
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
    fd, tmp_name = tempfile.mkstemp(prefix=".m62-report-", suffix=".tmp", dir=str(path.parent))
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
    elygit_bin: str | None = None,
    uutils_baseline: str | None = None,
    with_formal: bool = False,
    timeout_secs: int = DEFAULT_TIMEOUT_SECS,
    strict: bool = False,
) -> tuple[dict[str, Any], int]:
    """Plan, self-test, or execute selected M62.1 conformance suites."""
    path_errors = validate_suite_paths(repo_root, suite_ids)
    if path_errors:
        raise ConformanceError("; ".join(path_errors))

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
            elygit_bin=elygit_bin,
            uutils_baseline=uutils_baseline,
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
                    step_results.append(
                        {
                            "name": step.name,
                            "argv": list(step.argv),
                            "status": "skipped:requires-cargo-toolchain",
                            "reason": "offline self-test mode skips Rust/live steps",
                            "returncode": None,
                            "elapsed_ms": 0,
                        }
                    )
            else:
                if step.requires_cargo and not cargo_available:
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
        help="Restrict to named M62.1 suite (repeatable).",
    )
    parser.add_argument(
        "--cargo-bin",
        default="cargo",
        help="Cargo binary name or absolute path (default: cargo).",
    )
    parser.add_argument(
        "--elygit-bin",
        default=None,
        help="Optional built elygit binary for POSIX sh TAP suites.",
    )
    parser.add_argument(
        "--uutils-baseline",
        default=None,
        help="Optional uutils compat baseline JSON for live differential parity check.",
    )
    parser.add_argument(
        "--with-formal",
        action="store_true",
        help="Include Miri, Loom, and Kani formal steps in plan/run.",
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
            raise ConformanceError(
                f"timeout_secs must be in {MIN_TIMEOUT_SECS}..={MAX_TIMEOUT_SECS}, got {args.timeout_secs}"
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

        work_dir = validate_work_dir(args.work_dir)
        out_path = validate_output_path(args.out) if args.out is not None else None
        cargo_bin = args.cargo_bin
        if os.sep in cargo_bin or (os.altsep and os.altsep in cargo_bin):
            cargo_bin = validate_executable_override(cargo_bin, "cargo_bin")
        elygit_bin = (
            validate_executable_override(args.elygit_bin, "elygit_bin")
            if args.elygit_bin is not None
            else None
        )
        uutils_baseline = (
            validate_existing_file(args.uutils_baseline, "uutils_baseline")
            if args.uutils_baseline is not None
            else None
        )
        report, rc = execute_mode(
            args.mode,
            repo_root,
            work_dir,
            suite_ids,
            cargo_bin=cargo_bin,
            elygit_bin=elygit_bin,
            uutils_baseline=uutils_baseline,
            with_formal=args.with_formal,
            timeout_secs=args.timeout_secs,
            strict=args.strict,
        )
        if out_path is not None:
            _write_json_atomic(out_path, report)
    except ConformanceError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_INCOMPLETE

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        c = report["counts"]
        print(
            f"m62-conformance ({args.mode}): suites={c['suites_total']} "
            f"pass={c['suites_passed']} fail={c['suites_failed']} "
            f"skipped={c['suites_skipped']} planned={c['suites_planned']} "
            f"steps_pass={c['steps_passed']} steps_fail={c['steps_failed']} "
            f"steps_skipped={c['steps_skipped']}"
        )
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
