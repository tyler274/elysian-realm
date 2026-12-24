#!/usr/bin/env python3
"""Integration test for the `elysian-zfs-rebuild-snapshot` activation snippet.

The test renders the real activation snippet from the flake example
(`nixosConfigurations.example-full-stack-desktop`), points its absolute paths
at a sandbox, and runs it in bash with:

  * a stub `zfs` that models a pool holding sanoid snapshots and old
    `elysian-rebuild-*` checkpoints,
  * the packaged `elysian-zfs-rollback` Python CLI, run for real,
  * a PATH that holds `readlink`, `uname` and `zfs` but no `sed`, like the
    PATH that NixOS gives its activation scripts,
  * the same `ERR` trap pattern that the generated `activate` script uses.

It fails when the snippet needs a tool that activation does not provide
(the `sed` regression), or when the CLI rejects a snapshot name that OpenZFS
accepts (the sanoid `:` regression), or when the snapshot arguments drift.

Pure Python 3 standard library.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Sequence

EXAMPLE_ATTR = (
    ".#nixosConfigurations.example-full-stack-desktop"
    ".config.system.activationScripts.elysian-zfs-rebuild-snapshot.text"
)
PACKAGE_ATTR = ".#packages.{system}.elysian-zfs-rollback"
SANDBOX_SYSTEM = "/nix/var/nix/profiles/system"
SANDBOX_CURRENT = "/run/current-system"
STORE_CLI_RE = re.compile(
    r"/nix/store/[a-z0-9]+-elysian-zfs-rollback-[^/\s]+/bin/elysian-zfs-rollback"
)
STORE_ZFS_BIN_RE = re.compile(r"/nix/store/[a-z0-9]+-zfs[^\s\":]*/bin")
GEN = 256
SANOID_NAMES = (
    "autosnap_2026-12-21_08:00:02_hourly",
    "autosnap_2026-12-21_00:00:01_daily",
)
DATASETS = ("rpool/nixos/root", "rpool/nixos/var", "rpool/nixos/home")
EXCLUDED_DATASET = "rpool/nixos/var/cache"
NEW_SNAPSHOT_RE = re.compile(rf"^elysian-rebuild-gen-{GEN}-\d{{8}}-\d{{6}}$")

FAKE_ZFS = '''#!{python}
"""Minimal `zfs` stand-in driven by a JSON state file."""
import json
import os
import sys
import time

state_path = os.environ["FAKE_ZFS_STATE"]
with open(state_path, encoding="utf-8") as fh:
    state = json.load(fh)

argv = sys.argv[1:]
state.setdefault("calls", []).append(argv)


def save() -> None:
    with open(state_path, "w", encoding="utf-8") as fh:
        json.dump(state, fh)


def dataset_args(tokens):
    return [t for t in tokens if t in state["datasets"]]


if argv and argv[0] == "list":
    if "-t" in argv and argv[argv.index("-t") + 1] == "snapshot":
        wanted = dataset_args(argv)
        recursive = "-r" in argv
        rows = []
        for full, snap in sorted(state["snapshots"].items()):
            dataset = full.split("@", 1)[0]
            hit = any(
                dataset == ds or (recursive and dataset.startswith(ds + "/"))
                for ds in wanted
            )
            if hit:
                rows.append(
                    "\\t".join(
                        [full, str(snap["creation"]), "4096", "-", "-", "-", "-"]
                    )
                )
        print("\\n".join(rows))
        save()
        sys.exit(0)
    for ds in dataset_args(argv):
        for candidate in sorted(state["datasets"]):
            if candidate == ds or ("-r" in argv and candidate.startswith(ds + "/")):
                print(candidate)
    save()
    sys.exit(0)

if argv and argv[0] == "snapshot":
    full = argv[-1]
    if "@" not in full:
        print("cannot snapshot: bad name", file=sys.stderr)
        sys.exit(1)
    state["snapshots"][full] = {{"creation": int(time.time())}}
    save()
    sys.exit(0)

if argv and argv[0] == "destroy":
    for full in argv[1:]:
        if full.startswith("-"):
            continue
        state["snapshots"].pop(full, None)
    save()
    sys.exit(0)

save()
print("unsupported zfs call: " + " ".join(argv), file=sys.stderr)
sys.exit(1)
'''


class HarnessError(RuntimeError):
    """Raised when the integration test cannot run or an assertion fails."""


def run_cmd(argv: Sequence[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        list(argv), cwd=str(cwd) if cwd else None, capture_output=True, text=True, check=False
    )
    if proc.returncode != 0:
        raise HarnessError(
            f"command {list(argv)!r} failed (rc={proc.returncode}): "
            f"{(proc.stderr or proc.stdout).strip()[:2000]}"
        )
    return proc


def render_snippet(flake_dir: Path) -> str:
    """Render the activation snippet text from the flake example."""
    proc = run_cmd(["nix", "eval", "--raw", EXAMPLE_ATTR], cwd=flake_dir)
    text = proc.stdout
    if "elysian-zfs-rollback" not in text:
        raise HarnessError("rendered snippet does not call elysian-zfs-rollback")
    return text


def build_cli_script(flake_dir: Path) -> Path:
    """Build the rollback package and return its Python entrypoint."""
    system = f"{platform.machine()}-linux"
    out = run_cmd(
        [
            "nix",
            "build",
            "--no-link",
            "--print-out-paths",
            PACKAGE_ATTR.format(system=system),
        ],
        cwd=flake_dir,
    ).stdout.strip().splitlines()[-1]
    script = Path(out) / "share" / "zfs-rebuild-snapshots" / "zfs_rebuild_snapshots.py"
    if not script.is_file():
        raise HarnessError(f"missing CLI script in {out}")
    return script


def rewrite_snippet(text: str, *, sandbox: Path, cli_script: Path, bin_dir: Path) -> str:
    """Point the snippet at the sandbox, the stub tools, and the plain CLI.

    The packaged wrapper prepends its own `zfs` to PATH, so the test calls the
    very same Python entrypoint directly. The snippet's own `export PATH=` that
    prepends the NixOS zfs package is pointed at the stub directory for the same
    reason. Everything else in the snippet runs as rendered.
    """
    cli_cmd = f"{sys.executable} -B {cli_script}"
    text, count = STORE_CLI_RE.subn(cli_cmd, text)
    if count != 1:
        raise HarnessError(f"expected exactly one CLI call in the snippet, found {count}")
    text = STORE_ZFS_BIN_RE.sub(str(bin_dir), text)
    text = text.replace(SANDBOX_SYSTEM, str(sandbox / "profiles" / "system"))
    text = text.replace(SANDBOX_CURRENT, str(sandbox / "current-system"))
    return text


def write_fake_zfs(bin_dir: Path, state_path: Path, state: dict[str, Any]) -> None:
    zfs = bin_dir / "zfs"
    zfs.write_text(FAKE_ZFS.format(python=sys.executable), encoding="utf-8")
    zfs.chmod(0o755)
    for tool in ("readlink", "uname"):
        real = shutil.which(tool)
        if real is None:
            raise HarnessError(f"required tool not found on PATH: {tool}")
        (bin_dir / tool).symlink_to(real)
    # The NixOS activation PATH has no sed. Shadow any sed a login shell would
    # add, so a snippet that needs one fails here exactly as it does on a host.
    sed = bin_dir / "sed"
    sed.write_text(
        f'#!{sys.executable}\nimport sys\n\n'
        'sys.stderr.write("sed: command not found\\n")\n'
        "raise SystemExit(127)\n",
        encoding="utf-8",
    )
    sed.chmod(0o755)
    state_path.write_text(json.dumps(state), encoding="utf-8")


def build_state() -> dict[str, Any]:
    now = int(time.time())
    snapshots: dict[str, dict[str, int]] = {}
    for index in range(1, 8):
        snapshots[f"rpool/nixos/root@elysian-rebuild-gen-{index}-2025010{index}-000000"] = {
            "creation": now - 60 * 86400 - index
        }
    for name in SANOID_NAMES:
        snapshots[f"rpool/nixos/root@{name}"] = {"creation": now - 3 * 86400}
        snapshots[f"rpool/nixos/var@{name}"] = {"creation": now - 3 * 86400}
    return {
        "datasets": [*DATASETS, EXCLUDED_DATASET],
        "snapshots": snapshots,
        "calls": [],
    }


def prepare_sandbox(root: Path) -> tuple[Path, Path, Path]:
    sandbox = root / "sandbox"
    profiles = sandbox / "profiles"
    profiles.mkdir(parents=True)
    (sandbox / "store-system").mkdir()
    (sandbox / "current-system").symlink_to(sandbox / "store-system")
    (profiles / "system").symlink_to(f"system-{GEN}-link")
    bin_dir = root / "bin"
    bin_dir.mkdir()
    state_path = root / "zfs-state.json"
    write_fake_zfs(bin_dir, state_path, build_state())
    return sandbox, bin_dir, state_path


def run_snippet(snippet: str, *, bin_dir: Path, state_path: Path) -> tuple[subprocess.CompletedProcess[str], int]:
    """Run the snippet under the activation ERR-trap pattern, with a narrow PATH."""
    wrapper = (
        # Interactive shells on some hosts reset PATH from /etc/bashrc, so pin
        # the narrow activation PATH after startup.
        f'export PATH="{bin_dir}"\n'
        "_localstatus=0\n"
        "trap '_localstatus=1' ERR\n"
        f"{snippet}\n"
        "printf 'HARNESS_LOCALSTATUS=%s\\n' \"$_localstatus\"\n"
    )
    env = {
        "PATH": str(bin_dir),
        "FAKE_ZFS_STATE": str(state_path),
        "HOME": str(bin_dir.parent),
    }
    bash = shutil.which("bash")
    if bash is None:
        raise HarnessError("bash not found on PATH")
    proc = subprocess.run(
        [bash, "-c", wrapper], capture_output=True, text=True, env=env, cwd=str(bin_dir.parent), check=False
    )
    localstatus = 1
    for line in proc.stdout.splitlines():
        if line.startswith("HARNESS_LOCALSTATUS="):
            localstatus = int(line.split("=", 1)[1])
    return proc, localstatus


def check_report(
    text: str,
    proc: subprocess.CompletedProcess[str],
    localstatus: int,
    state: dict[str, Any],
) -> list[dict[str, Any]]:
    """Evaluate one snippet run and return pass/fail checks."""
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "status": "pass" if ok else "fail", "detail": detail})

    add(
        "activation_exit_status",
        proc.returncode == 0 and localstatus == 0,
        f"exit={proc.returncode} activation_status={localstatus}",
    )
    missing = [
        line
        for line in proc.stderr.splitlines()
        if "command not found" in line or "No such file or directory" in line
    ]
    add("no_missing_tools", not missing, "; ".join(missing) or "no missing tools")

    calls = [call for call in state.get("calls", []) if call]
    created = [
        call[-1]
        for call in calls
        if call[0] == "snapshot" and call[-1].startswith("rpool/")
    ]
    names = [full.split("@", 1)[1] for full in created]
    add(
        "snapshot_created_per_dataset",
        sorted(full.split("@", 1)[0] for full in created) == sorted(DATASETS),
        f"created={created}",
    )
    add(
        "snapshot_name_shape",
        bool(names) and all(NEW_SNAPSHOT_RE.match(name) for name in names),
        f"names={names}",
    )
    add(
        "generation_from_profile_link",
        all(f"-gen-{GEN}-" in name for name in names),
        f"expected gen {GEN} from the system-{GEN}-link profile",
    )

    destroyed = [
        call[index]
        for call in calls
        if call[0] == "destroy"
        for index in range(1, len(call))
        if call[index].startswith("rpool/")
    ]
    add(
        "prune_ran",
        len(destroyed) == 3,
        f"expected 3 expired rebuild snapshots pruned, destroyed={destroyed}",
    )
    add(
        "prune_only_rebuild_snapshots",
        all(full.split("@", 1)[1].startswith("elysian-rebuild-") for full in destroyed),
        f"destroyed={destroyed}",
    )
    warning = [line for line in proc.stderr.splitlines() if "warning: snapshot step failed" in line]
    add(
        "no_snapshot_step_warning",
        not warning,
        "; ".join(warning) or "the snippet reported no snapshot failure",
    )
    remaining = state["snapshots"]
    sanoid_kept = [
        f"{dataset}@{name}"
        for dataset in ("rpool/nixos/root", "rpool/nixos/var")
        for name in SANOID_NAMES
    ]
    add(
        "sanoid_snapshots_kept",
        all(full in remaining for full in sanoid_kept),
        f"missing={[full for full in sanoid_kept if full not in remaining]}",
    )
    add(
        "sanoid_snapshots_never_destroyed",
        not any(any(name in full for name in SANOID_NAMES) for full in destroyed),
        f"destroyed={destroyed}",
    )
    excluded_touched = any(EXCLUDED_DATASET in full for full in created)
    add("excluded_dataset_untouched", not excluded_touched, f"created={created}")
    return checks


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="zfs-rebuild-snapshot-activation",
        description="Integration test for the ZFS rebuild-snapshot activation snippet.",
    )
    parser.add_argument("--flake", type=Path, default=Path("."))
    parser.add_argument("--snippet-file", type=Path, default=None)
    parser.add_argument("--cli-script", type=Path, default=None)
    parser.add_argument("--report-out", type=Path, default=None)
    parser.add_argument("--keep-sandbox", action="store_true")
    args = parser.parse_args(argv)

    flake_dir = args.flake.resolve()
    checks: list[dict[str, Any]] = []
    errors: list[str] = []
    tmpdir: Path | None = None
    try:
        snippet = (
            args.snippet_file.read_text(encoding="utf-8")
            if args.snippet_file is not None
            else render_snippet(flake_dir)
        )
        cli_script = (
            args.cli_script.resolve()
            if args.cli_script is not None
            else build_cli_script(flake_dir)
        )
        code = "\n".join(
            line for line in snippet.splitlines() if not line.lstrip().startswith("#")
        )
        checks.append(
            {
                "name": "snippet_uses_no_sed",
                "status": "pass" if not re.search(r"(^|[^\w.])sed([^\w]|$)", code) else "fail",
                "detail": "rendered snippet must not call sed; the activation PATH has none",
            }
        )
        tmpdir = Path(tempfile.mkdtemp(prefix="elysian-zfs-activation-"))
        sandbox, bin_dir, state_path = prepare_sandbox(tmpdir)
        rewritten = rewrite_snippet(
            snippet, sandbox=sandbox, cli_script=cli_script, bin_dir=bin_dir
        )
        proc, localstatus = run_snippet(rewritten, bin_dir=bin_dir, state_path=state_path)
        state = json.loads(state_path.read_text(encoding="utf-8"))
        checks.extend(check_report(rewritten, proc, localstatus, state))
        if any(c["status"] == "fail" for c in checks):
            errors.append("activation run failed the checks below")
    except (HarnessError, OSError, ValueError) as exc:
        errors.append(str(exc))

    ok = not errors and all(check["status"] == "pass" for check in checks)
    report = {
        "schema_version": 1,
        "status": "pass" if ok else "fail",
        "checks": checks,
        "errors": errors,
    }
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.report_out is not None:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    if tmpdir is not None:
        if args.keep_sandbox:
            sys.stderr.write(f"sandbox kept at {tmpdir}\n")
        else:
            shutil.rmtree(tmpdir, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
