#!/usr/bin/env python3
"""Self-hosting fixpoint harness for ElyOS `selfhostCore` (`DAB-783`).

Compares:
  - stage1: host-built `selfhostCore` store closure / NAR digest
  - stage2: offline-built `selfhostCore` produced inside Elysia
  - stage3: offline-built `selfhostCore` built using stage2 toolchain

When the checked-in `selfhost-ladder.json` reports `nix_build_sandboxed` (or an
earlier step) as failing, `--mode ladder` emits an honest `xfail` report naming
the blocking ladder step instead of claiming a fixpoint pass.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

SCHEMA = "elyos-selfhost-fixpoint/v1"
REQUIRED_LADDER_STEP = "nix_build_sandboxed"


def dir_digest(path: Path) -> str:
    """Deterministic SHA-256 over relative paths, file modes, symlink targets, and bytes."""
    if path.is_symlink():
        target = path.readlink()
        h = hashlib.sha256()
        h.update(b"L\0" + str(target).encode("utf-8"))
        return h.hexdigest()
    if path.is_file():
        h = hashlib.sha256()
        h.update(b"F\0" + path.read_bytes())
        return h.hexdigest()
    h = hashlib.sha256()
    for entry in sorted(path.rglob("*"), key=lambda p: p.relative_to(path).as_posix()):
        rel = entry.relative_to(path).as_posix().encode("utf-8")
        if entry.is_symlink():
            h.update(b"L\0" + rel + b"\0" + str(entry.readlink()).encode("utf-8") + b"\n")
        elif entry.is_file():
            st = entry.lstat()
            exec_bit = b"x" if (st.st_mode & 0o111) else b"-"
            h.update(b"F\0" + exec_bit + b"\0" + rel + b"\0")
            with entry.open("rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            h.update(b"\n")
        elif entry.is_dir():
            h.update(b"D\0" + rel + b"\n")
    return h.hexdigest()


def nix_nar_hash(store_path: Path) -> str | None:
    """Compute canonical Nix NAR SHA-256 (SRI) when `nix-hash` or `nix` is available."""
    if shutil.which("nix"):
        proc = subprocess.run(
            ["nix", "hash", "path", "--type", "sha256", "--sri", str(store_path)],
            check=False,
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    if shutil.which("nix-hash"):
        proc = subprocess.run(
            ["nix-hash", "--type", "sha256", "--base32", str(store_path)],
            check=False,
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return f"sha256-base32:{proc.stdout.strip()}"
    return None


def compute_artifact_hash(path: Path) -> dict[str, str]:
    nar = nix_nar_hash(path)
    if nar:
        return {"algorithm": "nix-nar", "digest": nar}
    return {"algorithm": "tree-sha256", "digest": dir_digest(path)}


def blocking_ladder_step(ladder: dict[str, Any]) -> tuple[str | None, str]:
    steps = ladder.get("steps", {})
    for name in (
        "cc_hello",
        "make_small",
        "cargo_offline",
        "nix_store_version",
        "nix_build_unsandboxed",
        REQUIRED_LADDER_STEP,
    ):
        info = steps.get(name, {})
        status = info.get("status", "not_run")
        if status != "pass":
            detail = info.get("detail") or f"status={status}"
            return name, str(detail)
    return None, ""


def run_diffoscope(a: Path, b: Path, out_path: Path) -> dict[str, Any]:
    diffoscope = shutil.which("diffoscope")
    if not diffoscope:
        return {"ran": False, "reason": "diffoscope not installed"}
    proc = subprocess.run(
        [diffoscope, "--json", str(out_path), str(a), str(b)],
        check=False,
        capture_output=True,
        text=True,
    )
    return {
        "ran": True,
        "exit_code": proc.returncode,
        "report_path": str(out_path),
    }


def compare_stages(
    stage1: Path,
    stage2: Path | None,
    stage3: Path | None,
    *,
    diffoscope_dir: Path | None = None,
) -> dict[str, Any]:
    h1 = compute_artifact_hash(stage1)
    report: dict[str, Any] = {
        "schema": SCHEMA,
        "stage1": {"path": str(stage1), **h1},
        "stage2": None,
        "stage3": None,
        "diffs": {},
        "status": "incomplete",
        "reason": "",
    }
    if stage2 is None:
        report["reason"] = "stage2 artifact not provided"
        return report
    h2 = compute_artifact_hash(stage2)
    report["stage2"] = {"path": str(stage2), **h2}
    s1_eq_s2 = h1 == h2
    report["stage1_eq_stage2"] = s1_eq_s2
    if not s1_eq_s2 and diffoscope_dir is not None:
        diffoscope_dir.mkdir(parents=True, exist_ok=True)
        report["diffs"]["stage1_vs_stage2"] = run_diffoscope(
            stage1, stage2, diffoscope_dir / "stage1-vs-stage2.json"
        )

    if stage3 is None:
        report["status"] = "partial"
        report["reason"] = "stage3 artifact not provided"
        return report

    h3 = compute_artifact_hash(stage3)
    report["stage3"] = {"path": str(stage3), **h3}
    s2_eq_s3 = h2 == h3
    report["stage2_eq_stage3"] = s2_eq_s3
    if not s2_eq_s3 and diffoscope_dir is not None:
        diffoscope_dir.mkdir(parents=True, exist_ok=True)
        report["diffs"]["stage2_vs_stage3"] = run_diffoscope(
            stage2, stage3, diffoscope_dir / "stage2-vs-stage3.json"
        )

    if s1_eq_s2 and s2_eq_s3:
        report["status"] = "pass"
        report["reason"] = "stage1 == stage2 == stage3 fixpoint reached"
    elif s2_eq_s3:
        report["status"] = "pass_stage2_stage3"
        report["reason"] = "stage2 == stage3 fixpoint reached (differs from host stage1)"
    else:
        report["status"] = "fail"
        report["reason"] = "stage2 != stage3"
    return report


def evaluate_ladder_mode(
    ladder_path: Path,
    stage1: Path | None,
    stage2: Path | None,
    stage3: Path | None,
    *,
    diffoscope_dir: Path | None = None,
) -> dict[str, Any]:
    ladder = json.loads(ladder_path.read_text(encoding="utf-8"))
    blocker, detail = blocking_ladder_step(ladder)
    if blocker is not None:
        out: dict[str, Any] = {
            "schema": SCHEMA,
            "mode": "ladder",
            "ladder_path": str(ladder_path),
            "status": "xfail",
            "blocking_step": blocker,
            "reason": f"blocked by ladder step '{blocker}': {detail}",
        }
        if stage1 is not None and stage1.exists():
            out["stage1"] = {"path": str(stage1), **compute_artifact_hash(stage1)}
        return out
    if stage1 is None:
        return {
            "schema": SCHEMA,
            "mode": "ladder",
            "ladder_path": str(ladder_path),
            "status": "fail",
            "reason": "ladder unblocked but --stage1 was not provided",
        }
    res = compare_stages(stage1, stage2, stage3, diffoscope_dir=diffoscope_dir)
    res["mode"] = "ladder"
    res["ladder_path"] = str(ladder_path)
    return res


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_cmp = sub.add_parser("compare", help="Compare stage1/stage2/stage3 artifact trees")
    p_cmp.add_argument("--stage1", type=Path, required=True)
    p_cmp.add_argument("--stage2", type=Path)
    p_cmp.add_argument("--stage3", type=Path)
    p_cmp.add_argument("--diffoscope-dir", type=Path)
    p_cmp.add_argument("--json-out", type=Path)

    p_lad = sub.add_parser("ladder", help="Run fixpoint check gated on selfhost-ladder.json")
    p_lad.add_argument("--ladder", type=Path, required=True)
    p_lad.add_argument("--stage1", type=Path)
    p_lad.add_argument("--stage2", type=Path)
    p_lad.add_argument("--stage3", type=Path)
    p_lad.add_argument("--diffoscope-dir", type=Path)
    p_lad.add_argument("--json-out", type=Path)
    p_lad.add_argument(
        "--allow-xfail",
        action="store_true",
        help="Exit 0 when honestly reporting xfail due to a blocking ladder step",
    )

    args = parser.parse_args(argv)
    if args.cmd == "compare":
        report = compare_stages(
            args.stage1,
            args.stage2,
            args.stage3,
            diffoscope_dir=args.diffoscope_dir,
        )
        ok = report["status"] in ("pass", "pass_stage2_stage3")
    else:
        report = evaluate_ladder_mode(
            args.ladder,
            args.stage1,
            args.stage2,
            args.stage3,
            diffoscope_dir=args.diffoscope_dir,
        )
        ok = report["status"] in ("pass", "pass_stage2_stage3") or (
            args.allow_xfail and report["status"] == "xfail"
        )

    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
