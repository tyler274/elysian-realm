#!/usr/bin/env python3
"""Safe ZFS pre-rebuild snapshot, retention pruning, and rollback CLI.

Pure Python 3 standard library. Mutating operations (`rollback`, `clone-boot`,
and `prune`) are strictly dry-run by default and require `--apply`.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from typing import Callable, Optional, Sequence

ZFS_PROP_GEN = "org.elysian:gen"
ZFS_PROP_SYSTEM = "org.elysian:system"
ZFS_PROP_KERNEL = "org.elysian:kernel"
ZFS_PROP_PHASE = "org.elysian:phase"

DEFAULT_PREFIX = "elysian-rebuild"
DEFAULT_RETENTION_DAYS = 14
DEFAULT_MIN_KEEP = 5
PRE_ROLLBACK_PREFIX = "pre-rollback"
TIMESTAMP_FMT = "%Y%m%d-%H%M%S"

_VALID_PREFIX_RE = re.compile(r"^[A-Za-z0-9._-]+$")
# Snapshot components may also carry ':'. Sanoid names (for example
# `autosnap_2026-12-21_08:00:02_hourly`) use it to hold the time, and OpenZFS
# accepts it, so reading the pool must not reject those snapshots.
_VALID_SNAPSHOT_NAME_RE = re.compile(r"^[A-Za-z0-9._:-]+$")
_VALID_DATASET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*(?:/[A-Za-z0-9][A-Za-z0-9._:-]*)*$")
_TS_RE = r"\d{8}-\d{6}"
_LEGACY_NIXOS_RE = re.compile(r"^nixos-(?:gen-(?P<gen>\d+)-)?(?P<rest>.*)$")
_PRE_ROLLBACK_RE = re.compile(rf"^{PRE_ROLLBACK_PREFIX}-(?P<ts>{_TS_RE})$")

Runner = Callable[[Sequence[str]], tuple[int, str, str]]


class SnapshotError(ValueError):
    """Raised when snapshot arguments, names, or safety invariants fail."""


@dataclass(frozen=True)
class SnapshotRecord:
    """Parsed metadata for a single ZFS snapshot."""

    full_name: str
    dataset: str
    snap_name: str
    creation: int
    referenced: int
    generation: Optional[int]
    system: Optional[str]
    kernel: Optional[str]
    phase: Optional[str]
    kind: str  # "rebuild", "legacy-nixos", "pre-rollback", "other"
    timestamp_tag: Optional[str]

    def to_dict(self) -> dict[str, object]:
        return {
            "snapshot": self.full_name,
            "dataset": self.dataset,
            "name": self.snap_name,
            "creation": self.creation,
            "referenced_bytes": self.referenced,
            "generation": self.generation,
            "system": self.system,
            "kernel": self.kernel,
            "phase": self.phase,
            "kind": self.kind,
            "timestamp": self.timestamp_tag,
        }


def default_runner(argv: Sequence[str]) -> tuple[int, str, str]:
    """Execute a ZFS command without invoking a shell."""
    try:
        proc = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError as exc:
        return 127, "", f"command not found: {exc.filename}"
    return proc.returncode, proc.stdout, proc.stderr


def _require_non_bool_int(value: int, field: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SnapshotError(f"{field} must be an integer, got {type(value).__name__}")
    if value < minimum:
        raise SnapshotError(f"{field} must be >= {minimum}, got {value}")
    return value


def validate_prefix(prefix: str) -> str:
    if not prefix or not _VALID_PREFIX_RE.fullmatch(prefix):
        raise SnapshotError(f"invalid snapshot prefix: {prefix!r}")
    return prefix


def validate_dataset_name(dataset: str) -> str:
    if not dataset or ".." in dataset.split("/") or not _VALID_DATASET_RE.fullmatch(dataset):
        raise SnapshotError(f"invalid ZFS dataset name: {dataset!r}")
    return dataset


def validate_snapshot_ref(ref: str) -> tuple[str, str]:
    if not ref or ref.count("@") != 1:
        raise SnapshotError(f"invalid snapshot reference (expected dataset@name): {ref!r}")
    dataset, snap_name = ref.split("@", 1)
    validate_dataset_name(dataset)
    if not snap_name or not _VALID_SNAPSHOT_NAME_RE.fullmatch(snap_name):
        raise SnapshotError(f"invalid snapshot name: {snap_name!r}")
    return dataset, snap_name


def format_timestamp(now: Optional[dt.datetime] = None) -> str:
    when = dt.datetime.now(dt.timezone.utc) if now is None else now
    if when.tzinfo is None:
        when = when.replace(tzinfo=dt.timezone.utc)
    else:
        when = when.astimezone(dt.timezone.utc)
    return when.strftime(TIMESTAMP_FMT)


def format_snapshot_name(
    prefix: str,
    gen: int,
    now: Optional[dt.datetime] = None,
) -> str:
    validate_prefix(prefix)
    _require_non_bool_int(gen, "gen", minimum=0)
    return f"{prefix}-gen-{gen}-{format_timestamp(now)}"


def format_pre_rollback_name(now: Optional[dt.datetime] = None) -> str:
    return f"{PRE_ROLLBACK_PREFIX}-{format_timestamp(now)}"


def parse_snapshot_name(
    snap_name: str,
    prefix: str = DEFAULT_PREFIX,
) -> tuple[str, Optional[int], Optional[str]]:
    """Classify a snapshot name into (kind, parsed_gen, timestamp_tag)."""
    validate_prefix(prefix)
    rebuild_re = re.compile(rf"^{re.escape(prefix)}-gen-(?P<gen>\d+)-(?P<ts>{_TS_RE})$")
    match = rebuild_re.fullmatch(snap_name)
    if match:
        return "rebuild", int(match.group("gen")), match.group("ts")

    match = _PRE_ROLLBACK_RE.fullmatch(snap_name)
    if match:
        return "pre-rollback", None, match.group("ts")

    match = _LEGACY_NIXOS_RE.fullmatch(snap_name)
    if match:
        gen_str = match.group("gen")
        rest = match.group("rest")
        ts_match = re.search(_TS_RE, rest)
        return "legacy-nixos", int(gen_str) if gen_str is not None else None, (
            ts_match.group(0) if ts_match else None
        )

    return "other", None, None


def is_dataset_excluded(dataset: str, exclude_datasets: Sequence[str]) -> bool:
    """Return True if dataset equals or descends from any excluded dataset."""
    ds = dataset.strip()
    for raw_ex in exclude_datasets:
        ex = raw_ex.strip().rstrip("/")
        if not ex:
            continue
        if ds == ex or ds.startswith(ex + "/"):
            return True
    return False


def _parse_opt_str(raw: str) -> Optional[str]:
    val = raw.strip()
    return None if not val or val == "-" else val


def _parse_opt_int(raw: str) -> Optional[int]:
    val = raw.strip()
    if not val or val == "-":
        return None
    try:
        return int(val)
    except ValueError:
        return None


def parse_zfs_list_output(
    stdout: str,
    prefix: str = DEFAULT_PREFIX,
) -> list[SnapshotRecord]:
    """Parse tab-separated `zfs list -H -p -t snapshot` metadata rows."""
    records: list[SnapshotRecord] = []
    for line in stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            raise SnapshotError(f"malformed zfs list line: {line!r}")
        full_name = parts[0].strip()
        dataset, snap_name = validate_snapshot_ref(full_name)
        creation = _parse_opt_int(parts[1])
        referenced = _parse_opt_int(parts[2])
        if creation is None or referenced is None:
            raise SnapshotError(f"non-numeric creation/referenced for {full_name!r}")

        gen_prop = _parse_opt_int(parts[3]) if len(parts) > 3 else None
        system_prop = _parse_opt_str(parts[4]) if len(parts) > 4 else None
        kernel_prop = _parse_opt_str(parts[5]) if len(parts) > 5 else None
        phase_prop = _parse_opt_str(parts[6]) if len(parts) > 6 else None

        kind, name_gen, ts_tag = parse_snapshot_name(snap_name, prefix=prefix)
        generation = gen_prop if gen_prop is not None else name_gen
        records.append(
            SnapshotRecord(
                full_name=full_name,
                dataset=dataset,
                snap_name=snap_name,
                creation=creation,
                referenced=referenced,
                generation=generation,
                system=system_prop,
                kernel=kernel_prop,
                phase=phase_prop,
                kind=kind,
                timestamp_tag=ts_tag,
            )
        )
    return records


def list_snapshots(
    runner: Runner,
    datasets: Optional[Sequence[str]] = None,
    prefix: str = DEFAULT_PREFIX,
    include_all: bool = False,
    recursive: bool = True,
) -> list[SnapshotRecord]:
    """Query snapshots from ZFS and return sorted records."""
    validate_prefix(prefix)
    props = ",".join(
        [
            "name",
            "creation",
            "referenced",
            ZFS_PROP_GEN,
            ZFS_PROP_SYSTEM,
            ZFS_PROP_KERNEL,
            ZFS_PROP_PHASE,
        ]
    )
    argv = ["zfs", "list", "-H", "-p", "-t", "snapshot", "-o", props]
    if datasets:
        argv.append("-r" if recursive else "-d")
        if not recursive:
            argv.append("1")
        for ds in datasets:
            argv.append(validate_dataset_name(ds))
    rc, out, err = runner(argv)
    if rc != 0:
        raise SnapshotError(f"zfs list failed (rc={rc}): {err.strip()}")
    records = parse_zfs_list_output(out, prefix=prefix)
    if not include_all:
        records = [r for r in records if r.kind in ("rebuild", "legacy-nixos", "pre-rollback")]
    records.sort(
        key=lambda r: (
            r.dataset,
            -r.creation,
            -(r.generation if r.generation is not None else -1),
            r.snap_name,
        )
    )
    return records


def plan_retention(
    records: Sequence[SnapshotRecord],
    *,
    prefix: str = DEFAULT_PREFIX,
    retention_days: int = DEFAULT_RETENTION_DAYS,
    min_keep: int = DEFAULT_MIN_KEEP,
    now_epoch: int,
) -> dict[str, list[SnapshotRecord]]:
    """Compute keep/prune sets per dataset without ever dropping below min_keep.

    Only snapshots matching `prefix` (`kind == "rebuild"`) are eligible for
    pruning; `pre-rollback-*`, legacy `@nixos-*`, and manual snapshots are kept.
    """
    validate_prefix(prefix)
    _require_non_bool_int(retention_days, "retention_days", minimum=0)
    _require_non_bool_int(min_keep, "min_keep", minimum=0)
    _require_non_bool_int(now_epoch, "now_epoch", minimum=0)

    cutoff = now_epoch - (retention_days * 86400)
    by_dataset: dict[str, list[SnapshotRecord]] = {}
    keep: list[SnapshotRecord] = []
    prune: list[SnapshotRecord] = []

    for rec in records:
        if rec.kind != "rebuild":
            keep.append(rec)
            continue
        by_dataset.setdefault(rec.dataset, []).append(rec)

    for ds in sorted(by_dataset):
        ds_snaps = sorted(
            by_dataset[ds],
            key=lambda r: (
                -r.creation,
                -(r.generation if r.generation is not None else -1),
                r.snap_name,
            ),
        )
        for idx, rec in enumerate(ds_snaps):
            if idx < min_keep or rec.creation >= cutoff:
                keep.append(rec)
            else:
                prune.append(rec)

    return {"keep": keep, "prune": prune}


def expand_non_excluded_datasets(
    runner: Runner,
    roots: Sequence[str],
    exclude_datasets: Sequence[str],
) -> list[str]:
    """Enumerate datasets under roots while skipping excluded datasets and descendants."""
    seen: set[str] = set()
    selected: list[str] = []
    for raw_root in roots:
        root = validate_dataset_name(raw_root)
        rc, out, err = runner(["zfs", "list", "-H", "-r", "-o", "name", root])
        if rc != 0:
            raise SnapshotError(f"zfs list failed for {root!r} (rc={rc}): {err.strip()}")
        for line in out.splitlines():
            ds = line.strip()
            if not ds or ds in seen:
                continue
            validate_dataset_name(ds)
            if is_dataset_excluded(ds, exclude_datasets):
                continue
            seen.add(ds)
            selected.append(ds)
    return selected


def detect_current_gen_and_system() -> tuple[int, str, str]:
    """Best-effort detection of active NixOS generation, system path, and kernel."""
    system_path = os.path.realpath("/run/current-system") if os.path.exists("/run/current-system") else "unknown"
    kernel = os.uname().release
    gen = 0
    profile_link = "/nix/var/nix/profiles/system"
    if os.path.islink(profile_link):
        target = os.readlink(profile_link)
        match = re.search(r"system-(\d+)-link$", target)
        if match:
            gen = int(match.group(1))
    return gen, system_path, kernel


def create_snapshots(
    runner: Runner,
    *,
    datasets: Sequence[str],
    exclude_datasets: Sequence[str],
    prefix: str,
    gen: int,
    system_path: str,
    kernel: str,
    phase: str,
    apply: bool,
    prune: bool = False,
    retention_days: int = DEFAULT_RETENTION_DAYS,
    min_keep: int = DEFAULT_MIN_KEEP,
    now: Optional[dt.datetime] = None,
) -> dict[str, object]:
    """Create generation-tagged snapshots across non-excluded datasets."""
    validate_prefix(prefix)
    _require_non_bool_int(gen, "gen", minimum=0)
    if phase not in ("switch", "pre-rebuild", "pre-rollback"):
        raise SnapshotError(f"invalid phase: {phase!r}")

    snap_name = format_snapshot_name(prefix, gen, now=now)
    targets = expand_non_excluded_datasets(runner, datasets, exclude_datasets)
    commands: list[list[str]] = []
    created: list[str] = []

    for ds in targets:
        full_snap = f"{ds}@{snap_name}"
        cmd = [
            "zfs",
            "snapshot",
            "-o",
            f"{ZFS_PROP_GEN}={gen}",
            "-o",
            f"{ZFS_PROP_SYSTEM}={system_path}",
            "-o",
            f"{ZFS_PROP_KERNEL}={kernel}",
            "-o",
            f"{ZFS_PROP_PHASE}={phase}",
            full_snap,
        ]
        commands.append(cmd)
        if apply:
            rc, _out, err = runner(cmd)
            if rc != 0:
                raise SnapshotError(f"zfs snapshot failed for {full_snap!r} (rc={rc}): {err.strip()}")
            created.append(full_snap)

    pruned: list[str] = []
    if prune and targets:
        now_dt = dt.datetime.now(dt.timezone.utc) if now is None else now
        now_epoch = int(now_dt.timestamp())
        records = list_snapshots(
            runner,
            datasets=targets,
            prefix=prefix,
            include_all=False,
            recursive=False,
        )
        records = [r for r in records if not is_dataset_excluded(r.dataset, exclude_datasets)]
        plan = plan_retention(
            records,
            prefix=prefix,
            retention_days=retention_days,
            min_keep=min_keep,
            now_epoch=now_epoch,
        )
        for rec in plan["prune"]:
            dcmd = ["zfs", "destroy", rec.full_name]
            commands.append(dcmd)
            if apply:
                rc, _out, err = runner(dcmd)
                if rc != 0:
                    raise SnapshotError(
                        f"zfs destroy failed for {rec.full_name!r} (rc={rc}): {err.strip()}"
                    )
                pruned.append(rec.full_name)

    return {
        "applied": apply,
        "phase": phase,
        "snapshot_name": snap_name,
        "datasets": targets,
        "excluded": list(exclude_datasets),
        "created": created,
        "pruned": pruned,
        "commands": commands,
    }


def find_newer_snapshots(
    records: Sequence[SnapshotRecord],
    target: SnapshotRecord,
    exclude_datasets: Sequence[str] = (),
) -> list[SnapshotRecord]:
    """Return snapshots on target.dataset strictly newer than target."""
    if is_dataset_excluded(target.dataset, exclude_datasets):
        return []
    newer: list[SnapshotRecord] = []
    for rec in records:
        if rec.dataset != target.dataset or rec.full_name == target.full_name:
            continue
        if is_dataset_excluded(rec.dataset, exclude_datasets):
            continue
        if rec.creation > target.creation:
            newer.append(rec)
    newer.sort(key=lambda r: (r.creation, r.snap_name))
    return newer


def run_rollback(
    runner: Runner,
    *,
    snapshot_ref: str,
    apply: bool,
    recursive: bool = False,
    force_newer: bool = False,
    exclude_datasets: Sequence[str] = (),
    prefix: str = DEFAULT_PREFIX,
    now: Optional[dt.datetime] = None,
) -> dict[str, object]:
    """Preview or execute a safe ZFS rollback with a mandatory pre-rollback snapshot."""
    dataset, _snap_name = validate_snapshot_ref(snapshot_ref)
    records = list_snapshots(runner, datasets=[dataset], prefix=prefix, include_all=True)
    target = next((r for r in records if r.full_name == snapshot_ref), None)
    if target is None:
        raise SnapshotError(f"snapshot not found: {snapshot_ref}")

    newer = find_newer_snapshots(records, target, exclude_datasets=exclude_datasets)
    allow_newer = recursive or force_newer
    if newer and not allow_newer:
        newer_names = ", ".join(r.snap_name for r in newer)
        raise SnapshotError(
            f"refusing rollback of {snapshot_ref}: newer snapshots exist ({newer_names}); "
            "pass --recursive or --force-newer to confirm"
        )

    safety_snap = f"{dataset}@{format_pre_rollback_name(now)}"
    safety_cmd = [
        "zfs",
        "snapshot",
        "-o",
        f"{ZFS_PROP_PHASE}=pre-rollback",
        safety_snap,
    ]
    # Because safety_snap is created strictly after snapshot_ref, OpenZFS
    # requires `-r` to roll back past it; newer non-excluded user snapshots
    # have already been guarded above unless allow_newer is True.
    rollback_cmd = ["zfs", "rollback", "-r", snapshot_ref]
    commands = [safety_cmd, rollback_cmd]

    if apply:
        rc, _out, err = runner(safety_cmd)
        if rc != 0:
            raise SnapshotError(
                f"safety snapshot failed for {safety_snap!r} (rc={rc}): {err.strip()}"
            )
        rc, _out, err = runner(rollback_cmd)
        if rc != 0:
            raise SnapshotError(
                f"zfs rollback failed for {snapshot_ref!r} (rc={rc}): {err.strip()}"
            )

    return {
        "applied": apply,
        "snapshot": snapshot_ref,
        "safety_snapshot": safety_snap,
        "newer_snapshots": [r.full_name for r in newer],
        "recursive": allow_newer,
        "rollback_flag_r": True,
        "note": (
            "WARNING: On OpenZFS, `zfs rollback -r` destroys snapshots newer than "
            "the target, including the same-dataset @pre-rollback-* safety snapshot. "
            "To preserve pre-rollback state and newer snapshots on-pool, use "
            "`clone-boot` or `zfs send` the safety snapshot off-dataset first."
        ),
        "commands": commands,
    }


def run_clone_boot(
    runner: Runner,
    *,
    snapshot_ref: str,
    target_dataset: str,
    apply: bool,
    now: Optional[dt.datetime] = None,
) -> dict[str, object]:
    """Preview or execute a live-safe ZFS clone boot-environment recovery."""
    dataset, _snap_name = validate_snapshot_ref(snapshot_ref)
    target = validate_dataset_name(target_dataset)
    if target == dataset:
        raise SnapshotError(f"clone target must differ from source dataset: {target!r}")

    safety_snap = f"{dataset}@{format_pre_rollback_name(now)}"
    safety_cmd = [
        "zfs",
        "snapshot",
        "-o",
        f"{ZFS_PROP_PHASE}=pre-rollback",
        safety_snap,
    ]
    clone_cmd = ["zfs", "clone", snapshot_ref, target]
    commands = [safety_cmd, clone_cmd]

    if apply:
        rc, _out, err = runner(safety_cmd)
        if rc != 0:
            raise SnapshotError(
                f"safety snapshot failed for {safety_snap!r} (rc={rc}): {err.strip()}"
            )
        rc, _out, err = runner(clone_cmd)
        if rc != 0:
            raise SnapshotError(
                f"zfs clone failed for {snapshot_ref!r} -> {target!r} (rc={rc}): {err.strip()}"
            )

    return {
        "applied": apply,
        "snapshot": snapshot_ref,
        "target_dataset": target,
        "safety_snapshot": safety_snap,
        "commands": commands,
    }


def _format_table(records: Sequence[SnapshotRecord]) -> str:
    if not records:
        return "No matching snapshots found."
    header = f"{'SNAPSHOT':<56} {'GEN':>5} {'PHASE':<12} {'BYTES':>12} {'KERNEL':<20} {'SYSTEM'}"
    lines = [header]
    for rec in records:
        gen_s = "-" if rec.generation is None else str(rec.generation)
        phase_s = "-" if rec.phase is None else rec.phase
        kernel_s = "-" if rec.kernel is None else rec.kernel
        sys_s = "-" if rec.system is None else rec.system
        lines.append(
            f"{rec.full_name:<56} {gen_s:>5} {phase_s:<12} {rec.referenced:>12} {kernel_s:<20} {sys_s}"
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="elysian-zfs-rollback",
        description="Safe ZFS pre-rebuild snapshot, retention pruning, and rollback CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_snap = sub.add_parser("snapshot", help="Create generation-tagged snapshots.")
    p_snap.add_argument("--dataset", action="append", required=True, dest="datasets")
    p_snap.add_argument("--exclude-dataset", action="append", default=[], dest="exclude_datasets")
    p_snap.add_argument("--prefix", default=DEFAULT_PREFIX)
    p_snap.add_argument("--gen", type=int, default=None)
    p_snap.add_argument("--system", default=None)
    p_snap.add_argument("--kernel", default=None)
    p_snap.add_argument("--phase", choices=["switch", "pre-rebuild"], default="switch")
    p_snap.add_argument("--prune", action="store_true")
    p_snap.add_argument("--retention-days", type=int, default=DEFAULT_RETENTION_DAYS)
    p_snap.add_argument("--min-keep", type=int, default=DEFAULT_MIN_KEEP)
    p_snap.add_argument("--apply", action="store_true")
    p_snap.add_argument("--json", action="store_true")

    p_prune = sub.add_parser("prune", help="Prune old rebuild snapshots while preserving min-keep.")
    p_prune.add_argument("--dataset", action="append", default=[], dest="datasets")
    p_prune.add_argument("--exclude-dataset", action="append", default=[], dest="exclude_datasets")
    p_prune.add_argument("--prefix", default=DEFAULT_PREFIX)
    p_prune.add_argument("--retention-days", type=int, default=DEFAULT_RETENTION_DAYS)
    p_prune.add_argument("--min-keep", type=int, default=DEFAULT_MIN_KEEP)
    p_prune.add_argument("--apply", action="store_true")
    p_prune.add_argument("--json", action="store_true")

    p_list = sub.add_parser("list", help="List generation-tagged and legacy NixOS snapshots.")
    p_list.add_argument("--dataset", action="append", default=[], dest="datasets")
    p_list.add_argument("--prefix", default=DEFAULT_PREFIX)
    p_list.add_argument("--all", action="store_true", dest="include_all")
    p_list.add_argument("--json", action="store_true")

    p_diff = sub.add_parser("diff", help="Preview filesystem changes via zfs diff.")
    p_diff.add_argument("snapshot")

    p_rb = sub.add_parser("rollback", help="Safely roll back to a snapshot (dry-run by default).")
    p_rb.add_argument("snapshot")
    p_rb.add_argument("--exclude-dataset", action="append", default=[], dest="exclude_datasets")
    p_rb.add_argument("--prefix", default=DEFAULT_PREFIX)
    p_rb.add_argument("--recursive", action="store_true")
    p_rb.add_argument("--force-newer", action="store_true")
    p_rb.add_argument("--apply", action="store_true")
    p_rb.add_argument("--json", action="store_true")

    p_cb = sub.add_parser("clone-boot", help="Clone a snapshot into a new boot-environment dataset.")
    p_cb.add_argument("snapshot")
    p_cb.add_argument("--target", required=True, dest="target_dataset")
    p_cb.add_argument("--apply", action="store_true")
    p_cb.add_argument("--json", action="store_true")

    return parser


def main(argv: Optional[Sequence[str]] = None, runner: Runner = default_runner) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "snapshot":
            det_gen, det_sys, det_kernel = detect_current_gen_and_system()
            res = create_snapshots(
                runner,
                datasets=args.datasets,
                exclude_datasets=args.exclude_datasets,
                prefix=args.prefix,
                gen=det_gen if args.gen is None else args.gen,
                system_path=det_sys if args.system is None else args.system,
                kernel=det_kernel if args.kernel is None else args.kernel,
                phase=args.phase,
                apply=args.apply,
                prune=args.prune,
                retention_days=args.retention_days,
                min_keep=args.min_keep,
            )
            if args.json:
                print(json.dumps(res, indent=2, sort_keys=True))
            else:
                mode = "APPLIED" if res["applied"] else "DRY-RUN"
                print(f"[{mode}] phase={res['phase']} snapshot={res['snapshot_name']}")
                for cmd in res["commands"]:
                    print("  " + " ".join(cmd))
            return 0

        if args.command == "prune":
            records = list_snapshots(
                runner,
                datasets=args.datasets or None,
                prefix=args.prefix,
                include_all=False,
            )
            records = [
                r for r in records if not is_dataset_excluded(r.dataset, args.exclude_datasets)
            ]
            plan = plan_retention(
                records,
                prefix=args.prefix,
                retention_days=args.retention_days,
                min_keep=args.min_keep,
                now_epoch=int(dt.datetime.now(dt.timezone.utc).timestamp()),
            )
            destroyed: list[str] = []
            for rec in plan["prune"]:
                if args.apply:
                    rc, _out, err = runner(["zfs", "destroy", rec.full_name])
                    if rc != 0:
                        raise SnapshotError(
                            f"zfs destroy failed for {rec.full_name!r} (rc={rc}): {err.strip()}"
                        )
                    destroyed.append(rec.full_name)
            payload = {
                "applied": args.apply,
                "keep": [r.full_name for r in plan["keep"]],
                "prune": [r.full_name for r in plan["prune"]],
                "destroyed": destroyed,
            }
            if args.json:
                print(json.dumps(payload, indent=2, sort_keys=True))
            else:
                mode = "APPLIED" if args.apply else "DRY-RUN"
                print(f"[{mode}] keep={len(plan['keep'])} prune={len(plan['prune'])}")
                for rec in plan["prune"]:
                    print(f"  zfs destroy {rec.full_name}")
            return 0

        if args.command == "list":
            records = list_snapshots(
                runner,
                datasets=args.datasets or None,
                prefix=args.prefix,
                include_all=args.include_all,
            )
            if args.json:
                print(json.dumps([r.to_dict() for r in records], indent=2, sort_keys=True))
            else:
                print(_format_table(records))
            return 0

        if args.command == "diff":
            validate_snapshot_ref(args.snapshot)
            rc, out, err = runner(["zfs", "diff", args.snapshot])
            if rc != 0:
                raise SnapshotError(f"zfs diff failed (rc={rc}): {err.strip()}")
            if out:
                print(out, end="" if out.endswith("\n") else "\n")
            return 0

        if args.command == "rollback":
            res = run_rollback(
                runner,
                snapshot_ref=args.snapshot,
                apply=args.apply,
                recursive=args.recursive,
                force_newer=args.force_newer,
                exclude_datasets=args.exclude_datasets,
                prefix=args.prefix,
            )
            if args.json:
                print(json.dumps(res, indent=2, sort_keys=True))
            else:
                mode = "APPLIED" if res["applied"] else "DRY-RUN"
                print(f"[{mode}] rollback {res['snapshot']} (safety={res['safety_snapshot']})")
                for cmd in res["commands"]:
                    print("  " + " ".join(cmd))
                print(str(res["note"]))
            return 0

        if args.command == "clone-boot":
            res = run_clone_boot(
                runner,
                snapshot_ref=args.snapshot,
                target_dataset=args.target_dataset,
                apply=args.apply,
            )
            if args.json:
                print(json.dumps(res, indent=2, sort_keys=True))
            else:
                mode = "APPLIED" if res["applied"] else "DRY-RUN"
                print(
                    f"[{mode}] clone-boot {res['snapshot']} -> {res['target_dataset']} "
                    f"(safety={res['safety_snapshot']})"
                )
                for cmd in res["commands"]:
                    print("  " + " ".join(cmd))
            return 0

        raise SnapshotError(f"unknown command: {args.command!r}")
    except SnapshotError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
