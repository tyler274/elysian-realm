#!/usr/bin/env python3
"""Tier 3 differential Linux 7.4 vs Elysia benchmark and telemetry harness.

Produces deterministic offline reports clearly tagged `synthetic-offline` with
`hardware_blocked: true` (`DAB-638`) until live bare-metal Tier 3 runs execute,
validates benchmark JSON reports for schema/quantile/budget/honesty invariants,
and renders Markdown tables for the Book and Papers P1-P8.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any, Mapping

SCHEMA_VERSION = "elysian-stage4-bench/v1"
REQUIRED_PAPERS = ("P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8")
REQUIRED_ALLOCATORS = ("elymalloc", "mimalloc", "glibc")
REQUIRED_LINKERS = ("elyld", "mold", "lld")
REQUIRED_STORAGE = (
    "rand-read-4k",
    "rand-write-4k",
    "seq-read-1m",
    "seq-write-1m",
    "scrub-verify",
)
REQUIRED_MITIGATIONS = (
    "spectre-v2-retpoline",
    "ibpb",
    "srso",
    "stibp",
    "smap-smep",
    "kpti-or-isol",
    "aslr-pie",
    "cfi-shadow-stack",
)
REQUIRED_MITIGATION_PROFILES = (
    "strict",
    "balanced",
    "performance",
    "rt-deterministic",
)
VALID_EVIDENCE = ("synthetic-offline", "hardware-blocked", "measured-live")

FORBIDDEN_IO_PREFIXES = (
    "/dev/nvme",
    "/dev/sd",
    "/dev/hd",
    "/dev/vd",
    "/dev/zd",
    "/dev/disk",
    "/dev/zfs",
    "/sys",
    "/proc",
    "/boot",
    "/efi",
    "/etc/ssl",
    "/etc/ssh",
)


def _check_forbidden(path_str: str) -> None:
    for prefix in FORBIDDEN_IO_PREFIXES:
        if path_str == prefix or path_str.startswith(prefix + "/"):
            raise ValueError(f"refused forbidden IO path: {path_str}")
    # Also match block prefixes like /dev/nvme0n1 or /dev/sda without trailing slash.
    for prefix in ("/dev/nvme", "/dev/sd", "/dev/hd", "/dev/vd", "/dev/zd"):
        if path_str.startswith(prefix):
            raise ValueError(f"refused forbidden block device path: {path_str}")


def assert_safe_io_path(raw: str | os.PathLike[str]) -> Path:
    """Refuse forbidden device, kernel, boot, or secret paths before and after symlink resolution."""
    raw_abs = os.path.abspath(str(raw))
    resolved = os.path.realpath(str(raw))
    _check_forbidden(raw_abs)
    _check_forbidden(resolved)
    return Path(resolved)


def _overhead_bps(off_ns: int, on_ns: int) -> int | None:
    if off_ns <= 0:
        return None
    if on_ns <= off_ns:
        return 0
    return ((on_ns - off_ns) * 10_000) // off_ns


def _delta_bps(baseline: int, candidate: int) -> int | None:
    if baseline <= 0:
        return None
    return ((candidate - baseline) * 10_000) // baseline


def build_offline_report(seed: int = 28_666) -> dict[str, Any]:
    """Build a deterministic offline synthetic report tagged `synthetic-offline`."""
    jitter = int(seed) % 17
    mitigations_raw = [
        ("spectre-v2-retpoline", "P1", 1_000, 1_024, 500),
        ("ibpb", "P1", 1_000, 1_018, 400),
        ("srso", "P2", 1_000, 1_032, 600),
        ("stibp", "P4", 1_000, 1_015, 400),
        ("smap-smep", "P1", 1_000, 1_009, 250),
        ("kpti-or-isol", "P6", 1_000, 1_042, 700),
        ("aslr-pie", "P6", 1_000, 1_006, 200),
        ("cfi-shadow-stack", "P2", 1_000, 1_014, 350),
    ]
    mitigations = []
    for mid, paper, off_ns, on_ns, budget in mitigations_raw:
        ov = _overhead_bps(off_ns, on_ns)
        mitigations.append(
            {
                "id": mid,
                "paper": paper,
                "off_ns": off_ns,
                "on_ns": on_ns,
                "budget_bps": budget,
                "overhead_bps": ov,
                "within_budget": ov is not None and ov <= budget,
            }
        )

    storage_raw = [
        ("rand-read-4k", "P3", 620_000, 598_000 + jitter * 100, 148, 156),
        ("rand-write-4k", "P3", 310_000, 298_000, 265, 279),
        ("seq-read-1m", "P7", 6_400, 6_320, 1_900, 1_940),
        ("seq-write-1m", "P7", 4_800, 4_680, 2_350, 2_420),
        ("scrub-verify", "P8", 5_200, 5_100, 2_100, 2_150),
    ]
    storage = [
        {
            "profile": prof,
            "paper": paper,
            "linux_iops": l_iops,
            "elysia_iops": e_iops,
            "delta_bps": _delta_bps(l_iops, e_iops),
            "linux_p99_us": l_p99,
            "elysia_p99_us": e_p99,
            "evidence": "synthetic-offline",
        }
        for prof, paper, l_iops, e_iops, l_p99, e_p99 in storage_raw
    ]

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "seed": int(seed),
        "evidence_kind": "synthetic-offline",
        "hardware_blocked": True,
        "tracking_ref": "DAB-638",
        "status": "incomplete",
        "reason": "skipped:hardware-required",
        "all_budgets_ok": all(m["within_budget"] for m in mitigations),
        "papers": list(REQUIRED_PAPERS),
        "mitigation_profiles": list(REQUIRED_MITIGATION_PROFILES),
        "pmu": {
            "linux_ipc_milli": 2_450,
            "elysia_ipc_milli": 2_550,
            "linux_l1d_miss_ppm": 20_000,
            "elysia_l1d_miss_ppm": 18_000,
            "linux_llc_miss_ppm": 80_000,
            "elysia_llc_miss_ppm": 70_000,
            "ibs_tag_rate_ppm": 980_000,
            "ibs_max_latency_cycles": 412,
        },
        "allocators": [
            {
                "competitor": "elymalloc",
                "paper": "P5",
                "ops_per_sec": 14_800_000 + jitter * 1_000,
                "p99_alloc_ns": 68,
                "rss_kib": 18_432,
                "evidence": "synthetic-offline",
            },
            {
                "competitor": "mimalloc",
                "paper": "P5",
                "ops_per_sec": 14_200_000,
                "p99_alloc_ns": 74,
                "rss_kib": 19_456,
                "evidence": "synthetic-offline",
            },
            {
                "competitor": "glibc",
                "paper": "P5",
                "ops_per_sec": 9_600_000,
                "p99_alloc_ns": 132,
                "rss_kib": 24_576,
                "evidence": "synthetic-offline",
            },
        ],
        "linkers": [
            {
                "competitor": "elyld",
                "paper": "P1",
                "link_time_ms": 410 + jitter,
                "peak_rss_mib": 620,
                "output_bytes": 14_680_064,
                "evidence": "synthetic-offline",
            },
            {
                "competitor": "mold",
                "paper": "P1",
                "link_time_ms": 395,
                "peak_rss_mib": 710,
                "output_bytes": 14_680_064,
                "evidence": "synthetic-offline",
            },
            {
                "competitor": "lld",
                "paper": "P1",
                "link_time_ms": 780,
                "peak_rss_mib": 890,
                "output_bytes": 14_712_832,
                "evidence": "synthetic-offline",
            },
        ],
        "storage": storage,
        "rt_latency": {
            "linux": {
                "samples": 251,
                "p50_ns": 2_047,
                "p99_ns": 16_383,
                "p999_ns": 16_383,
                "p9999_ns": 28_000 + jitter * 10,
                "max_wcet_ns": 28_000 + jitter * 10,
                "deadline_ns": 50_000,
                "deadline_misses": 0,
                "determinism_pass": True,
            },
            "elysia": {
                "samples": 251,
                "p50_ns": 2_047,
                "p99_ns": 16_383,
                "p999_ns": 15_400 + jitter * 5,
                "p9999_ns": 15_400 + jitter * 5,
                "max_wcet_ns": 15_400 + jitter * 5,
                "deadline_ns": 50_000,
                "deadline_misses": 0,
                "determinism_pass": True,
            },
        },
        "mitigations": mitigations,
    }
    # Ensure monotone upper bounds even after jitter.
    for target in ("linux", "elysia"):
        s = report["rt_latency"][target]
        s["p99_ns"] = min(s["p99_ns"], s["max_wcet_ns"])
        s["p50_ns"] = min(s["p50_ns"], s["p99_ns"])
        s["p999_ns"] = min(max(s["p999_ns"], s["p99_ns"]), s["max_wcet_ns"])
        s["p9999_ns"] = min(max(s["p9999_ns"], s["p999_ns"]), s["max_wcet_ns"])
    return report


def validate_report(report: Mapping[str, Any]) -> list[str]:
    """Validate schema, paper coverage, quantile monotonicity, budgets, and honesty."""
    errors: list[str] = []
    if report.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"invalid schema_version: {report.get('schema_version')!r}")

    ev = report.get("evidence_kind")
    if ev not in VALID_EVIDENCE:
        errors.append(f"invalid evidence_kind: {ev!r}")
    hw_blocked = report.get("hardware_blocked")
    if not isinstance(hw_blocked, bool):
        errors.append("hardware_blocked must be bool")
    if ev in ("synthetic-offline", "hardware-blocked") and hw_blocked is not True:
        errors.append(f"evidence_kind={ev} must set hardware_blocked=true")
    if ev == "measured-live" and hw_blocked is True:
        errors.append("evidence_kind=measured-live cannot set hardware_blocked=true")

    papers = tuple(report.get("papers", ()))
    if papers != REQUIRED_PAPERS:
        errors.append(f"papers must equal {REQUIRED_PAPERS}, got {papers}")

    profiles = tuple(report.get("mitigation_profiles", ()))
    if profiles != REQUIRED_MITIGATION_PROFILES:
        errors.append(f"mitigation_profiles must equal {REQUIRED_MITIGATION_PROFILES}, got {profiles}")

    allocators = tuple(row.get("competitor") for row in report.get("allocators", ()))
    if allocators != REQUIRED_ALLOCATORS:
        errors.append(f"allocators must equal {REQUIRED_ALLOCATORS}, got {allocators}")
    for row in report.get("allocators", ()):
        if row.get("evidence") != ev:
            errors.append(f"allocator {row.get('competitor')} evidence mismatch")

    linkers = tuple(row.get("competitor") for row in report.get("linkers", ()))
    if linkers != REQUIRED_LINKERS:
        errors.append(f"linkers must equal {REQUIRED_LINKERS}, got {linkers}")
    for row in report.get("linkers", ()):
        if row.get("evidence") != ev:
            errors.append(f"linker {row.get('competitor')} evidence mismatch")

    storage = tuple(row.get("profile") for row in report.get("storage", ()))
    if storage != REQUIRED_STORAGE:
        errors.append(f"storage must equal {REQUIRED_STORAGE}, got {storage}")
    for row in report.get("storage", ()):
        if row.get("evidence") != ev:
            errors.append(f"storage {row.get('profile')} evidence mismatch")

    rt = report.get("rt_latency", {})
    for target in ("linux", "elysia"):
        s = rt.get(target)
        if not isinstance(s, Mapping):
            errors.append(f"missing rt_latency.{target}")
            continue
        p50 = s.get("p50_ns")
        p99 = s.get("p99_ns")
        p999 = s.get("p999_ns")
        p9999 = s.get("p9999_ns")
        mx = s.get("max_wcet_ns")
        dl = s.get("deadline_ns")
        misses = s.get("deadline_misses")
        if not all(isinstance(v, int) and not isinstance(v, bool) and v >= 0 for v in (p50, p99, p999, p9999, mx, dl, misses)):
            errors.append(f"rt_latency.{target} contains non-integer or negative values")
            continue
        if not (p50 <= p99 <= p999 <= p9999 <= mx):
            errors.append(f"rt_latency.{target} quantiles not monotone: {p50},{p99},{p999},{p9999},{mx}")
        expected_pass = s.get("samples", 0) > 0 and misses == 0 and p9999 <= dl
        if s.get("determinism_pass") is not expected_pass:
            errors.append(f"rt_latency.{target} determinism_pass mismatch")

    mits = report.get("mitigations", [])
    mit_ids = tuple(row.get("id") for row in mits)
    if mit_ids != REQUIRED_MITIGATIONS:
        errors.append(f"mitigations must equal {REQUIRED_MITIGATIONS}, got {mit_ids}")
    all_ok = True
    for row in mits:
        off_ns = row.get("off_ns", 0)
        on_ns = row.get("on_ns", 0)
        budget = row.get("budget_bps", -1)
        ov = _overhead_bps(off_ns, on_ns)
        if row.get("overhead_bps") != ov:
            errors.append(f"mitigation {row.get('id')} overhead_bps mismatch")
        expected_ok = ov is not None and ov <= budget
        if row.get("within_budget") is not expected_ok:
            errors.append(f"mitigation {row.get('id')} within_budget mismatch")
        if not expected_ok:
            all_ok = False

    elysia_rt_ok = bool(rt.get("elysia", {}).get("determinism_pass", False))
    if report.get("all_budgets_ok") is not (all_ok and elysia_rt_ok):
        errors.append("all_budgets_ok mismatch")

    return errors


def render_markdown(report: Mapping[str, Any]) -> str:
    """Render deterministic Markdown tables for the Book and Papers P1-P8."""
    lines = ["# Stage 4 Differential Benchmark Report", ""]
    if report.get("evidence_kind") != "measured-live":
        lines.append(
            f"> NOTICE: Evidence classification is `{report['evidence_kind']}` "
            f"(hardware-blocked: `{str(report['hardware_blocked']).lower()}`, "
            f"tracking: `{report['tracking_ref']}`). Do NOT cite these values as bare-metal measurements."
        )
        lines.append("")

    pmu = report["pmu"]
    lines.extend(
        [
            "## Zen 5 PMU and IBS Telemetry",
            "",
            "| Metric | Linux 7.4 | Elysia |",
            "| --- | ---: | ---: |",
            f"| IPC (milli) | {pmu['linux_ipc_milli']} | {pmu['elysia_ipc_milli']} |",
            f"| L1D miss (ppm) | {pmu['linux_l1d_miss_ppm']} | {pmu['elysia_l1d_miss_ppm']} |",
            f"| LLC miss (ppm) | {pmu['linux_llc_miss_ppm']} | {pmu['elysia_llc_miss_ppm']} |",
            f"| IBS tag rate (ppm) | n/a | {pmu['ibs_tag_rate_ppm']} |",
            "",
            "## Allocators (ElyMalloc vs mimalloc vs glibc)",
            "",
            "| Allocator | Paper | Ops/s | p99 (ns) | RSS (KiB) | Evidence |",
            "| --- | :---: | ---: | ---: | ---: | --- |",
        ]
    )
    for row in report["allocators"]:
        lines.append(
            f"| `{row['competitor']}` | {row['paper']} | {row['ops_per_sec']} "
            f"| {row['p99_alloc_ns']} | {row['rss_kib']} | `{row['evidence']}` |"
        )

    lines.extend(
        [
            "",
            "## Linkers (ElyLD vs mold vs lld)",
            "",
            "| Linker | Paper | Time (ms) | Peak RSS (MiB) | Output (B) | Evidence |",
            "| --- | :---: | ---: | ---: | ---: | --- |",
        ]
    )
    for row in report["linkers"]:
        lines.append(
            f"| `{row['competitor']}` | {row['paper']} | {row['link_time_ms']} "
            f"| {row['peak_rss_mib']} | {row['output_bytes']} | `{row['evidence']}` |"
        )

    lines.extend(
        [
            "",
            "## NVMe ZFS Storage",
            "",
            "| Profile | Paper | Linux IOPS | Elysia IOPS | Delta (bps) | Evidence |",
            "| --- | :---: | ---: | ---: | ---: | --- |",
        ]
    )
    for row in report["storage"]:
        lines.append(
            f"| `{row['profile']}` | {row['paper']} | {row['linux_iops']} "
            f"| {row['elysia_iops']} | {row['delta_bps']} | `{row['evidence']}` |"
        )

    lines.extend(
        [
            "",
            "## Hard-RT Latency Histograms (ns)",
            "",
            "| Target | Samples | p50 | p99 | p99.9 | p99.99 | Max WCET | Deadline | Misses | Pass |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
        ]
    )
    for key, label in (("linux", "linux-7.4-baseline"), ("elysia", "elysia-kernel")):
        s = report["rt_latency"][key]
        lines.append(
            f"| `{label}` | {s['samples']} | {s['p50_ns']} | {s['p99_ns']} | {s['p999_ns']} | {s['p9999_ns']} "
            f"| {s['max_wcet_ns']} | {s['deadline_ns']} | {s['deadline_misses']} | {s['determinism_pass']} |"
        )

    lines.extend(
        [
            "",
            "## Mitigation ON vs OFF Overhead Matrix",
            "",
            f"Profiles: {', '.join(f'`{p}`' for p in report['mitigation_profiles'])}.",
            "",
            "| Mitigation | Paper | OFF (ns) | ON (ns) | Overhead (bps) | Budget (bps) | OK |",
            "| --- | :---: | ---: | ---: | ---: | ---: | :---: |",
        ]
    )
    for row in report["mitigations"]:
        lines.append(
            f"| `{row['id']}` | {row['paper']} | {row['off_ns']} | {row['on_ns']} "
            f"| {row['overhead_bps']} | {row['budget_bps']} | {row['within_budget']} |"
        )

    lines.extend(["", "## Companion Papers Coverage (P1-P8)", "", ", ".join(report["papers"]), ""])
    return "\n".join(lines)


def _dump_json(obj: Mapping[str, Any]) -> str:
    return json.dumps(obj, indent=2, sort_keys=False) + "\n"


def _write_out(out_path: str | None, content: str) -> None:
    if out_path is None:
        sys.stdout.write(content)
        return
    safe = assert_safe_io_path(out_path)
    safe.parent.mkdir(parents=True, exist_ok=True)
    safe.write_text(content, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Elysia Stage 4 differential benchmark harness")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("plan", help="Print benchmark domain plan")
    sub.add_parser("self-test", help="Run deterministic offline self-test")

    p_run = sub.add_parser("run", help="Emit deterministic offline report (rc=2 skipped:hardware-required)")
    p_run.add_argument("--seed", type=int, default=28_666)
    p_run.add_argument("--out", default=None)

    p_val = sub.add_parser("validate", help="Validate a benchmark JSON report")
    p_val.add_argument("--report", required=True)

    p_md = sub.add_parser("emit-markdown", help="Render Markdown tables from a report")
    p_md.add_argument("--report", default=None)
    p_md.add_argument("--seed", type=int, default=28_666)
    p_md.add_argument("--out", default=None)

    args = ap.parse_args(argv)

    try:
        if args.cmd == "plan":
            sys.stdout.write(
                _dump_json(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "evidence_kind": "synthetic-offline",
                        "hardware_blocked": True,
                        "tracking_ref": "DAB-638",
                        "papers": list(REQUIRED_PAPERS),
                        "domains": [
                            "zen5-pmu-ibs",
                            "allocators",
                            "linkers",
                            "nvme-zfs-storage",
                            "rt-latency-histograms",
                            "mitigation-matrix",
                        ],
                    }
                )
            )
            return 0

        if args.cmd == "self-test":
            r1 = build_offline_report(28_666)
            r2 = build_offline_report(28_666)
            errors = validate_report(r1)
            ok = r1 == r2 and not errors and r1["all_budgets_ok"] is True
            sys.stdout.write(_dump_json({"ok": ok, "deterministic": r1 == r2, "errors": errors}))
            return 0 if ok else 1

        if args.cmd == "run":
            report = build_offline_report(args.seed)
            errors = validate_report(report)
            if errors:
                sys.stdout.write(_dump_json({"ok": False, "errors": errors}))
                return 1
            _write_out(args.out, _dump_json(report))
            # Honest incomplete exit code: bare-metal Tier 3 hardware is absent in CI.
            return 2

        if args.cmd == "validate":
            safe = assert_safe_io_path(args.report)
            data = json.loads(safe.read_text(encoding="utf-8"))
            errors = validate_report(data)
            sys.stdout.write(_dump_json({"ok": not errors, "errors": errors}))
            return 0 if not errors else 1

        if args.cmd == "emit-markdown":
            if args.report is not None:
                safe = assert_safe_io_path(args.report)
                data = json.loads(safe.read_text(encoding="utf-8"))
                errors = validate_report(data)
                if errors:
                    sys.stderr.write(_dump_json({"ok": False, "errors": errors}))
                    return 1
            else:
                data = build_offline_report(args.seed)
            _write_out(args.out, render_markdown(data))
            return 0
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(_dump_json({"ok": False, "errors": [str(exc)]}))
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
