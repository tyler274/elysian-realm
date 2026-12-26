#!/usr/bin/env python3
"""Opt-in external differential oracle comparing clean-room SASS decode IR
against user-installed ``cuobjdump`` or ``nvdisasm`` binaries.

This script lives strictly outside all Rust compiler crates. It never bundles,
downloads, or commits NVIDIA binaries or proprietary SASS dumps. When external
NVIDIA CLI tools are absent, it honestly reports ``env-blocked`` status.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
from typing import Any

ALLOWED_EXTERNAL_TOOLS = frozenset({"cuobjdump", "nvdisasm"})
ALLOWED_ARCHS = frozenset({"sm_75", "sm_80", "sm_89", "sm_90"})
MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_FIXTURE_BYTES = 1 * 1024 * 1024
DEFAULT_TIMEOUT_S = 10.0

_ADDR_PREFIX_RE = re.compile(r"^/\*\s*(?:0x)?[0-9a-fA-F]+\s*\*/\s*")
_PRED_RE = re.compile(r"^(@!?U?P\d+)\s+")
_MNEMONIC_RE = re.compile(r"^([A-Z][A-Z0-9_.]*)\s*(.*)$")


class OracleError(ValueError):
    """Fail-closed validation or execution error raised by the oracle."""


def validate_safe_path(raw: str, *, must_exist: bool = True, max_bytes: int = MAX_INPUT_BYTES) -> pathlib.Path:
    """Validates a caller-supplied path against traversal, flags, and control bytes."""
    if not raw or len(raw) > 512:
        raise OracleError("invalid path length")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise OracleError("control character in path")
    if raw.startswith("-"):
        raise OracleError("option-like path rejected")
    parts = pathlib.PurePath(raw).parts
    if ".." in parts:
        raise OracleError("parent directory traversal rejected")
    path = pathlib.Path(raw)
    if must_exist:
        if path.is_symlink():
            raise OracleError("symlink input rejected")
        if not path.is_file():
            raise OracleError("input path is not a regular file")
        if path.stat().st_size > max_bytes:
            raise OracleError("input file exceeds size ceiling")
    return path


def probe_external_tool(tool_name: str) -> dict[str, Any]:
    """Probes PATH for an allowed user-installed NVIDIA CLI tool."""
    if tool_name not in ALLOWED_EXTERNAL_TOOLS:
        raise OracleError(f"unsupported external tool: {tool_name}")
    resolved = shutil.which(tool_name)
    if resolved is None:
        return {
            "tool": tool_name,
            "status": "env-blocked",
            "present": False,
            "reason": f"[env-blocked] user-installed {tool_name} not found on PATH",
        }
    return {
        "tool": tool_name,
        "status": "available",
        "present": True,
        "resolved_name": pathlib.Path(resolved).name,
    }


def normalize_sass_line(line: str) -> dict[str, Any] | None:
    """Normalizes a single disassembly line into predicate, opcode, and operands."""
    stripped = line.split("//", 1)[0].split("#", 1)[0].strip()
    if not stripped or stripped.startswith("."):
        return None
    stripped = _ADDR_PREFIX_RE.sub("", stripped).strip()
    stripped = stripped.rstrip(";").strip()
    if not stripped:
        return None

    predicate = None
    pm = _PRED_RE.match(stripped)
    if pm:
        predicate = pm.group(1)
        stripped = stripped[pm.end() :].strip()

    mm = _MNEMONIC_RE.match(stripped)
    if not mm:
        return None
    opcode = mm.group(1)
    ops_raw = mm.group(2).strip()
    operands = [op.strip() for op in ops_raw.split(",") if op.strip()] if ops_raw else []
    return {
        "predicate": predicate,
        "opcode": opcode,
        "operands": operands,
    }


def parse_disasm_text(text: str) -> list[dict[str, Any]]:
    """Parses bounded disassembly text into normalized instruction records."""
    if len(text.encode("utf-8")) > MAX_OUTPUT_BYTES:
        raise OracleError("disassembly text exceeds output size ceiling")
    out: list[dict[str, Any]] = []
    for line in text.splitlines():
        rec = normalize_sass_line(line)
        if rec is not None:
            out.append(rec)
    return out


def compare_instruction_streams(
    reference: list[dict[str, Any]],
    candidate: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compares normalized reference and candidate instruction streams."""
    common = min(len(reference), len(candidate))
    exact_matches = 0
    mismatches: list[dict[str, Any]] = []

    for idx in range(common):
        r = reference[idx]
        c = candidate[idx]
        if (
            r.get("predicate") == c.get("predicate")
            and r.get("opcode") == c.get("opcode")
            and r.get("operands") == c.get("operands")
        ):
            exact_matches += 1
        else:
            kind = "opcode_mismatch" if r.get("opcode") != c.get("opcode") else "operand_or_pred_mismatch"
            mismatches.append(
                {
                    "index": idx,
                    "kind": kind,
                    "reference": r,
                    "candidate": c,
                }
            )

    missing_in_candidate = max(0, len(reference) - len(candidate))
    extra_in_candidate = max(0, len(candidate) - len(reference))
    total_ref = len(reference)
    match_rate = round(exact_matches / total_ref, 6) if total_ref > 0 else 1.0
    status = "pass" if (not mismatches and missing_in_candidate == 0 and extra_in_candidate == 0) else "mismatch"

    return {
        "status": status,
        "reference_count": total_ref,
        "candidate_count": len(candidate),
        "exact_matches": exact_matches,
        "mismatch_count": len(mismatches),
        "missing_in_candidate": missing_in_candidate,
        "extra_in_candidate": extra_in_candidate,
        "match_rate": match_rate,
        "mismatches": mismatches,
    }


def run_external_tool(
    tool_name: str,
    input_path: str,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    _tool_override: str | None = None,
) -> dict[str, Any]:
    """Runs an allowlisted external disassembler with strict bounds and ``shell=False``."""
    if tool_name not in ALLOWED_EXTERNAL_TOOLS:
        raise OracleError(f"unsupported external tool: {tool_name}")
    if timeout_s <= 0.0 or timeout_s > 60.0:
        raise OracleError("timeout_s out of bounds (0, 60]")
    safe_input = validate_safe_path(input_path, must_exist=True, max_bytes=MAX_INPUT_BYTES)

    if _tool_override is not None:
        exe = str(validate_safe_path(_tool_override, must_exist=True, max_bytes=MAX_INPUT_BYTES))
    else:
        found = shutil.which(tool_name)
        if found is None:
            return {
                "tool": tool_name,
                "status": "env-blocked",
                "reason": f"[env-blocked] user-installed {tool_name} not found on PATH",
                "instructions": [],
            }
        exe = found

    args = [exe, "--dump-sass", "--", str(safe_input)] if tool_name == "cuobjdump" else [exe, "--", str(safe_input)]
    try:
        proc = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            timeout=timeout_s,
            check=False,
            env={"PATH": os.environ.get("PATH", ""), "LC_ALL": "C"},
        )
    except subprocess.TimeoutExpired as exc:
        raise OracleError(f"{tool_name} timed out after {timeout_s}s") from exc

    if len(proc.stdout) > MAX_OUTPUT_BYTES or len(proc.stderr) > MAX_OUTPUT_BYTES:
        raise OracleError(f"{tool_name} output exceeded {MAX_OUTPUT_BYTES} bytes")
    if proc.returncode != 0:
        raise OracleError(f"{tool_name} exited with code {proc.returncode}")

    text = proc.stdout.decode("utf-8", errors="replace")
    return {
        "tool": tool_name,
        "status": "ok",
        "instructions": parse_disasm_text(text),
    }


def evaluate_synthetic_fixture(fixture_path: str) -> dict[str, Any]:
    """Evaluates clean-room synthetic micro-kernel differential cases."""
    safe_path = validate_safe_path(fixture_path, must_exist=True, max_bytes=MAX_FIXTURE_BYTES)
    data = json.loads(safe_path.read_text(encoding="utf-8"))
    if data.get("schema") != "elysian-sass-diff-synthetic/v1":
        raise OracleError("unexpected synthetic fixture schema")

    cases_out: dict[str, Any] = {}
    cases_passed = 0
    cases_failed = 0
    total_instructions = 0

    for case in data.get("cases", []):
        name = case["name"]
        arch = case["arch"]
        if arch not in ALLOWED_ARCHS:
            raise OracleError(f"unsupported synthetic arch: {arch}")
        ref = parse_disasm_text("\n".join(case["reference_lines"]))
        cand = parse_disasm_text("\n".join(case["candidate_lines"]))
        diff = compare_instruction_streams(ref, cand)
        expected_status = case.get("expected_status", "pass")
        ok = diff["status"] == expected_status
        if ok:
            cases_passed += 1
        else:
            cases_failed += 1
        total_instructions += len(ref)
        cases_out[name] = {
            "arch": arch,
            "expected_status": expected_status,
            "observed_status": diff["status"],
            "assertion_ok": ok,
            "reference_count": diff["reference_count"],
            "exact_matches": diff["exact_matches"],
            "mismatch_count": diff["mismatch_count"],
            "match_rate": diff["match_rate"],
        }

    return {
        "schema": "elysian-sass-decode-baseline/v1",
        "ticket": "DAB-1605",
        "milestone": "M33",
        "external_oracles": {
            "cuobjdump": probe_external_tool("cuobjdump"),
            "nvdisasm": probe_external_tool("nvdisasm"),
        },
        "synthetic_suite": {
            "fixture": str(pathlib.PurePosixPath("tests/fixtures/sass_diff_synthetic.json")),
            "case_count": len(cases_out),
            "cases_passed": cases_passed,
            "cases_failed": cases_failed,
            "total_reference_instructions": total_instructions,
            "cases": cases_out,
        },
        "proprietary_vendor_tables_included": False,
        "nvidia_binaries_committed": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Opt-in external SASS differential oracle.")
    parser.add_argument(
        "--synthetic-fixture",
        default="tests/fixtures/sass_diff_synthetic.json",
        help="Path to clean-room synthetic micro-kernel fixture JSON.",
    )
    parser.add_argument(
        "--baseline-out",
        default="",
        help="Optional output path to write the JSON baseline report.",
    )
    parser.add_argument(
        "--probe-only",
        action="store_true",
        help="Only probe PATH for cuobjdump/nvdisasm and print JSON.",
    )
    parser.add_argument(
        "--exec-oracle",
        choices=sorted(ALLOWED_EXTERNAL_TOOLS),
        default=None,
        help="Opt-in execution of a user-installed external disassembler.",
    )
    parser.add_argument(
        "--input-cubin",
        default="",
        help="Path to user-supplied CUBIN for --exec-oracle.",
    )
    args = parser.parse_args(argv)

    try:
        if args.probe_only:
            payload = {
                "cuobjdump": probe_external_tool("cuobjdump"),
                "nvdisasm": probe_external_tool("nvdisasm"),
            }
            print(json.dumps(payload, indent=2))
            return 0

        if args.exec_oracle is not None:
            if not args.input_cubin:
                raise OracleError("--input-cubin is required with --exec-oracle")
            result = run_external_tool(args.exec_oracle, args.input_cubin)
            print(json.dumps(result, indent=2))
            return 0 if result["status"] in ("ok", "env-blocked") else 1

        report = evaluate_synthetic_fixture(args.synthetic_fixture)
        rendered = json.dumps(report, indent=2) + "\n"
        if args.baseline_out:
            out_path = validate_safe_path(args.baseline_out, must_exist=False)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 0 if report["synthetic_suite"]["cases_failed"] == 0 else 1
    except OracleError as exc:
        print(json.dumps({"status": "error", "error": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
