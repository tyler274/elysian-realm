#!/usr/bin/env python3
"""Automated cross-ISA differential trace verifier (DAB-3465, Milestone M56.2).

Validates black-box Mode 2 JSON execution traces against clean-room reference
semantics matching elysian-riscv64-model, elysian-aarch64-model, and
elysian-x86-model-oracle using only the Python standard library.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
MASK64 = (1 << 64) - 1
VALID_PRESETS = frozenset(
    {"teaching-5stage", "edge-dual", "mobile-octa", "server-16c-mesh"}
)
VALID_ARCHES = frozenset({"riscv64gc", "riscv64gcv", "aarch64", "x86-64"})
HWPROBE_IMA_FD = 1 << 0
HWPROBE_IMA_C = 1 << 1
HWPROBE_IMA_V = 1 << 2
VALID_SEW = frozenset({8, 16, 32, 64})
VALID_LMUL_SHIFT = {0: 1, 1: 2, 2: 4, 3: 8}
VALID_PAT_TYPES = frozenset({0, 1, 4, 5, 6, 7})


class TraceError(ValueError):
    """Typed verification failure raised on schema or model divergence."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise TraceError(f"duplicate JSON key: {k}")
        out[k] = v
    return out


def load_strict_json(raw: bytes | str) -> dict[str, Any]:
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    parsed = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    if not isinstance(parsed, dict):
        raise TraceError("root JSON value must be an object")
    return parsed


def _is_canonical_x86_va(addr: int) -> bool:
    if addr < 0 or addr > MASK64:
        return False
    top = addr >> 47
    return top == 0 or top == 0x1FFFF


def _verify_rvv_vsetvl(rvv: dict[str, Any]) -> None:
    expected_keys = {"vlen_bits", "elen_bits", "sew_bits", "lmul_code", "avl", "vl"}
    if set(rvv.keys()) != expected_keys:
        raise TraceError("rvv keys mismatch")
    vlen = rvv["vlen_bits"]
    elen = rvv["elen_bits"]
    sew = rvv["sew_bits"]
    lmul_code = rvv["lmul_code"]
    avl = rvv["avl"]
    vl = rvv["vl"]
    if elen < 32 or elen > 64 or (elen & (elen - 1)) != 0:
        raise TraceError("invalid RVV ELEN")
    if vlen < elen or vlen > 65536 or (vlen & (vlen - 1)) != 0:
        raise TraceError("invalid RVV VLEN")
    if sew not in VALID_SEW or sew > elen:
        raise TraceError("invalid RVV SEW")
    if lmul_code not in VALID_LMUL_SHIFT:
        raise TraceError("unsupported RVV LMUL code")
    vlmax = (vlen * VALID_LMUL_SHIFT[lmul_code]) // sew
    expected_vl = min(avl, vlmax)
    if vl != expected_vl:
        raise TraceError(f"RVV vsetvl mismatch: expected vl={expected_vl}, got {vl}")


def _classify_rv64_word(word: int) -> str:
    if word == 0x00000073:
        return "ecall"
    if (word & 0x7F) == 0x0F:
        return "barrier"
    if (word & 0x7F) in (0x13, 0x1B, 0x17, 0x33, 0x37, 0x3B):
        return "alu"
    if (word & 0x7F) in (0x63, 0x67, 0x6F):
        return "branch"
    return "unknown"


def _rv64_expected_class(kind: str) -> str:
    if kind in ("addi", "add", "sub", "lui", "auipc"):
        return "alu"
    if kind in ("jal", "beq", "bne"):
        return "branch"
    if kind in ("fence", "sfence.vma"):
        return "barrier"
    if kind == "ecall":
        return "ecall"
    return "unknown"


def verify_rv64_trace(trace: dict[str, Any]) -> str:
    arch = trace["arch"]
    ima_ext = trace.get("hwprobe_ima_ext_0", 0)
    required_bits = HWPROBE_IMA_FD | HWPROBE_IMA_C
    if arch == "riscv64gcv":
        required_bits |= HWPROBE_IMA_V
        if "rvv" not in trace:
            raise TraceError("riscv64gcv trace missing rvv block")
        _verify_rvv_vsetvl(trace["rvv"])
    elif ima_ext & HWPROBE_IMA_V:
        raise TraceError("riscv64gc trace must not advertise HWPROBE_IMA_V")
    if (ima_ext & required_bits) != required_bits:
        raise TraceError("hwprobe_ima_ext_0 missing required ISA bits")

    regs = [0] * 32
    pc = trace["initial_pc"]
    if (pc & 1) != 0:
        raise TraceError("initial RV64 PC unaligned")

    step_keys = {
        "seq", "pc", "insn_word", "kind", "rd", "rs1", "rs2",
        "imm", "next_pc", "rd_value", "sp", "ecall_raised",
    }
    steps = trace["steps"]
    if not steps:
        raise TraceError("empty trace")

    for idx, step in enumerate(steps):
        if set(step.keys()) != step_keys:
            raise TraceError(f"step {idx}: unexpected keys")
        if step["seq"] != idx:
            raise TraceError(f"step {idx}: non-monotonic seq {step['seq']}")
        if (step["sp"] & 15) != 0:
            raise TraceError(f"step {idx}: unaligned sp")
        if step["pc"] != pc:
            raise TraceError(f"step {idx}: pc mismatch {step['pc']} != {pc}")
        kind = step["kind"]
        word = step["insn_word"]
        if word != 0 and _classify_rv64_word(word) != _rv64_expected_class(kind):
            raise TraceError(f"step {idx}: insn_word class mismatch")
        rd, rs1, rs2, imm = step["rd"], step["rs1"], step["rs2"], step["imm"]
        if not (0 <= rd < 32 and 0 <= rs1 < 32 and 0 <= rs2 < 32):
            raise TraceError(f"step {idx}: register out of range")
        ecall = False
        writes_rd = False
        if kind == "addi":
            if not (-2048 <= imm <= 2047):
                raise TraceError(f"step {idx}: addi imm out of range")
            val = (regs[rs1] + imm) & MASK64
            if rd != 0:
                regs[rd] = val
            pc = (pc + 4) & MASK64
            writes_rd = True
        elif kind == "add":
            val = (regs[rs1] + regs[rs2]) & MASK64
            if rd != 0:
                regs[rd] = val
            pc = (pc + 4) & MASK64
            writes_rd = True
        elif kind == "sub":
            val = (regs[rs1] - regs[rs2]) & MASK64
            if rd != 0:
                regs[rd] = val
            pc = (pc + 4) & MASK64
            writes_rd = True
        elif kind == "fence":
            pc = (pc + 4) & MASK64
        elif kind == "ecall":
            ecall = True
        else:
            raise TraceError(f"step {idx}: unsupported rv64 kind {kind}")

        if step["ecall_raised"] is not ecall:
            raise TraceError(f"step {idx}: ecall outcome mismatch")
        if step["next_pc"] != pc:
            raise TraceError(f"step {idx}: next_pc mismatch {step['next_pc']} != {pc}")
        if writes_rd and regs[rd] != step["rd_value"]:
            raise TraceError(
                f"step {idx}: rd x{rd} mismatch {step['rd_value']} != {regs[rd]}"
            )
    payload = json.dumps({"name": trace["name"], "pc": pc, "regs": regs}, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def verify_aarch64_trace(trace: dict[str, Any]) -> str:
    regs = [0] * 31
    pc = trace["initial_pc"]
    if (pc & 3) != 0:
        raise TraceError("initial AArch64 PC must be 4-byte aligned")
    step_keys = {"seq", "pc", "kind", "rd", "rs1", "rs2", "imm", "next_pc", "rd_value", "sp", "trapped"}
    steps = trace["steps"]
    if not steps:
        raise TraceError("empty trace")
    for idx, step in enumerate(steps):
        if set(step.keys()) != step_keys:
            raise TraceError(f"step {idx}: unexpected keys")
        if step["seq"] != idx:
            raise TraceError(f"step {idx}: non-monotonic seq")
        if (step["sp"] & 15) != 0:
            raise TraceError(f"step {idx}: AAPCS64 sp must be 16-byte aligned")
        if step["pc"] != pc:
            raise TraceError(f"step {idx}: pc mismatch")
        kind = step["kind"]
        rd, rs1, imm = step["rd"], step["rs1"], step["imm"]
        if not (0 <= rd < 31 and 0 <= rs1 < 31):
            raise TraceError(f"step {idx}: register out of range")
        trapped = False
        writes_rd = False
        if kind == "bti_c":
            pc = (pc + 4) & MASK64
        elif kind == "movz":
            regs[rd] = imm & MASK64
            pc = (pc + 4) & MASK64
            writes_rd = True
        elif kind == "add_imm":
            regs[rd] = (regs[rs1] + imm) & MASK64
            pc = (pc + 4) & MASK64
            writes_rd = True
        elif kind == "svc":
            trapped = True
        else:
            raise TraceError(f"step {idx}: unsupported aarch64 kind {kind}")
        if step["trapped"] is not trapped:
            raise TraceError(f"step {idx}: trap mismatch")
        if step["next_pc"] != pc:
            raise TraceError(f"step {idx}: next_pc mismatch")
        if writes_rd and regs[rd] != step["rd_value"]:
            raise TraceError(f"step {idx}: rd mismatch")
    payload = json.dumps({"name": trace["name"], "pc": pc, "regs": regs}, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def verify_x86_64_trace(trace: dict[str, Any]) -> str:
    pc = trace["initial_pc"]
    cr3 = trace["cr3_pa"]
    pat = trace["pat_types"]
    if not _is_canonical_x86_va(pc):
        raise TraceError("initial x86-64 PC non-canonical")
    if (cr3 & 0xFFF) != 0:
        raise TraceError("x86-64 CR3 must be 4 KiB aligned")
    if len(pat) != 8 or any(p not in VALID_PAT_TYPES for p in pat):
        raise TraceError("invalid IA32_PAT encoding")
    regs = [0] * 16
    step_keys = {"seq", "pc", "kind", "rd", "rs1", "rs2", "imm", "next_pc", "rd_value", "sp", "trapped"}
    steps = trace["steps"]
    if not steps:
        raise TraceError("empty trace")
    for idx, step in enumerate(steps):
        if set(step.keys()) != step_keys:
            raise TraceError(f"step {idx}: unexpected keys")
        if step["seq"] != idx:
            raise TraceError(f"step {idx}: non-monotonic seq")
        if not _is_canonical_x86_va(step["pc"]) or not _is_canonical_x86_va(step["next_pc"]):
            raise TraceError(f"step {idx}: non-canonical x86-64 VA")
        if not _is_canonical_x86_va(step["sp"]) or (step["sp"] & 15) != 0:
            raise TraceError(f"step {idx}: invalid x86-64 rsp")
        if step["pc"] != pc:
            raise TraceError(f"step {idx}: pc mismatch")
        kind = step["kind"]
        rd, rs1, imm = step["rd"], step["rs1"], step["imm"]
        if not (0 <= rd < 16 and 0 <= rs1 < 16):
            raise TraceError(f"step {idx}: register out of range")
        trapped = False
        writes_rd = False
        if kind == "mov_imm":
            regs[rd] = imm & MASK64
            pc = (pc + 7) & MASK64
            writes_rd = True
        elif kind == "add_imm":
            regs[rd] = (regs[rs1] + imm) & MASK64
            pc = (pc + 7) & MASK64
            writes_rd = True
        elif kind == "syscall":
            trapped = True
        else:
            raise TraceError(f"step {idx}: unsupported x86-64 kind {kind}")
        if step["trapped"] is not trapped:
            raise TraceError(f"step {idx}: trap mismatch")
        if step["next_pc"] != pc:
            raise TraceError(f"step {idx}: next_pc mismatch")
        if writes_rd and regs[rd] != step["rd_value"]:
            raise TraceError(f"step {idx}: rd mismatch")
    payload = json.dumps({"name": trace["name"], "pc": pc, "cr3": cr3, "regs": regs}, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def verify_trace_bundle(doc: dict[str, Any]) -> dict[str, Any]:
    if set(doc.keys()) != {"schema_version", "traces"}:
        raise TraceError("unexpected top-level keys")
    if doc["schema_version"] != SCHEMA_VERSION:
        raise TraceError("unsupported schema_version")
    traces = doc["traces"]
    if not isinstance(traces, list) or not traces:
        raise TraceError("traces must be a non-empty list")
    results = []
    for trace in traces:
        preset = trace.get("preset")
        arch = trace.get("arch")
        if preset not in VALID_PRESETS:
            raise TraceError(f"invalid preset: {preset}")
        if arch not in VALID_ARCHES:
            raise TraceError(f"invalid arch: {arch}")
        if arch in ("riscv64gc", "riscv64gcv"):
            digest = verify_rv64_trace(trace)
        elif arch == "aarch64":
            digest = verify_aarch64_trace(trace)
        else:
            digest = verify_x86_64_trace(trace)
        results.append({"name": trace["name"], "arch": arch, "steps": len(trace["steps"]), "sha256": digest})
    return {"schema_version": SCHEMA_VERSION, "verified": len(results), "results": results}


def run_self_test() -> dict[str, Any]:
    fixture = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "simpipe_diff_traces.json"
    doc = load_strict_json(fixture.read_bytes())
    summary = verify_trace_bundle(doc)
    assert summary["verified"] == 4

    # Negative controls: every mismatch class must fail closed.
    bad_dup = b'{"schema_version":1,"schema_version":1,"traces":[]}'
    try:
        load_strict_json(bad_dup)
    except TraceError:
        pass
    else:
        raise AssertionError("duplicate key was not rejected")

    bad_rd = json.loads(fixture.read_text(encoding="utf-8"))
    bad_rd["traces"][0]["steps"][3]["rd_value"] = 42
    try:
        verify_trace_bundle(bad_rd)
    except TraceError:
        pass
    else:
        raise AssertionError("RV64 x0 drift was not rejected")

    bad_rvv = json.loads(fixture.read_text(encoding="utf-8"))
    bad_rvv["traces"][1]["rvv"]["vl"] = 99
    try:
        verify_trace_bundle(bad_rvv)
    except TraceError:
        pass
    else:
        raise AssertionError("RVV vsetvl mismatch was not rejected")

    bad_sp = json.loads(fixture.read_text(encoding="utf-8"))
    bad_sp["traces"][2]["steps"][1]["sp"] = 32776
    try:
        verify_trace_bundle(bad_sp)
    except TraceError:
        pass
    else:
        raise AssertionError("AArch64 unaligned sp was not rejected")

    bad_va = json.loads(fixture.read_text(encoding="utf-8"))
    bad_va["traces"][3]["steps"][0]["pc"] = 0x0001000000000000
    try:
        verify_trace_bundle(bad_va)
    except TraceError:
        pass
    else:
        raise AssertionError("x86-64 non-canonical VA was not rejected")

    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cross-ISA differential trace verifier")
    parser.add_argument("--self-test", action="store_true", help="Run fixture + fault-injection controls")
    parser.add_argument("--traces", type=Path, help="Path to JSON trace bundle")
    args = parser.parse_args(argv)
    if args.self_test:
        summary = run_self_test()
        print(json.dumps(summary, sort_keys=True))
        return 0
    if args.traces is not None:
        doc = load_strict_json(args.traces.read_bytes())
        summary = verify_trace_bundle(doc)
        print(json.dumps(summary, sort_keys=True))
        return 0
    parser.error("specify --self-test or --traces PATH")
    return 2


if __name__ == "__main__":
    sys.exit(main())
