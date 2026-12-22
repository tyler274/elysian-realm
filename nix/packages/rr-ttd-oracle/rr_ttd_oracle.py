#!/usr/bin/env python3
"""Least-privilege unprivileged RR/UDB policy verifier and replay oracle.

Validates the declarative `elysian.debugging.unprivilegedRr` policy contract
(`exclude_kernel = 1`, `exclude_hv = 1`, `PR_SET_DUMPABLE == 1`, same-UID
descendant-only ptrace, SUID/SGID refusal, and unconditional denial on
`eac-lockdown` protected targets) and runs a deterministic record and
reverse-replay model oracle (`reverse-next`, `reverse-continue`,
`reverse-finish`) with SHA-256 trace integrity verification.

Pure Python standard library; zero root privileges, zero host device access,
and zero external binaries required.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import sys
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

POLICY_SCHEMA = "elysian-unpriv-rr-policy/v1"
REPORT_SCHEMA = "elysian-rr-ttd-oracle/v1"

ALLOWED_EVENTS = frozenset(
    {
        "rcb_retired_cond_branches",
        "branches",
        "instructions",
    }
)

FORBIDDEN_GROUPS = frozenset({"", "root", "wheel"})


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_strict_bool(value: Any) -> bool:
    return isinstance(value, bool)


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    code: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "code": self.code,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class UnprivRrPolicy:
    schema: str = POLICY_SCHEMA
    group: str = "elysian-ttd"
    require_group_membership: bool = True
    perf_event_paranoid: int = 1
    ptrace_scope: int = 1
    exclude_kernel: int = 1
    exclude_hv: int = 1
    require_pr_set_dumpable: int = 1
    ptrace_relation: str = "same-uid-descendant"
    deny_suid_sgid: bool = True
    deny_elevated_caps: bool = True
    eac_lockdown_action: str = "deny"
    max_trace_bytes: int = 1024 * 1024 * 1024
    max_sample_period: int = 10_000_000
    allowed_events: tuple[str, ...] = (
        "rcb_retired_cond_branches",
        "branches",
        "instructions",
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "group": self.group,
            "require_group_membership": self.require_group_membership,
            "perf_event_paranoid": self.perf_event_paranoid,
            "ptrace_scope": self.ptrace_scope,
            "exclude_kernel": self.exclude_kernel,
            "exclude_hv": self.exclude_hv,
            "require_pr_set_dumpable": self.require_pr_set_dumpable,
            "ptrace_relation": self.ptrace_relation,
            "deny_suid_sgid": self.deny_suid_sgid,
            "deny_elevated_caps": self.deny_elevated_caps,
            "eac_lockdown_action": self.eac_lockdown_action,
            "max_trace_bytes": self.max_trace_bytes,
            "max_sample_period": self.max_sample_period,
            "allowed_events": list(self.allowed_events),
        }


def parse_policy(raw: Mapping[str, Any]) -> tuple[UnprivRrPolicy | None, PolicyDecision]:
    """Parse and strictly validate an unprivileged RR/UDB policy dictionary."""
    if not isinstance(raw, Mapping):
        return None, PolicyDecision(False, "invalid-policy", "policy must be a JSON object")
    if raw.get("schema") != POLICY_SCHEMA:
        return None, PolicyDecision(
            False, "invalid-schema", f"expected schema {POLICY_SCHEMA!r}"
        )

    group = raw.get("group")
    if not isinstance(group, str) or group in FORBIDDEN_GROUPS:
        return None, PolicyDecision(
            False,
            "forbidden-group",
            "group must be a non-empty dedicated unprivileged group (not root/wheel)",
        )

    req_group = raw.get("require_group_membership", True)
    if not _is_strict_bool(req_group):
        return None, PolicyDecision(
            False, "invalid-policy", "require_group_membership must be boolean"
        )

    paranoid = raw.get("perf_event_paranoid")
    if not _is_strict_int(paranoid) or paranoid < 1 or paranoid > 4:
        return None, PolicyDecision(
            False,
            "unsafe-perf-paranoid",
            "perf_event_paranoid must be an integer in [1, 4]",
        )

    ptrace_scope = raw.get("ptrace_scope")
    if not _is_strict_int(ptrace_scope) or ptrace_scope < 1 or ptrace_scope > 3:
        return None, PolicyDecision(
            False,
            "unsafe-ptrace-scope",
            "ptrace_scope must be an integer in [1, 3]",
        )

    excl_k = raw.get("exclude_kernel")
    if not _is_strict_int(excl_k) or excl_k != 1:
        return None, PolicyDecision(
            False,
            "exclude-kernel-required",
            "policy must enforce exclude_kernel == 1",
        )

    excl_hv = raw.get("exclude_hv")
    if not _is_strict_int(excl_hv) or excl_hv != 1:
        return None, PolicyDecision(
            False,
            "exclude-hv-required",
            "policy must enforce exclude_hv == 1",
        )

    dumpable = raw.get("require_pr_set_dumpable")
    if not _is_strict_int(dumpable) or dumpable != 1:
        return None, PolicyDecision(
            False,
            "dumpable-required",
            "policy must enforce require_pr_set_dumpable == 1",
        )

    if raw.get("ptrace_relation") != "same-uid-descendant":
        return None, PolicyDecision(
            False,
            "unsafe-ptrace-relation",
            "ptrace_relation must be 'same-uid-descendant'",
        )

    deny_suid = raw.get("deny_suid_sgid")
    if not _is_strict_bool(deny_suid) or not deny_suid:
        return None, PolicyDecision(
            False, "suid-deny-required", "deny_suid_sgid must be true"
        )

    deny_caps = raw.get("deny_elevated_caps")
    if not _is_strict_bool(deny_caps) or not deny_caps:
        return None, PolicyDecision(
            False, "caps-deny-required", "deny_elevated_caps must be true"
        )

    if raw.get("eac_lockdown_action") != "deny":
        return None, PolicyDecision(
            False,
            "eac-lockdown-deny-required",
            "eac_lockdown_action must be 'deny'",
        )

    max_trace_bytes = raw.get("max_trace_bytes")
    if not _is_strict_int(max_trace_bytes) or max_trace_bytes <= 0:
        return None, PolicyDecision(
            False, "invalid-trace-limit", "max_trace_bytes must be a positive integer"
        )

    max_sample_period = raw.get("max_sample_period")
    if not _is_strict_int(max_sample_period) or max_sample_period <= 0:
        return None, PolicyDecision(
            False,
            "invalid-sample-period",
            "max_sample_period must be a positive integer",
        )

    events = raw.get("allowed_events")
    if (
        not isinstance(events, list)
        or not events
        or not all(isinstance(e, str) and e in ALLOWED_EVENTS for e in events)
    ):
        return None, PolicyDecision(
            False,
            "invalid-events",
            f"allowed_events must be a non-empty subset of {sorted(ALLOWED_EVENTS)}",
        )

    policy = UnprivRrPolicy(
        schema=POLICY_SCHEMA,
        group=group,
        require_group_membership=req_group,
        perf_event_paranoid=paranoid,
        ptrace_scope=ptrace_scope,
        exclude_kernel=excl_k,
        exclude_hv=excl_hv,
        require_pr_set_dumpable=dumpable,
        ptrace_relation="same-uid-descendant",
        deny_suid_sgid=deny_suid,
        deny_elevated_caps=deny_caps,
        eac_lockdown_action="deny",
        max_trace_bytes=max_trace_bytes,
        max_sample_period=max_sample_period,
        allowed_events=tuple(events),
    )
    return policy, PolicyDecision(True, "ok", "policy valid")


def check_pmu_request(policy: UnprivRrPolicy, req: Mapping[str, Any]) -> PolicyDecision:
    """Enforce least-privilege PMU/RCB scoping rules (fail-closed)."""
    if not isinstance(req, Mapping):
        return PolicyDecision(False, "invalid-request", "PMU request must be an object")

    caller_groups = req.get("caller_groups")
    if not isinstance(caller_groups, list) or not all(
        isinstance(g, str) for g in caller_groups
    ):
        return PolicyDecision(
            False, "invalid-caller-groups", "caller_groups must be a list of strings"
        )
    if policy.require_group_membership and policy.group not in caller_groups:
        return PolicyDecision(
            False,
            "missing-ttd-group",
            f"caller is not a member of group {policy.group!r}",
        )

    event_type = req.get("event_type")
    if not isinstance(event_type, str) or event_type not in policy.allowed_events:
        return PolicyDecision(
            False,
            "disallowed-pmu-event",
            f"event_type {event_type!r} is not allowed for unprivileged RCB tracing",
        )

    excl_k = req.get("exclude_kernel")
    if not _is_strict_int(excl_k) or excl_k != 1:
        return PolicyDecision(
            False,
            "kernel-pmu-denied",
            "exclude_kernel must be strictly 1 (no kernel PMU sampling)",
        )

    excl_hv = req.get("exclude_hv")
    if not _is_strict_int(excl_hv) or excl_hv != 1:
        return PolicyDecision(
            False,
            "hv-pmu-denied",
            "exclude_hv must be strictly 1 (no hypervisor PMU sampling)",
        )

    sample_kernel_ips = req.get("sample_kernel_ips")
    if not _is_strict_bool(sample_kernel_ips) or sample_kernel_ips:
        return PolicyDecision(
            False,
            "kernel-ip-sampling-denied",
            "sample_kernel_ips must be strictly false",
        )

    period = req.get("sample_period")
    if not _is_strict_int(period) or period <= 0 or period > policy.max_sample_period:
        return PolicyDecision(
            False,
            "invalid-sample-period",
            f"sample_period must be in [1, {policy.max_sample_period}]",
        )

    require_root = req.get("requires_root", False)
    if not _is_strict_bool(require_root) or require_root:
        return PolicyDecision(
            False,
            "root-required-denied",
            "unprivileged RR/UDB wrapper refuses operations requiring root",
        )

    return PolicyDecision(True, "ok", "PMU/RCB request permitted under least-privilege policy")


def check_attach_request(
    policy: UnprivRrPolicy, req: Mapping[str, Any]
) -> PolicyDecision:
    """Enforce same-UID descendant-only ptrace, dumpable==1, and eac-lockdown denial."""
    if not isinstance(req, Mapping):
        return PolicyDecision(
            False, "invalid-request", "attach request must be an object"
        )

    caller_uid = req.get("caller_uid")
    target_uid = req.get("target_uid")
    caller_pid = req.get("caller_pid")
    target_pid = req.get("target_pid")
    if not (
        _is_strict_int(caller_uid)
        and _is_strict_int(target_uid)
        and _is_strict_int(caller_pid)
        and _is_strict_int(target_pid)
    ):
        return PolicyDecision(
            False, "invalid-identity", "UID and PID fields must be strict integers"
        )
    if caller_uid < 0 or target_uid < 0 or caller_pid <= 0 or target_pid <= 0:
        return PolicyDecision(
            False, "invalid-identity", "UID must be >= 0 and PID must be > 0"
        )

    caller_groups = req.get("caller_groups")
    if not isinstance(caller_groups, list) or not all(
        isinstance(g, str) for g in caller_groups
    ):
        return PolicyDecision(
            False, "invalid-caller-groups", "caller_groups must be a list of strings"
        )
    if policy.require_group_membership and policy.group not in caller_groups:
        return PolicyDecision(
            False,
            "missing-ttd-group",
            f"caller is not a member of group {policy.group!r}",
        )

    eac_lockdown = req.get("target_eac_lockdown")
    if not _is_strict_bool(eac_lockdown):
        return PolicyDecision(
            False, "invalid-lockdown-flag", "target_eac_lockdown must be strict boolean"
        )
    if eac_lockdown:
        return PolicyDecision(
            False,
            "eac-lockdown-protected",
            "target is protected by eac-lockdown and cannot be traced",
        )

    is_suid = req.get("target_is_suid")
    is_sgid = req.get("target_is_sgid")
    if not (_is_strict_bool(is_suid) and _is_strict_bool(is_sgid)):
        return PolicyDecision(
            False, "invalid-suid-flag", "target_is_suid/target_is_sgid must be booleans"
        )
    if policy.deny_suid_sgid and (is_suid or is_sgid):
        return PolicyDecision(
            False,
            "suid-sgid-denied",
            "SUID/SGID targets are unconditionally denied",
        )

    elevated_caps = req.get("target_has_elevated_caps")
    if not _is_strict_bool(elevated_caps):
        return PolicyDecision(
            False,
            "invalid-caps-flag",
            "target_has_elevated_caps must be strict boolean",
        )
    if policy.deny_elevated_caps and elevated_caps:
        return PolicyDecision(
            False,
            "elevated-caps-denied",
            "targets carrying elevated capabilities are denied",
        )

    dumpable = req.get("target_dumpable")
    if not _is_strict_int(dumpable) or dumpable != policy.require_pr_set_dumpable:
        return PolicyDecision(
            False,
            "non-dumpable-target",
            "target PR_SET_DUMPABLE must be strictly 1 (refuses 0 and 2/suidsafe)",
        )

    if caller_uid != target_uid:
        return PolicyDecision(
            False,
            "cross-uid-denied",
            "cross-UID ptrace attach is unconditionally denied",
        )

    is_descendant = req.get("target_is_descendant")
    if not _is_strict_bool(is_descendant):
        return PolicyDecision(
            False,
            "invalid-descendant-flag",
            "target_is_descendant must be strict boolean",
        )
    if target_pid != caller_pid and not is_descendant:
        return PolicyDecision(
            False,
            "non-descendant-denied",
            "yama.ptrace_scope=1 allows self or direct descendant targets only",
        )

    return PolicyDecision(
        True, "ok", "attach request permitted under least-privilege policy"
    )


class TraceIntegrityError(RuntimeError):
    """Raised when a recorded trace fails SHA-256 chain validation."""


@dataclass(frozen=True)
class TraceEvent:
    seq: int
    op: str
    args: tuple[Any, ...]
    pc: int
    rcb: int
    regs: dict[str, int]
    mem_writes: dict[int, int]
    call_stack: tuple[int, ...]
    syscall_ret: int | None
    prev_hash: str
    event_hash: str

    def payload_bytes(self) -> bytes:
        obj = {
            "seq": self.seq,
            "op": self.op,
            "args": list(self.args),
            "pc": self.pc,
            "rcb": self.rcb,
            "regs": self.regs,
            "mem_writes": {str(k): v for k, v in sorted(self.mem_writes.items())},
            "call_stack": list(self.call_stack),
            "syscall_ret": self.syscall_ret,
            "prev_hash": self.prev_hash,
        }
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @staticmethod
    def compute_hash(
        seq: int,
        op: str,
        args: tuple[Any, ...],
        pc: int,
        rcb: int,
        regs: dict[str, int],
        mem_writes: dict[int, int],
        call_stack: tuple[int, ...],
        syscall_ret: int | None,
        prev_hash: str,
    ) -> str:
        obj = {
            "seq": seq,
            "op": op,
            "args": list(args),
            "pc": pc,
            "rcb": rcb,
            "regs": regs,
            "mem_writes": {str(k): v for k, v in sorted(mem_writes.items())},
            "call_stack": list(call_stack),
            "syscall_ret": syscall_ret,
            "prev_hash": prev_hash,
        }
        encoded = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


@dataclass
class TraceLog:
    """Append-only SHA-256-chained deterministic execution trace."""

    events: list[TraceEvent] = field(default_factory=list)
    byte_size: int = 0

    def append(
        self,
        *,
        op: str,
        args: Sequence[Any],
        pc: int,
        rcb: int,
        regs: Mapping[str, int],
        mem_writes: Mapping[int, int],
        call_stack: Sequence[int],
        syscall_ret: int | None,
        max_trace_bytes: int,
    ) -> TraceEvent:
        seq = len(self.events)
        prev_hash = self.events[-1].event_hash if self.events else "0" * 64
        regs_copy = dict(sorted(regs.items()))
        mem_copy = dict(sorted(mem_writes.items()))
        args_tuple = tuple(args)
        stack_tuple = tuple(call_stack)
        ev_hash = TraceEvent.compute_hash(
            seq,
            op,
            args_tuple,
            pc,
            rcb,
            regs_copy,
            mem_copy,
            stack_tuple,
            syscall_ret,
            prev_hash,
        )
        ev = TraceEvent(
            seq=seq,
            op=op,
            args=args_tuple,
            pc=pc,
            rcb=rcb,
            regs=regs_copy,
            mem_writes=mem_copy,
            call_stack=stack_tuple,
            syscall_ret=syscall_ret,
            prev_hash=prev_hash,
            event_hash=ev_hash,
        )
        encoded_len = len(ev.payload_bytes())
        if self.byte_size + encoded_len > max_trace_bytes:
            raise ValueError(
                f"trace size limit exceeded ({self.byte_size + encoded_len} > {max_trace_bytes})"
            )
        self.events.append(ev)
        self.byte_size += encoded_len
        return ev

    def digest(self) -> str:
        if not self.events:
            return "0" * 64
        return self.events[-1].event_hash

    def verify_chain(self) -> None:
        expected_prev = "0" * 64
        for idx, ev in enumerate(self.events):
            if ev.seq != idx:
                raise TraceIntegrityError(
                    f"sequence mismatch at index {idx}: got {ev.seq}"
                )
            if ev.prev_hash != expected_prev:
                raise TraceIntegrityError(f"broken prev_hash link at seq {idx}")
            recomputed = TraceEvent.compute_hash(
                ev.seq,
                ev.op,
                ev.args,
                ev.pc,
                ev.rcb,
                ev.regs,
                ev.mem_writes,
                ev.call_stack,
                ev.syscall_ret,
                ev.prev_hash,
            )
            if recomputed != ev.event_hash:
                raise TraceIntegrityError(f"hash mismatch at seq {idx}")
            expected_prev = ev.event_hash


@dataclass
class MachineState:
    pc: int = 0
    rcb: int = 0
    regs: dict[str, int] = field(
        default_factory=lambda: {"r0": 0, "r1": 0, "r2": 0, "r3": 0}
    )
    mem: dict[int, int] = field(default_factory=dict)
    call_stack: list[int] = field(default_factory=list)

    def mem_digest(self) -> str:
        encoded = json.dumps(
            {str(k): v for k, v in sorted(self.mem.items())},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


def record_program(
    program: Sequence[tuple[str, ...]],
    *,
    seed: int = 42,
    max_trace_bytes: int = 16 * 1024 * 1024,
) -> tuple[TraceLog, MachineState]:
    """Deterministically execute and record a small integer/branch/syscall program."""
    state = MachineState()
    state.regs["r0"] = seed
    log = TraceLog()

    # Record initial state as seq 0.
    log.append(
        op="INIT",
        args=(seed,),
        pc=state.pc,
        rcb=state.rcb,
        regs=state.regs,
        mem_writes={},
        call_stack=state.call_stack,
        syscall_ret=None,
        max_trace_bytes=max_trace_bytes,
    )

    for insn in program:
        op = insn[0]
        args = insn[1:]
        mem_writes: dict[int, int] = {}
        syscall_ret: int | None = None

        if op == "ADD":
            dst, src, imm = args[0], args[1], int(args[2])
            state.regs[dst] = (state.regs[src] + imm) & 0xFFFF_FFFF_FFFF_FFFF
        elif op == "STORE":
            addr, src = int(args[0], 0), args[1]
            val = state.regs[src]
            state.mem[addr] = val
            mem_writes[addr] = val
        elif op == "LOAD":
            dst, addr = args[0], int(args[1], 0)
            state.regs[dst] = state.mem.get(addr, 0)
        elif op == "BRANCH":
            # Deterministic conditional branch increments RCB counter.
            cond_reg, expected = args[0], int(args[1])
            state.rcb += 1
            state.regs["r3"] = 1 if state.regs[cond_reg] == expected else 0
        elif op == "CALL":
            target = int(args[0])
            state.call_stack.append(state.pc + 1)
            state.pc = target - 1
        elif op == "RET":
            if state.call_stack:
                state.pc = state.call_stack.pop() - 1
        elif op == "SYSCALL":
            # Record deterministic synthetic syscall result.
            sc_num = int(args[0])
            syscall_ret = (sc_num * 31 + state.regs["r0"] + state.rcb) & 0xFFFF
            state.regs["r0"] = syscall_ret
        else:
            raise ValueError(f"unsupported opcode: {op!r}")

        state.pc += 1
        log.append(
            op=op,
            args=args,
            pc=state.pc,
            rcb=state.rcb,
            regs=state.regs,
            mem_writes=mem_writes,
            call_stack=state.call_stack,
            syscall_ret=syscall_ret,
            max_trace_bytes=max_trace_bytes,
        )

    return log, state


class ReplaySession:
    """Deterministic forward and reverse-debugging replay cursor over a TraceLog."""

    def __init__(self, trace: TraceLog) -> None:
        trace.verify_chain()
        self.trace = trace
        self.cursor = 0
        self.state = self._reconstruct_at(0)

    def _reconstruct_at(self, seq: int) -> MachineState:
        if seq < 0 or seq >= len(self.trace.events):
            raise IndexError(f"replay seq out of range: {seq}")
        ev = self.trace.events[seq]
        mem: dict[int, int] = {}
        for prior in self.trace.events[: seq + 1]:
            mem.update(prior.mem_writes)
        return MachineState(
            pc=ev.pc,
            rcb=ev.rcb,
            regs=dict(ev.regs),
            mem=mem,
            call_stack=list(ev.call_stack),
        )

    def forward_to_end(self) -> MachineState:
        self.cursor = len(self.trace.events) - 1
        self.state = self._reconstruct_at(self.cursor)
        return self.state

    def reverse_next(self) -> MachineState:
        if self.cursor == 0:
            return self.state
        self.cursor -= 1
        self.state = self._reconstruct_at(self.cursor)
        return self.state

    def reverse_continue(
        self, *, watch_addr: int | None = None, target_op: str | None = None
    ) -> int | None:
        for seq in range(self.cursor - 1, -1, -1):
            ev = self.trace.events[seq]
            if watch_addr is not None and watch_addr in ev.mem_writes:
                self.cursor = seq
                self.state = self._reconstruct_at(seq)
                return seq
            if target_op is not None and ev.op == target_op:
                self.cursor = seq
                self.state = self._reconstruct_at(seq)
                return seq
        return None

    def reverse_finish(self) -> int | None:
        current_depth = len(self.trace.events[self.cursor].call_stack)
        if current_depth == 0:
            return None
        for seq in range(self.cursor - 1, -1, -1):
            if len(self.trace.events[seq].call_stack) < current_depth:
                self.cursor = seq
                self.state = self._reconstruct_at(seq)
                return seq
        return None


SAMPLE_PROGRAM: tuple[tuple[str, ...], ...] = (
    ("ADD", "r1", "r0", "10"),
    ("STORE", "0x1000", "r1"),
    ("BRANCH", "r1", "52"),
    ("CALL", "100"),
    ("ADD", "r2", "r1", "5"),
    ("STORE", "0x2000", "r2"),
    ("SYSCALL", "39"),
    ("RET",),
    ("LOAD", "r3", "0x1000"),
    ("STORE", "0x3000", "r3"),
)


def run_oracle(policy: UnprivRrPolicy | None = None) -> dict[str, Any]:
    """Run all positive, negative security, and replay-integrity checks."""
    if policy is None:
        policy = UnprivRrPolicy()

    checks: list[dict[str, Any]] = []

    def record_check(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "status": "pass" if ok else "fail", "detail": detail})

    # 1. Policy self-check.
    _, pol_dec = parse_policy(policy.to_dict())
    record_check("policy_valid", pol_dec.allowed, pol_dec.reason)

    # 2. Positive PMU/RCB & attach checks.
    base_pmu = {
        "caller_groups": [policy.group],
        "event_type": "rcb_retired_cond_branches",
        "exclude_kernel": 1,
        "exclude_hv": 1,
        "sample_kernel_ips": False,
        "sample_period": 1000,
        "requires_root": False,
    }
    d = check_pmu_request(policy, base_pmu)
    record_check("pos_pmu_rcb_scoped", d.allowed, d.reason)

    base_attach = {
        "caller_uid": 1000,
        "target_uid": 1000,
        "caller_pid": 4200,
        "target_pid": 4201,
        "caller_groups": [policy.group],
        "target_is_descendant": True,
        "target_dumpable": 1,
        "target_is_suid": False,
        "target_is_sgid": False,
        "target_has_elevated_caps": False,
        "target_eac_lockdown": False,
    }
    d = check_attach_request(policy, base_attach)
    record_check("pos_attach_same_uid_descendant", d.allowed, d.reason)

    self_attach = dict(base_attach, target_pid=4200, target_is_descendant=False)
    d = check_attach_request(policy, self_attach)
    record_check("pos_attach_self", d.allowed, d.reason)

    # 3. Negative PMU & policy security checks.
    neg_policy_cases = [
        ("neg_policy_paranoid_minus1", {"perf_event_paranoid": -1}, "unsafe-perf-paranoid"),
        ("neg_policy_ptrace_scope_0", {"ptrace_scope": 0}, "unsafe-ptrace-scope"),
        ("neg_policy_exclude_kernel_0", {"exclude_kernel": 0}, "exclude-kernel-required"),
        ("neg_policy_exclude_hv_0", {"exclude_hv": 0}, "exclude-hv-required"),
        ("neg_policy_group_root", {"group": "root"}, "forbidden-group"),
        ("neg_policy_group_wheel", {"group": "wheel"}, "forbidden-group"),
        (
            "neg_policy_eac_allow",
            {"eac_lockdown_action": "allow"},
            "eac-lockdown-deny-required",
        ),
    ]
    for name, patch, expected_code in neg_policy_cases:
        cand = policy.to_dict()
        cand.update(patch)
        parsed, dec = parse_policy(cand)
        ok = parsed is None and not dec.allowed and dec.code == expected_code
        record_check(name, ok, f"code={dec.code} ({dec.reason})")

    neg_pmu_cases = [
        ("neg_pmu_kernel_sampling", {"exclude_kernel": 0}, "kernel-pmu-denied"),
        ("neg_pmu_hv_sampling", {"exclude_hv": 0}, "hv-pmu-denied"),
        ("neg_pmu_kernel_ips", {"sample_kernel_ips": True}, "kernel-ip-sampling-denied"),
        ("neg_pmu_bool_as_int", {"exclude_kernel": True}, "kernel-pmu-denied"),
        ("neg_pmu_missing_group", {"caller_groups": ["users"]}, "missing-ttd-group"),
        ("neg_pmu_requires_root", {"requires_root": True}, "root-required-denied"),
        ("neg_pmu_disallowed_event", {"event_type": "kprobe_raw"}, "disallowed-pmu-event"),
    ]
    for name, patch, expected_code in neg_pmu_cases:
        req = dict(base_pmu)
        req.update(patch)
        dec = check_pmu_request(policy, req)
        ok = not dec.allowed and dec.code == expected_code
        record_check(name, ok, f"code={dec.code} ({dec.reason})")

    # 4. Negative attach security checks.
    neg_attach_cases = [
        ("neg_attach_cross_uid", {"target_uid": 1001}, "cross-uid-denied"),
        (
            "neg_attach_non_descendant",
            {"target_pid": 9999, "target_is_descendant": False},
            "non-descendant-denied",
        ),
        ("neg_attach_dumpable_0", {"target_dumpable": 0}, "non-dumpable-target"),
        ("neg_attach_dumpable_2_suidsafe", {"target_dumpable": 2}, "non-dumpable-target"),
        ("neg_attach_dumpable_bool", {"target_dumpable": True}, "non-dumpable-target"),
        ("neg_attach_suid", {"target_is_suid": True}, "suid-sgid-denied"),
        ("neg_attach_sgid", {"target_is_sgid": True}, "suid-sgid-denied"),
        ("neg_attach_elevated_caps", {"target_has_elevated_caps": True}, "elevated-caps-denied"),
        ("neg_attach_eac_lockdown", {"target_eac_lockdown": True}, "eac-lockdown-protected"),
        ("neg_attach_missing_group", {"caller_groups": ["users"]}, "missing-ttd-group"),
    ]
    for name, patch, expected_code in neg_attach_cases:
        req = dict(base_attach)
        req.update(patch)
        dec = check_attach_request(policy, req)
        ok = not dec.allowed and dec.code == expected_code
        record_check(name, ok, f"code={dec.code} ({dec.reason})")

    # 5. Deterministic record & reverse-replay oracle checks.
    log1, end1 = record_program(SAMPLE_PROGRAM, seed=42, max_trace_bytes=policy.max_trace_bytes)
    log2, end2 = record_program(SAMPLE_PROGRAM, seed=42, max_trace_bytes=policy.max_trace_bytes)
    det_ok = (
        log1.digest() == log2.digest()
        and end1.regs == end2.regs
        and end1.mem_digest() == end2.mem_digest()
        and end1.rcb == end2.rcb
    )
    record_check(
        "replay_deterministic_digest",
        det_ok,
        f"digest={log1.digest()[:16]} rcb={end1.rcb} events={len(log1.events)}",
    )

    session = ReplaySession(log1)
    fwd = session.forward_to_end()
    fwd_ok = (
        fwd.regs == end1.regs
        and fwd.mem_digest() == end1.mem_digest()
        and fwd.rcb == end1.rcb
    )
    record_check("replay_forward_exact", fwd_ok, f"cursor={session.cursor}")

    prev_cursor = session.cursor
    rev_state = session.reverse_next()
    expected_prev = log1.events[prev_cursor - 1]
    rev_next_ok = (
        session.cursor == prev_cursor - 1
        and rev_state.regs == expected_prev.regs
        and rev_state.rcb == expected_prev.rcb
    )
    record_check("replay_reverse_next", rev_next_ok, f"cursor={session.cursor}")

    watch_seq = session.reverse_continue(watch_addr=0x2000)
    watch_ok = watch_seq == 6 and session.state.mem.get(0x2000) == 57
    record_check(
        "replay_reverse_continue_watchpoint",
        watch_ok,
        f"seq={watch_seq} mem[0x2000]={session.state.mem.get(0x2000)}",
    )

    finish_seq = session.reverse_finish()
    finish_ok = finish_seq == 3 and len(session.state.call_stack) == 0
    record_check(
        "replay_reverse_finish",
        finish_ok,
        f"seq={finish_seq} depth={len(session.state.call_stack)}",
    )

    session.forward_to_end()
    bp_seq = session.reverse_continue(target_op="BRANCH")
    bp_ok = bp_seq == 3 and session.state.rcb == 1 and session.state.regs.get("r3") == 1
    record_check(
        "replay_reverse_continue_branch_rcb",
        bp_ok,
        f"seq={bp_seq} rcb={session.state.rcb} r3={session.state.regs.get('r3')}",
    )

    # 6. Tamper detection on trace SHA-256 chain.
    tampered = copy.deepcopy(log1)
    tampered_regs = dict(tampered.events[2].regs)
    tampered_regs["r1"] = 999999
    tampered.events[2] = TraceEvent(
        seq=tampered.events[2].seq,
        op=tampered.events[2].op,
        args=tampered.events[2].args,
        pc=tampered.events[2].pc,
        rcb=tampered.events[2].rcb,
        regs=tampered_regs,
        mem_writes=tampered.events[2].mem_writes,
        call_stack=tampered.events[2].call_stack,
        syscall_ret=tampered.events[2].syscall_ret,
        prev_hash=tampered.events[2].prev_hash,
        event_hash=tampered.events[2].event_hash,
    )
    tamper_rejected = False
    try:
        ReplaySession(tampered)
    except TraceIntegrityError:
        tamper_rejected = True
    record_check(
        "neg_replay_tampered_chain_rejected",
        tamper_rejected,
        "TraceIntegrityError raised on mutated event",
    )

    passed = sum(1 for c in checks if c["status"] == "pass")
    failed = sum(1 for c in checks if c["status"] == "fail")
    return {
        "schema": REPORT_SCHEMA,
        "mode": "policy-and-deterministic-model",
        "live_pmu_tested": False,
        "live_ptrace_tested": False,
        "all_ok": failed == 0,
        "passed": passed,
        "failed": failed,
        "trace_digest": log1.digest(),
        "checks": checks,
    }


def _load_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Unprivileged RR/UDB policy verifier and replay oracle"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("plan", help="Print structured oracle test plan JSON")
    sub.add_parser("self-test", help="Run built-in oracle self-test")

    p_verify = sub.add_parser("verify-policy", help="Validate policy and optional request")
    p_verify.add_argument("--policy", required=True, help="Path to policy JSON")
    p_verify.add_argument("--pmu-request", help="Optional PMU request JSON")
    p_verify.add_argument("--attach-request", help="Optional attach request JSON")

    p_oracle = sub.add_parser("oracle", help="Run full positive/negative/replay oracle")
    p_oracle.add_argument("--policy", help="Optional policy JSON")
    p_oracle.add_argument("--out-json", help="Optional path to write report JSON")

    p_wrap = sub.add_parser("wrap", help="Enforce policy before execvp of target command")
    p_wrap.add_argument("--policy", required=True, help="Path to policy JSON")
    p_wrap.add_argument("--pmu-request", required=True, help="Path to PMU request JSON")
    p_wrap.add_argument("--attach-request", required=True, help="Path to attach request JSON")
    p_wrap.add_argument("target_cmd", nargs=argparse.REMAINDER)

    args = parser.parse_args(argv)

    if args.cmd == "plan":
        print(
            json.dumps(
                {
                    "schema": REPORT_SCHEMA,
                    "policy_schema": POLICY_SCHEMA,
                    "categories": [
                        "policy-validation",
                        "pmu-rcb-scoping",
                        "attach-ptrace-and-eac-lockdown",
                        "deterministic-record-and-reverse-replay",
                        "trace-sha256-tamper-rejection",
                    ],
                },
                indent=2,
            )
        )
        return 0

    if args.cmd == "self-test":
        report = run_oracle()
        print(json.dumps(report, indent=2))
        return 0 if report["all_ok"] else 1

    if args.cmd == "verify-policy":
        policy, dec = parse_policy(_load_json(args.policy))
        result: dict[str, Any] = {"policy": dec.to_dict()}
        ok = policy is not None and dec.allowed
        if policy is not None and args.pmu_request:
            pd = check_pmu_request(policy, _load_json(args.pmu_request))
            result["pmu"] = pd.to_dict()
            ok = ok and pd.allowed
        if policy is not None and args.attach_request:
            ad = check_attach_request(policy, _load_json(args.attach_request))
            result["attach"] = ad.to_dict()
            ok = ok and ad.allowed
        result["all_ok"] = ok
        print(json.dumps(result, indent=2))
        return 0 if ok else 1

    if args.cmd == "oracle":
        policy = UnprivRrPolicy()
        if args.policy:
            parsed, dec = parse_policy(_load_json(args.policy))
            if parsed is None:
                print(json.dumps({"all_ok": False, "error": dec.to_dict()}, indent=2))
                return 1
            policy = parsed
        report = run_oracle(policy)
        rendered = json.dumps(report, indent=2)
        if args.out_json:
            with open(args.out_json, "w", encoding="utf-8") as fh:
                fh.write(rendered + "\n")
        print(rendered)
        return 0 if report["all_ok"] else 1

    if args.cmd == "wrap":
        policy, dec = parse_policy(_load_json(args.policy))
        if policy is None:
            print(f"rr-ttd-oracle: policy rejected: {dec.code}: {dec.reason}", file=sys.stderr)
            return 1
        pd = check_pmu_request(policy, _load_json(args.pmu_request))
        if not pd.allowed:
            print(f"rr-ttd-oracle: PMU request denied: {pd.code}: {pd.reason}", file=sys.stderr)
            return 1
        ad = check_attach_request(policy, _load_json(args.attach_request))
        if not ad.allowed:
            print(f"rr-ttd-oracle: attach denied: {ad.code}: {ad.reason}", file=sys.stderr)
            return 1
        cmd = list(args.target_cmd)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            print("rr-ttd-oracle: missing command after --", file=sys.stderr)
            return 2
        os.execvp(cmd[0], cmd)

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
