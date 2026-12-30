# elysian-agent-guardrails

Pure-safe (`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, zero external
runtime dependencies) safety boundary for Elysian Realm autonomous and
voice-driven agents.

## Modules

- `capability`: 7-bit capability lattice (`ReadOnly`, `WorkspaceWrite`,
  `SystemConfig`, `DiskPartition`, `SecureBootEnroll`, `NetworkEgress`,
  `InputInject`) and high-stakes HITL policy gate.
- `hitl`: Single-use, digest-bound, expiring human-in-the-loop approval tokens
  (`ApprovalToken`, `TokenLedger`) with anti-replay tracking.
- `kill_switch`: Lock-free atomic `KillSwitch` and voice-interrupt epoch
  preemption fence (verified under Loom DPOR).
- `untrusted`: `UntrustedText` isolation newtype for OCR, voice transcripts,
  and external text with control-char stripping, boundary-tag escaping, and
  explicit size caps.
- `zfs_tx`: Transactional ZFS `(re)deploy` state machine enforcing
  pre-deploy snapshot creation, mandatory health-check gating, and exact
  snapshot rollback on failure.

## Verification

- Verus: `formal/verus/agent_guardrails_invariants.rs` (registered in
  `formal/proof-manifest.d/w59a-agent-guardrails.toml`).
- Kani: `src/kani_proofs.rs` (zero `kani::assume`).
- Loom: `src/loom_tests.rs` (`#[cfg(all(test, loom))]`).
- Miri: strict-provenance Tree Borrows with leak detection enabled.
