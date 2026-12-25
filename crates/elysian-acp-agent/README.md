# `elysian-acp-agent`

Pure-safe (`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`) Zed Agent
Client Protocol (ACP) JSON-RPC 2.0 agent runtime integrating
`elysian-agent-guardrails` and `elysian-llm-router` (`DAB-1058`, `DAB-1055`).

## Capabilities

- **ACP JSON-RPC 2.0 session lifecycle (`protocol`)**: explicit state machine
  (`Uninitialized -> Initialized -> Active <-> AwaitingApproval -> Cancelled / Closed`)
  with absorbing `Closed` terminal state and RFC 8259 JSON-RPC encoding.
- **Streaming markdown & diff-preview HITL approvals (`approval`)**: monotonic
  sequence-checked markdown chunks and diff previews hashed via domain-separated
  FNV-1a 64-bit digest, verified and consumed through
  `elysian_agent_guardrails::TokenLedger` (single-use, expiring, non-replayable).
- **MCP tool forwarding registry (`mcp`)**: bounded tool registry enforcing
  capability subset checks, mandatory HITL tokens on high-stakes tools, and
  `UntrustedText` taint isolation on forwarded argument payloads.
- **Mid-thread provider hot-swap & voice barge-in (`runtime`)**: tear-free
  `ActiveRouteSlot` provider switching validated against `ProviderRegistry`,
  plus full-duplex voice-dictation barge-in preemption and permanent kill-switch
  latching via `KillSwitch`.

## Verification

```sh
cargo test -p elysian-acp-agent
LOOM_MAX_PREEMPTIONS=2 RUSTFLAGS="--cfg loom" cargo test -p elysian-acp-agent --lib --release
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-acp-agent --lib
cargo kani -p elysian-acp-agent --solver cadical
./scripts/run-verus.sh formal/verus/acp_agent_invariants.rs
```
