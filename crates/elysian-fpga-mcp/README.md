# elysian-fpga-mcp

Pure-safe `#![no_std]` + `alloc` Model Context Protocol (MCP) context server, Zed ACP and Ungate policy bridge, and bounded closed-loop timing closure engine for Elysian FPGA hardware DevOps.

## Modules

- `policy`: tool risk classification, fail-closed Ungate consent tokens, project path sanitizer, and lock-free absorbing `AtomicRevocationLatch`.
- `rpc`: bounded JSON-RPC 2.0 MCP frame parser, string-aware top-level key scanner (rejecting duplicate keys, excessive nesting, and control bytes), tool catalog (`fpga.*`), and escaped response formatter.
- `closure`: consent-gated closed-loop synth/P&R/STA/sim/HIL timing closure state machine with strict iteration, runtime, and cell budgets. Absent silicon terminates honestly as `HardwareBlocked`.

## Safety and Verification

- `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]` with zero external runtime dependencies.
- All hardware-mutating and silicon-flash tools require unexpired, matching-epoch explicit consent and are permanently blocked once the absorbing revocation latch fires.
- Formal proofs live in `formal/verus/w86e_fpga_mcp.rs` (manifest entry `formal/proof-manifest.d/w86e-fpga-mcp.toml`), `src/kani_proofs.rs`, and `src/loom_tests.rs`.
- Physical HIL execution against live FPGA boards is marked `[hardware-blocked]` in simulated environments.
