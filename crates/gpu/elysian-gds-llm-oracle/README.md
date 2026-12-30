# elysian-gds-llm-oracle

Pure-safe (`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`) differential
verifier comparing `PcieP2p`, `UsbUaspStaged`, and `CpuStaged` LLM cold-load,
MoE expert fault latency, TTFT, and decode throughput metrics.

Aligned with `Elysia#115` (`1c510739`, `crates/drivers/dmabuf-nvme/src/gds_llm.rs`)
and paired with the strictly read-only USB 3.x / `uas` probe in
`nix/packages/scratch-hw-torture/elysian_scratch_hw_torture.py`.

## Verification

- Unit tests: `cargo +1.100.1 test -p elysian-gds-llm-oracle --lib`
- Miri: `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-gds-llm-oracle --lib`
- Loom DPOR: `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +1.100.1 test -p elysian-gds-llm-oracle --release --lib`
- Kani: `cargo kani -p elysian-gds-llm-oracle --solver cadical -j`
- Verus: `verus formal/verus/gds_llm_oracle_invariants.rs`
