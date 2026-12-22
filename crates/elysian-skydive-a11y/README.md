# elysian-skydive-a11y

Standalone, zero-dependency (`#![forbid(unsafe_code)]`) Rust state machine for
the accessible voice/chat overlay and PipeWire/AT-SPI2/`mcp-nixos` session
orchestrator (`DAB-721`).

## Modules

- `focus_tree`: bounded, acyclic AT-SPI2 focus-tree sanitizer stripping ANSI
  escapes, C0/DEL control bytes, and Unicode bidirectional override characters.
- `voice_turn`: epoch-tagged push-to-talk and barge-in interruptible turn
  coordinator verified under Loom DPOR (`cfg(loom)`).
- `session`: Qwen4 prompt-budget tracker and fail-closed privilege/confirmation
  gate for `mcp-nixos`, `elysian-rebuild`, and `elysian-zfs-rollback`.

## Verification

- Host tests: `cargo test -p elysian-skydive-a11y --target x86_64-unknown-linux-gnu`
- Loom DPOR: `LOOM_MAX_PREEMPTIONS=2 RUSTFLAGS="--cfg loom" cargo test --release --lib`
- Miri Tree Borrows (leak-ON): `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --lib`
- Kani (zero `kani::assume`): `cargo kani --solver cadical`
- Verus: `formal/verus/skydive_a11y_invariants.rs`

## License

Dual-licensed under `MIT OR Apache-2.0`.
Repository: <https://github.com/tyler274/elysian-realm>
