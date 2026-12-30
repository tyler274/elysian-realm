# elysian-skydive-overlay

Pure-safe (`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`) LiveUSB-to-Desktop Skydive Wayland overlay protocol and state machine (`DAB-1059`, `DAB-1055`).

## Modules

- `panel`: Global panel model (`Ctrl+Space` / `Super+Space`), live audio waveform metadata, mode badge (`Guide` / `Execute`), hot-swappable provider pill via `elysian-llm-router::ActiveRouteSlot`, and panic kill-switch preemption.
- `guide`: Non-destructive Wayland layer-shell visual overlays (highlight rings, pointers, text callouts, step guides) with statically enforced zero input injection.
- `execute`: Dedicated agent cursor via AT-SPI2 accessibility actions and capability-gated `uinput`, strictly gated by `elysian-agent-guardrails` (`CapSet`, `TokenLedger`, `KillSwitch`).
- `stream`: Real-time Wayland screencopy / PipeWire frame feed and `voicebox-rs` TTS streaming coordinator with sub-100ms barge-in preemption, plus zero-network LiveUSB to installed-desktop session handoff.

## Verification

- Verus: `formal/verus/skydive_overlay_invariants.rs` (registered via `formal/proof-manifest.d/w61g-skydive-overlay.toml`)
- Kani: zero-`kani::assume` harnesses in `src/kani_proofs.rs`
- Loom DPOR: `src/loom_tests.rs` (`#[cfg(all(test, loom))]`)
- Miri: Tree Borrows, strict provenance, leak checking enabled
