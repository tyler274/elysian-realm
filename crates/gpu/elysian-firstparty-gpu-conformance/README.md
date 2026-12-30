# elysian-firstparty-gpu-conformance

Pure-safe (`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`) first-party GPU
application conformance harness (`DAB-1086`, `DAB-1081`, zero C/C++ sources,
zero committed weights/audio/media).

## Workloads

- `voicebox-rs`: `OmniVoice` (`CC-BY-NC-4.0`), `Qwen3-TTS`, `Kokoro`, `Whisper`
- `calibre-rs`: `Qwen4-35B-A3B` director, cross-LLM judge panel
- `elysian-studio`: `cuda-oxide`, `cutile-rs`
- `elysian-llm-router`: inference routing dispatch

## Modules

- `catalog`: First-party workload specifications (license class, VRAM ceiling, latency budget).
- `policy`: Fail-closed `NonCommercial` / `Commercial` `CC-BY-NC-4.0` gating, VRAM/latency budget enforcement, and zero-leak byte/allocation balance checks.
- `ledger`: Lock-free packed `AtomicRunLedger` with absorbing finalization latch (`#[cfg(all(test, loom))]`).
- `report`: Deterministic canonical JSON conformance report emitter with strict string escaping (does not mutate `formal/cuda-ecosystem-ratchet.json`).

## Verification

- Verus: `formal/verus/firstparty_gpu_invariants.rs` (drop-in `formal/proof-manifest.d/w63e-firstparty-gpu.toml`)
- Kani: zero-`kani::assume` harnesses in `src/kani_proofs.rs`
- Loom DPOR: `src/loom_tests.rs` (`#[cfg(all(test, loom))]`)
- Miri: Tree Borrows, strict provenance, leak checking enabled
