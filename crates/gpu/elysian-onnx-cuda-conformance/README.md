# elysian-onnx-cuda-conformance

Pure-safe (`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, zero C/C++ sources, zero proprietary NVIDIA headers) ONNX Runtime `CUDAExecutionProvider` operator conformance harness (`DAB-1084`, `DAB-1081`):

- Builds directly on `elysian-cuda-ml-libs` and `elysian-cuda-ecosystem`.
- Executes deterministic numerical conformance checks for all 10 operator suites (`MatMul`, `Gemm`, `Conv`, `Attention`/SDPA, `LayerNorm`/`RMSNorm`, `Softmax`, `Elementwise`, `Reduce`, `FFT`, `RNG`) with strict fail-closed `atol`/`rtol` verification.
- Emits deterministic ratchet JSON matching `formal/cuda-ecosystem-ratchet.json` schema v1 (validated via `xtask cuda-ecosystem-ratchet` against `formal/onnx-cuda-ratchet.json`).
- Tracks concurrent suite outcomes inside a lock-free single-word packed `AtomicU64` `OrtRunLedger` (`#[cfg(all(test, loom))]`).

## Verification

```sh
cargo +1.100.1 test --locked -p elysian-onnx-cuda-conformance --no-fail-fast
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-onnx-cuda-conformance --lib
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +nightly test --locked --release -p elysian-onnx-cuda-conformance --lib
cargo +nightly-2026-08-21 kani -p elysian-onnx-cuda-conformance -j --output-format=terse --solver cadical
./scripts/run-verus.sh formal/verus/onnx_cuda_conformance_invariants.rs
cargo run --offline -p xtask -- cuda-ecosystem-ratchet --baseline formal/onnx-cuda-ratchet.json --observed formal/onnx-cuda-ratchet.json
```

## Hardware Scope

Physical GPU `CUDAExecutionProvider` runtime execution is tracked under `[hardware-blocked: DAB-638]`. CPU reference conformance checks, tolerance gates, ratchet emission, and formal proofs execute without GPU hardware.
