# elysian-cuda-ecosystem

Pure-safe (`#![forbid(unsafe_code)]`, zero external runtime dependencies, `loom` dev-only) crate modeling the Elysian CUDA ecosystem conformance contract (`DAB-1082`, `DAB-1081`):

- **Monotonic conformance registry (`registry`)**: shrink-only xfail/failure ratchet across `Pass`, `Xfail`, `Skipped`, and `Fail` statuses with regression detection and ceiling enforcement.
- **Cross-vendor backend capability matrix (`backends`)**: capability flags, tiering, OS family, and fail-closed gating across `Lavapipe`, `AmdRadv`, `IntelAnv`, `NvidiaVulkan`, `MoltenVk`, and `WindowsVulkan`.
- **Suite and workload manifests (`suites`)**: `NVIDIA/cuda-samples` 8-category CMake/CTest runner contract, ONNX Runtime `CUDAExecutionProvider` and PyTorch `test_cuda.py+` suite manifests, and first-party workload manifests (`voicebox-rs`, `calibre-rs`, `elysian-studio`, `elysian-llm-router`).
- **Numerical tolerance verifier (`tolerance`)**: fail-closed `atol`/`rtol` verification (rejects NaN and Inf) with exact integer-scaled helper for proof tractability.
- **Lock-free run ledger (`ledger`)**: packed `AtomicU64` multi-counter ledger with an absorbing finalize latch (`#[cfg(all(test, loom))]`).

## Verification

```sh
cargo +1.100.1 test --locked -p elysian-cuda-ecosystem --no-fail-fast
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-cuda-ecosystem --lib
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +nightly test --release -p elysian-cuda-ecosystem --lib loom_tests
cargo +nightly-2026-08-21 kani -p elysian-cuda-ecosystem -j --output-format=terse --solver cadical
./scripts/run-verus.sh formal/verus/cuda_ecosystem_invariants.rs
python3 -W error -B -m unittest scripts/test_cuda_ecosystem_ratchet.py -v
```

## Hardware Scope

Physical GPU backend execution is tracked under `[hardware-blocked: DAB-638]`. Contract verification, Lavapipe reference entries, tolerance checks, and ratchet gates run without GPU hardware.
