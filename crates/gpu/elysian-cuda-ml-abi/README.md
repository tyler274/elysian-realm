# elysian-cuda-ml-abi

100% pure-Rust `cdylib` + `rlib` C-ABI facade (`crate-type = ["cdylib", "rlib"]`) exposing versioned `extern "C"` entry points for all 8 clean-room CUDA math/ML libraries (`libcublas`, `libcublasLt`, `libcudnn`, `libcufft`, `libcurand`, `libcusparse`, `libcusolver`, `libnvrtc`), delegating into `elysian-cuda-ml-libs`.

- **Zero C/C++ sources** inside `crates/elysian-cuda-*`.
- **Fail-closed FFI boundary (`src/ffi.rs`)**: all `unsafe` is narrowly isolated to pointer/slice boundary helpers enforcing non-null, alignment, element-count overflow checks, and `catch_unwind` so no Rust panic ever crosses `extern "C"`.
- **Pure-safe validation & ledger (`src/boundary.rs`)**: pointer alignment/size verification, error-code mapping, SONAME resolution, and a lock-free single-word `AbiCallLedger` (`#[cfg(all(test, loom))]`).

## Verification

```sh
cargo +1.100.1 build --locked -p elysian-cuda-ml-abi
cargo +1.100.1 test --locked -p elysian-cuda-ml-abi --lib
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-cuda-ml-abi --lib
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +nightly test --locked --release -p elysian-cuda-ml-abi --lib
cargo +nightly-2026-08-21 kani -p elysian-cuda-ml-abi -j --output-format=terse --solver cadical
./scripts/run-verus.sh formal/verus/cuda_ml_abi_invariants.rs
```

## Hardware Scope

Multi-ICD physical GPU execution (RTX 4090, AMD Radeon iGPU) is tracked under `[hardware-blocked: DAB-638]` and enumerated via `ELYSIAN_VULKAN_ICD_DIR`.
