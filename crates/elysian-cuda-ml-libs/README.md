# elysian-cuda-ml-libs

Clean-room, pure-safe (`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`) CUDA math and ML library contracts, `VK_KHR_cooperative_matrix` pipeline selection, and deterministic CPU reference evaluators (`DAB-1083`, `DAB-1081`):

- **`abi`**: versioned ABI/SONAME/dispatch contract table for all 8 libraries (`libcublas`, `libcublasLt`, `libcudnn`, `libcufft`, `libcurand`, `libcusparse`, `libcusolver`, `libnvrtc`) plus a lock-free single-word `MlDispatchLedger` (`#[cfg(all(test, loom))]`).
- **`blas`**: `libcublas` / `libcublasLt` GEMM descriptor validation, `VK_KHR_cooperative_matrix` negotiation via `elysian-cuda-vk-core::coopmat`, and CPU reference evaluators for SGEMM, HGEMM (`f16`), BF16, FP8 (`e4m3`/`e5m2`), INT8, and strided batched GEMM.
- **`dnn`**: `libcudnn` CPU reference evaluators for NCHW `conv2d`, scaled dot-product attention (optional causal mask), LayerNorm, RMSNorm, softmax, max/avg pooling, and activations (`ReLU`, `GELU`, `SiLU`, `Sigmoid`, `Tanh`).
- **`fft`**: `libcufft` 1D/2D/3D power-of-two Cooley-Tukey complex FFT plus real-to-complex (`r2c`) and complex-to-real (`c2r`) transforms.
- **`rng`**: `libcurand` clean-room deterministic Philox-4x32-10 and XORWOW generators with uniform and Box-Muller normal outputs.
- **`sparse_solver`**: `libcusparse` CSR validation and SpMV plus `libcusolver` dense LU (partial pivoting), Cholesky, Householder QR, and one-sided Jacobi SVD reference solvers.
- **`nvrtc`**: `libnvrtc` compilation bridge contract backed by `elysian-cuda-vk-core::ptx::parse_ptx`.

Zero proprietary NVIDIA headers or closed binaries are included.

## Verification

```sh
cargo +1.100.1 test --locked -p elysian-cuda-ml-libs --no-fail-fast
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-cuda-ml-libs --lib
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +nightly test --locked --release -p elysian-cuda-ml-libs --lib
cargo +nightly-2026-08-21 kani -p elysian-cuda-ml-libs -j --output-format=terse --solver cadical
./scripts/run-verus.sh formal/verus/cuda_ml_libs_invariants.rs
```

## Hardware Scope

Physical GPU `VK_KHR_cooperative_matrix` execution is tracked under `[hardware-blocked: DAB-638]`. CPU reference evaluators, SPIR-V fragment emission, PTX parsing, and formal proofs execute without GPU hardware.
