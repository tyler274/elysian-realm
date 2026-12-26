# M31 CUDA-over-Vulkan v2 Multi-ICD Benchmarks (Zen 5)

Measured on **AMD Ryzen 9 9950X3D 16-Core Processor** (`Linux 7.3.8 x86_64`, `mesa-26.3.2`, `vulkan-loader-1.4.363.0`, `--release --test-threads=1`) for Wave 92 Track `92B-2` (`DAB-1562`).

Machine-readable report: [`tests/m31-cuda-vulkan-v2-bench.json`](../../tests/m31-cuda-vulkan-v2-bench.json).

## 1. Multi-ICD Release Execution Matrix (`elysian-cuda-vk`, `44` tests)

Identical release test binary executed under explicit `VK_ICD_FILENAMES` selection (`3` runs each, run 1 cold, runs 2-3 warm):

| ICD / Device | Status | Tests | Run 1 (cold) | Run 2 (warm) | Run 3 (warm) | Warm Median | Harness | Max ML Error |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `lvp_icd.x86_64.json` (`llvmpipe LLVM 21.1.8, 256 bits`) | PASS | `44/44` | `584 ms` | `390 ms` | `397 ms` | `397 ms` | `0.37 s` | `4.77e-7` |
| `radeon_icd.x86_64.json` (`RADV RAPHAEL_MENDOCINO`, `1002:13c0`) | PASS | `44/44` | `280 ms` | `230 ms` | `245 ms` | `245 ms` | `0.23 s` | `4.77e-7` |
| `nvidia_icd.json` (RTX 4090 `10de:2684` passthrough & external suites) | `hardware_blocked` | - | - | - | - | - | - | - |

- **Radeon 610M iGPU vs Lavapipe (warm median)**: **`1.62x` (`16204 bps`)** faster end-to-end across all `44` `elysian-cuda-vk` tests (`160` Vulkan pipelines created, identical `4.77e-7` max ML error bound).
- **`elysian-cuda-vk-core` (`--release --lib`)**: **`35/35 passed`** in `0.03 s`.
- **Read-only host Vulkan probe footnote**: `cargo test --release -p elysian-cuda-vk --test hw_gpu_cross_vendor` enumerated the host `NVIDIA GeForce RTX 4090` (`620.85.02`, ReBAR enabled, `cooperative_matrix` and `dmabuf_interop` advertised) read-only and passed `9/9` kernels in `0.85 s` (max error `4.77e-7`). Full RTX 4090 L1 passthrough, upstream CUDA Samples, PyTorch CUDA, and ONNX Runtime CUDA EP suites remain strictly **`hardware_blocked`**.

## 2. Per-Kernel Numerical Error Parity (`tests/l1-gpu-eda-report.json`)

| Kernel / ML Shim | Len | Lavapipe `max_err` | Radeon 610M `max_err` |
| --- | ---: | ---: | ---: |
| `cublasSgemm_v2` | `256` | `4.77e-7` | `4.77e-7` |
| `cublasSgemmStridedBatched` | `128` | `1.19e-7` | `1.19e-7` |
| `cublasLtMatmul` | `128` | `1.19e-7` | `1.19e-7` |
| `cudnnConvolutionForwardF32` | `144` | `1.19e-7` | `1.19e-7` |
| `cudnnLayerNormForwardF32` | `32` | `2.38e-7` | `2.38e-7` |
| `cudnnRmsNormForwardF32` | `32` | `1.19e-7` | `1.19e-7` |
| `cudnnSoftmaxForwardF32` | `32` | `8.94e-8` | `7.45e-8` |
| `sdpa_attention_full` | `256` | `2.98e-8` | `4.47e-8` |
| `sdpa_attention_causal` | `256` | `5.96e-8` | `5.96e-8` |
| `cuda_oxide_saxpy` | `128` | `0.0` | `0.0` |
| `cutile_gemm_f32` | `64` | `1.19e-7` | `1.19e-7` |
| `cutile_flash_attn_f32` | `256` | `2.98e-8` | `4.47e-8` |

## 3. Security-Invariant Preservation Audit (`#4318`)

1. **Strict Backend Isolation**: Explicit `VK_ICD_FILENAMES` isolates Lavapipe (`lvp_icd.x86_64.json`) and Radeon 610M (`radeon_icd.x86_64.json`) runs; `ELYSIAN_CUDA_VK_BACKEND=nvidia` never silently falls back to `lvp_icd.x86_64.json`.
2. **Numerical & Pipeline Determinism**: All `12` ML shim kernels match within `<= 4.77e-7` across CPU software rasterizer (LLVM 21.1.8) and real RDNA2 hardware (`RADV RAPHAEL_MENDOCINO`), with `0` failed tests out of `44` on both ICDs.
3. **Honest Gate Accounting**: RTX 4090 L1 passthrough, upstream CUDA Samples, ONNX Runtime CUDA EP, and PyTorch CUDA parity remain tagged `hardware_blocked`; no emulated result closes a bare-metal or external-suite gate.
4. **Artifact Sanitization**: `tests/test_m31_bench_report.py` enforces schema consistency, exact speedup ratio computation, zero secrets, zero drive serials, zero home-directory paths, and zero em/en dashes.
