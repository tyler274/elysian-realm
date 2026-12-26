# Chapter 45. CUDA-over-Vulkan v2, Buffer Device Address, and Multi-ICD Performance (`M31`)

Milestone `M31` evolves Elysia's clean-room CUDA-over-Vulkan translation layer into a multi-vendor GPU compute stack supporting Vulkan 1.3 Buffer Device Address (BDA) pointer semantics, SPIR-V 1.6 compute lowering, Dark-API driver export parity, shader-cache hygiene, and ZLUDA isolation without vendoring proprietary NVIDIA, AMD ROCm, or LLVM blobs.

## 45.1 Crate Architecture

- **`crates/elysian-cuda-vk-core`**: pure-safe core IR, PTX/ML lowering, SPIR-V 1.6 validation, and bounds checks (`35/35` release unit tests in `0.03 s`).
- **`crates/elysian-cuda-vk`**: Vulkan 1.3 runtime, `cublas`/`cublasLt`/`cudnn`/`sdpa`/`cuda_oxide`/`cutile` shim dispatch, explicit ICD backend selection, cooperative-matrix negotiation, and Loom concurrency checks (`44/44` tests passing on both Lavapipe and Radeon 610M iGPU).
- **`crates/elysian-cuda-ecosystem`, `elysian-cuda-ml-abi`, `elysian-cuda-ml-libs`**: driver/runtime ABI tables, stream/event/memory contracts, and ML framework shim crates.
- **`crates/elysian-onnx-cuda-conformance`, `elysian-pytorch-cuda-conformance`, `elysian-firstparty-gpu-conformance`, `elysian-zluda-oracle`**: conformance harnesses keeping external upstream binary suites honestly separated from clean-room tests.

## 45.2 Multi-ICD Benchmarks (Lavapipe vs Radeon 610M iGPU)

Full tables, per-kernel error bounds, and the `#4318` 4-point Security-Invariant Preservation Audit live in [M31 CUDA-over-Vulkan v2 Multi-ICD Benchmarks](../../benchmarks/m31-cuda-vulkan-v2-bench.md) (`tests/m31-cuda-vulkan-v2-bench.json`):

| ICD / Device | Tests | Cold Run | Warm Median | Harness | Max ML Error |
| --- | ---: | ---: | ---: | ---: | ---: |
| `lvp_icd.x86_64.json` (`llvmpipe LLVM 21.1.8`) | `44/44` | `584 ms` | `397 ms` | `0.37 s` | `4.77e-7` |
| `radeon_icd.x86_64.json` (`RADV RAPHAEL_MENDOCINO`, `1002:13c0`) | `44/44` | `280 ms` | `245 ms` | `0.23 s` | `4.77e-7` |

The Radeon 610M iGPU achieves a **`1.62x`** (`16204 bps`) warm-median speedup over Lavapipe across the identical release test binary with exact numerical parity (`<= 4.77e-7` across all `12` ML shim kernels).

## 45.3 Honest RTX 4090 & External-Suite Boundary

Full RTX 4090 (`10de:2684`) L1 passthrough, upstream NVIDIA CUDA Samples, ONNX Runtime `CUDAExecutionProvider`, and PyTorch CUDA parity suites remain strictly **`hardware_blocked`** pending explicit opt-in and external test binaries. A read-only host Vulkan enumeration check (`hw_gpu_cross_vendor`) passed `9/9` kernels in `0.85 s` (`max_err = 4.77e-7`) without claiming or modifying the live GPU.
