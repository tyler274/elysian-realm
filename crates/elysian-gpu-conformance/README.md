# elysian-gpu-conformance

Pure-safe `#![no_std]` (`#![forbid(unsafe_code)]`) GPU conformance suite and differential benchmark schema (`DAB-735`, `DAB-719`, `DAB-765`).

## Modules

- **`spirv_val`**: SPIR-V magic/version/bound header, word-count bounds, SSA single-definition uniqueness, structured CFG `OpLabel` to terminator checks, and `OpDecorate` target-ID validation.
- **`vk_cts`**: Vulkan CTS compute workgroup limits, descriptor binding uniqueness, `VK_PIPELINE_STAGE_2` / `VK_ACCESS_2` barrier legality, and timeline semaphore monotonicity.
- **`igt_kms`**: IGT multi-CRTC atomic commit exclusivity/`TEST_ONLY` rollback and HDCP 1.4/2.2/2.3 `Type0`/`Type1`/`CP_IRQ`/SRM conformance vectors.
- **`cuda_sdk`**: CUDA SDK grid/block dimension and shared-memory limits, stream FIFO ordering, cross-stream event dependency checks, and elapsed-time monotonicity.
- **`bench_schema`**: Linux 7.4 DMA-BUF/NVMe P2P vs host-bounce differential benchmark schema and regression-gate evaluator.
- **`loom_tests`**: exhaustive Loom DPOR models for concurrent timeline semaphore signal/wait monotonicity and stream-event visibility.

## License

Dual-licensed under `MIT OR Apache-2.0`.
