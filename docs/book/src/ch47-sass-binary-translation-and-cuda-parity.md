# Chapter 47. SASS Binary Translation and CUDA Parity (`M33`)

Milestone `M33` completes Elysia's clean-room 3-tier CUDA kernel execution pipeline without vendoring proprietary NVIDIA blobs, decrypted opcode tables, LLVM sources, or ROCm sources. When a CUDA fatbin arrives, the runtime routes each kernel deterministically across native Rust math libraries (Tier 1), portable PTX lowered to SPIR-V 1.6 (Tier 2), and - only with explicit policy opt-in - stripped ELF64 CUBIN SASS decoded, optimized, and lifted to SPIR-V 1.6 (Tier 3).

## 47.1 Three-Tier Routing Architecture

The crate stack maps cleanly onto the three routing tiers enforced by `elysian_cubin_elf::router::route_kernel_artifact`:

- **Tier 1 (`NativeLibFastPath`)**: `crates/elysian-cuda-ml-libs` provides pure-Rust reference math kernels and NCCL collective planning (`NCCL_MAX_RANKS = 64`, `NCCL_MAX_ELEMENTS = 1_048_576`).
- **Tier 2 (`FatbinPtx`)**: `crates/elysian-cuda-vk-core` and `crates/elysian-cuda-vk` lower portable PTX payloads to Vulkan 1.3 SPIR-V 1.6 compute pipelines with checked Buffer Device Address (BDA) semantics and explicit ICD isolation (Chapter 45).
- **Tier 3 (`StrippedSass`)**:
  - `crates/elysian-cubin-elf`: pure-safe fatbin container parser (`FATBIN_MAGIC = 0xBA55ED50`), bounded LZ4/Zstd decompression (`MAX_COMPRESSION_RATIO = 64`), ELF64 `EM_CUDA = 190` section/metadata parser, and lock-free absorbing `AtomicCubinCacheLatch` with disjoint 21-bit tier counters.
  - `crates/elysian-sass-ir`: `#![no_std]`, `#![forbid(unsafe_code)]` typed instruction IR for SM75/SM80/SM89/SM90 with validated register, predicate, stall, and barrier domains.
  - `crates/elysian-sass-decode`: clean-room 128-bit instruction container decoder/encoder and state latch.
  - `crates/elysian-sass-opt`: four semantics-preserving passes over up to `MAX_OPT_INSTRS = 16_384` instructions (`dead_scoreboard`, `imad_fold`, `pred_select`, and 5-step `warp_reduce`).
  - `crates/elysian-sass-lift`: bounded structured CFG builder with `BSSY`/`BSYNC` reconvergence (`MAX_STRUCTURED_CFG_DEPTH = 64`, `MAX_CFG_BLOCKS = 4_096`), SSA construction, checked `Workgroup` (`MAX_WORKGROUP_BYTES = 49_152`) and BDA lowering, and SPIR-V 1.6 emission (`SPIRV_VERSION_1_6 = 0x00010600`).

If neither a native symbol nor compatible PTX is available and `allow_sass_fallback` is `false`, `route_kernel_artifact` fails closed with `CubinError::NoCompatibleArtifact`.

## 47.2 Independent Differential Oracle & Conformance Boundary

`scripts/sass_diff_oracle.py` separates clean-room self-testing from proprietary tool verification:

- Synthetic micro-kernel fixtures (`tests/sass-decode-baseline.json`) pass `5/5` cases (`19` reference instructions) completely offline.
- Optional `--exec-oracle {cuobjdump,nvdisasm}` probing runs only when a user supplies NVIDIA tools on `PATH`. On hosts without them, both entries stay tagged `[env-blocked]`.
- `crates/elysian-pytorch-cuda-conformance` models PyTorch CUDA allocator/stream/graph/numerics semantics and Triton/cuTile PTX lowering over pure-safe interfaces, while full upstream PyTorch CUDA, CUDA Samples, and ONNX Runtime CUDA EP suites remain tagged `[hardware-blocked]` pending RTX 4090 passthrough.

## 47.3 Zen 5 Multi-ICD Release Performance

Full methodology and per-run numbers live in [`docs/benchmarks/m33-sass-vs-ptx-vs-native.md`](../../benchmarks/m33-sass-vs-ptx-vs-native.md). Measured on **AMD Ryzen 9 9950X3D** (`Linux 7.3.8`, `mesa-26.3.2`, `vulkan-loader-1.4.363.0`, `--release --test-threads=1`):

| Stage / Suite | Backend | Result | 3-Run Median |
| --- | --- | --- | ---: |
| Tier 1 `elysian-cuda-ml-libs:tier1_math_parity` | CPU | `4/4 passed` | `5.81 ms` |
| Tier 2 `elysian_cuda_vk_core` (`lib`) | CPU | `35/35 passed` | `43.76 ms` |
| Tier 2 `elysian_cuda_vk` (`44` tests) | Lavapipe (`lvp_icd.x86_64.json`) | `44/44 passed` | `402.59 ms` |
| Tier 2 `elysian_cuda_vk` (`44` tests) | Radeon 610M (`radeon_icd.x86_64.json`) | `44/44 passed` | `258.53 ms` |
| Tier 3 `elysian_cubin_elf` + `sass_ir` + `sass_decode` + `sass_lift` (`lib`) | CPU | `19/19 passed` | `21.82-47.52 ms` |
| Tier 3 `elysian-sass-opt:sass_opt_tests` | CPU | `6/6 passed` | `7.00 ms` |
| Tier 3 `elysian-sass-lift:spirv_val` | CPU (`spirv-val`) | `5/5 passed` | `1855.98 ms` |

Radeon 610M executes the full `44`-test `elysian-cuda-vk` suite **`1.56x` (`15572 bps`)** faster than Lavapipe (`1.64x` on `c_abi_conformance`, `1.96x` on `hw_gpu_cross_vendor`). Within Tier 3, external `spirv-val` validation is roughly `51x` slower than the in-process lifter unit tests, reinforcing the need for content-addressed SPIR-V caching.

## 47.4 Formal Parity & Safety Invariants

Standalone Verus proof `formal/verus/sass_perf_parity_invariants.rs` (registered in `formal/proof-manifest.d/w91d-sass-perf.toml`, `binding = "model-bound"`) discharges:

- Strict 3-tier priority ordering and fail-closed rejection when `allow_sass_fallback == false`.
- Non-aliasing across the three 21-bit tier counters and absorbing fault bit in `pack_cache_latch`.
- Monotonicity and parity of basis-point speedup comparisons (`spec_speedup_bps`), witnessed by the measured `402590 us` vs `258530 us` Radeon 610M speedup (`15572 bps`).
- Lift, optimizer, BDA, workgroup shared-memory, and NCCL collective bounds parity against the live crate constants.
- Error-budget transitivity across dual-ICD numerical comparisons.

All discrete RTX 4090 (`nvidia_icd.json`, `620.85.02`) and external proprietary-tool gates remain honestly marked `[hardware-blocked]` or `[env-blocked]`.
