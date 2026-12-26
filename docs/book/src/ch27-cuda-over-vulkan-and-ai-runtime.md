# Chapter 27. CUDA-over-Vulkan and the Cross-Vendor AI Runtime

> **Status:** `[In Progress]` (3-ICD CUDA-VK runtime and conformance crates); bare-metal ElyOS guest execution remains `[hardware-blocked: DAB-638]`.

This chapter documents the clean-room, pure-Rust CUDA-over-Vulkan execution
stack (`crates/elysian-cuda-vk-core`, `crates/elysian-cuda-vk`, and
`crates/elysian-cuda-ml-abi`) and its Wave 53 through Wave 67 bring-up,
performance optimization, and security hardening milestones. The runtime lowers
PTX shaders directly to SPIR-V 1.5 {{cite:khronos2024spirv15}} and executes
them through Vulkan 1.3 {{cite:khronos2022vulkan13}} with zero C/C++ runtime
dependencies in the core compiler and ABI facade.

## 27.1. Architecture: Fatbin, PTX-to-SPIR-V, and Multi-Major C ABI

Across Waves 52 through 65, the stack grew from an initial loader stub into a
versioned cross-vendor GPU runtime:

- **Fatbin and PTX lowering (`elysian-cuda-vk-core`):** Supports LZ4/zlib
  fatbin decompression, v1/v2 wrapper parsing, PTX 6 through 9 targeting
  `sm_50` through `sm_120`, and fail-closed rejection of SASS-only cubins
  (`elysian-realm#170`, `911d27e7`). Emits SPIR-V `OpTypeCooperativeMatrixKHR`
  with `VK_KHR_cooperative_matrix` negotiation (`elysian-realm#172`, `a7e3c8e9`).
- **Multi-major CUDA C ABI (`elysian-cuda-vk`):** Ships versioned CUDA 12.x
  and 13.x ABI snapshots, per-major SONAMEs, `cuGetExportTable` registration,
  `_ptds`/`_ptsz` per-thread default streams, and legacy aliases
  (`elysian-realm#168`, `060c1a6b`; `elysian-realm#169`, `dcbff7a7`).
- **Unmodified `nvcc` compatibility ratchet:** Exercises unmodified `nvcc`
  12.9 and 13.5 binaries against Mesa Lavapipe in CI with a monotonic
  pass/xfail/fail ratchet (`elysian-realm#171`, `447d64a1`), wired alongside
  a live `vulkan-hw` job (`elysian-realm#203`, `d0f1ac0d`).
- **ML runtime facade and conformance harnesses:** Exposes a pure-Rust `cdylib`
  C-ABI facade with multi-ICD discovery (`elysian-realm#194`, `b5cffef1`),
  clean-room math/ML library contracts (`elysian-realm#189`, `f6b35af9`), and
  conformance harnesses for the CUDA ecosystem (`#186`, `0ace6e7a`), first-party
  GPU applications (`#196`, `2a0d6b3d`), ONNX Runtime `CUDAExecutionProvider`
  (`#197`, `f74015f8`), and PyTorch CUDA / Triton / cuTile (`#201`, `3ebd230b`).
- **Storage-to-GPU streaming:** On the kernel side, `dmabuf-nvme` adds GDS LLM
  streaming, transport classification, and ARC backpressure (`Elysia#115`,
  `1c510739`), paired with the `elysian-gds-llm-oracle` differential probe
  (`elysian-realm#191`, `46a2fb7b`).

## 27.2. Cross-Vendor Execution on RTX 4090, AMD RADV, and Lavapipe

Wave 66 Track 66E (`elysian-realm#206`, in flight, `DAB-1150`) eliminated
per-launch `CompiledKernel` cloning (via `Arc<KernelLaunchMeta>`), replaced
per-launch binding (`<= 16`) and push-constant (`<= 128 B`) heap `Vec`
allocations with stack buffers, cached ML kernel `func_id` lookups in
`MlRuntimeState::func_cache`, cached persistent per-pipeline `VkDescriptorSet`
handles, and added a pure-Rust PTX `sgemm_tiled_32x32` kernel (`16x16` threads,
`2x2` register-blocked `32x32` tile, `2 KiB` shared memory, routed when
`m >= 16 && n >= 16`).

### Measured 3-ICD Same-Window A/B (`--release`, Cyrene, `elysian-realm#206`)

Median of 9 iterations on hardware GPUs and 3 iterations on Lavapipe,
comparing `sgemm_tiled` (8x8) against `sgemm_tiled_32x32` (32x32):

| Device (PCI Vendor) | `gemm_256` (8x8 -> 32x32) | `gemm_512` (8x8 -> 32x32) | `sdpa_4x32x64` | `conv2d_2x8x32` | `desc_update_skips` |
| --- | --- | --- | --- | --- | --- |
| NVIDIA GeForce RTX 4090 (`0x10de`) | `0.325 ms` (`103.15 GF`) -> `0.304 ms` (`110.27 GF`) | `0.512 ms` (`523.80 GF`) -> `0.559 ms` (`480.03 GF`); calm host `0.109 ms` (`2452.84 GF`) | `0.155 ms` | `0.156 ms` | `58/64` (`90.6%`) |
| AMD RADV RAPHAEL_MENDOCINO (`0x1002`) | `0.474 ms` (`70.82 GF`) -> `0.271 ms` (`123.60 GF`, **`1.75x`**) | `5.215 ms` (`51.47 GF`) -> `1.874 ms` (`143.26 GF`, **`2.78x`**) | `0.118 ms` | `0.198 ms` | `58/64` (`90.6%`) |
| Mesa Lavapipe LLVM 21.1.8 (`0x10005`) | `3.974 ms` (`8.44 GF`) -> `1.668 ms` (`20.12 GF`, **`2.38x`**) | `27.012 ms` (`9.94 GF`) -> `12.102 ms` (`22.18 GF`, **`2.23x`**) | `2.079 ms` | `0.654 ms` | `22/28` (`78.6%`) |

### End-to-End `hw_gpu_cross_vendor` (3 iterations, persisted `VkPipelineCache`)

| Device | `gemm_256` before -> after | `gemm_512` before -> after | `odd 33x35x19` max err |
| --- | --- | --- | --- |
| RTX 4090 | `0.235 ms` (`142.6 GF`) -> `0.258 ms` (`130.2 GF`); calm `0.089 ms` (`375.6 GF`) | `0.120 ms` (`2241.5 GF`) -> `0.272 ms` (`987.6 GF`); calm `0.109 ms` (`2452.8 GF`) | `2.384e-7` |
| AMD RADV | `0.430 ms` (`78.0 GF`) -> `0.240 ms` (`139.6 GF`, **`1.79x`**) | `6.437 ms` (`41.7 GF`) -> `2.108 ms` (`127.3 GF`, **`3.05x`**) | `2.384e-7` |
| Lavapipe | `2.160 ms` (`15.5 GF`) -> `0.938 ms` (`35.8 GF`, **`2.30x`**) | `12.556 ms` (`21.4 GF`) -> `8.014 ms` (`33.5 GF`, **`1.57x`**) | `2.384e-7` |

Concurrent swarm CPU/PCIe load varied NVIDIA host-wait fence latency during
the final end-to-end window; the calm-host figures are reported separately
above and recorded in `crates/elysian-cuda-vk/bench/w66e-3icd-summary.json`.
Bare-metal ElyOS guest execution remains `[hardware-blocked: DAB-638]`.

## 27.3. ER-1 and ER-2 Security Hardening

Security auditing of Wave 66E caught two concrete defects before merge, both
remediated on `elysian-realm#206` (in flight, verified on `144fb364` /
`cfe2cf60`):

1. **ER-1 (`CWE-400` descriptor-pool starvation DoS):** A single fixed
   `VkDescriptorPool` (`max_sets: 128`) exhausted under persistent per-pipeline
   caching. Replaced with bounded growable `desc_pools: Vec<VkDescriptorPool>`
   (`MAX_DESC_POOLS = 64`, `DESC_POOL_MAX_SETS = 128`,
   `DESC_POOL_DEFAULT_DESCS = 1024`, `MAX_PIPELINE_BINDINGS = 4096`), per-pool
   ownership recorded on `VulkanPipeline`, `evict_one_desc_set` fallback on
   pool exhaustion, and lazy re-allocation after binding validation. Verified
   live by creating 160 distinct pipelines on RTX 4090 and AMD RADV.
2. **ER-2 (`u32` wraparound and Vulkan VUID UB):**
   - Tightened `validate_gemm_shapes` against tile-rounding overflow (`m + 31`,
     `n + 31`, `k + 7`) and `u32` byte-offset overflow (`m * n * 4`,
     `m * k * 4`, `k * n * 4`), and replaced `(k_dim + 7) >> 3` with
     overflow-free `(k_dim == 0 ? 0 : ((k_dim - 1) >> 3) + 1)` using `sub.u32`
     across `sgemm_tiled`, `sgemm_batched`, and `sgemm_tiled_32x32`.
   - Replaced clamping with fail-closed `validate_descriptor_buffer_range`
     enforcing `VUID-00340` (`off < buf_size`) and `VUID-00341` (non-zero
     `range` or `VK_WHOLE_SIZE`; rejects `range > buf_size - off`).

## 27.4. Formal Verification Status

On `elysian-realm#206` (in flight), the runtime and compiler core pass:

- **Verus** {{cite:lattuada2023verus}}: `138 verified (0 errors)` across
  bound files (`55 verified (0 errors)` core `cuda_vk_*.rs`).
- **Kani `0.68.0` / CBMC `6.11.0`** {{cite:kroening2014cbmc}}: `7/7` `ml_`
  harnesses verified with zero `kani::assume`, including
  `kani_sgemm_32x32_tile_and_offset_wrap_freedom`.
- **Loom DPOR**: `6/6` concurrency proofs (`LOOM_MAX_PREEMPTIONS=2 --release`).
- **Miri Tree Borrows** {{cite:villani2025treeborrows}}: strict-provenance
  leak-ON `3/3` (`vulkan::tests::` + `shape_validators`) and `22/22` in
  `elysian-cuda-vk-core`, zero leaks.
- **SPIR-V validation**: `spirv-val --target-env vulkan1.3` `21/21` valid.

## 27.5. Note on `ElyOS` Self-Hosting Synergy

The same cross-vendor mindset governs the `ElyLD` + `ElyMalloc` + `OpenZFS`
self-hosting ladder (Chapter 25). By Wave 66 (`Elysia#102`, `a3265bf6`;
`Elysia#113`, `cf41de1d`; `elysian-realm#208`, in flight), live Cyrene KVM
execution advanced from `0/9` to `1/9` (`cc_hello` passing with zero
`nr=275` `splice` errors) while shrinking non-`ElyLD` ELFs in `selfhost-core`
from `131` to `125` (`87.876%` `ElyLD` coverage).
