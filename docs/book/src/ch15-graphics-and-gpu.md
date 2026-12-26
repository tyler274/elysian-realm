# Chapter 15. Graphics, Wayland Display & Open GPU Stack

> **Status:** `[Shipped]` (DRM/KMS and open GPU stack models); physical multi-vendor DRM/HDCP remains `[hardware-blocked: DAB-638]`.

Desktop and compute workloads in Elysia rely on Wayland compositors, clean
Direct Rendering Manager (DRM/KMS) buffer sharing, and explicit
synchronization fences. Rather than embedding sprawling vendor C drivers inside
the kernel TCB, Elysia decomposes DRM core and vendor protocol state machines
into pure-safe `#![forbid(unsafe_code)]` Rust crates.

## 15.1. DRM Core & Buffer Synchronization

The pure-safe `drm` core models the lifecycle primitives shared by every open
GPU driver:

| Module | Responsibility |
| --- | --- |
| `gem.rs` | GEM buffer-object handles, reference accounting, and leak-free teardown |
| `gpuvm.rs` | Per-process GPU virtual-memory interval tracking and bounds validation |
| `exec.rs` | Wound-wait mutex ordering (`drm_exec`) preventing multi-buffer ABBA deadlocks |
| `syncobj.rs` | Timeline `drm_syncobj` explicit fences bridging CPU, display, and GPU queues |
| `sched.rs` | Bounded job-queue submission and dependency resolution |
| `dma_buf.rs` | PRIME `dma-buf` import/export state transitions matching [Chapter 11](ch11-devices-and-p2p.md) |
| `kani_proofs.rs`, `loom_tests.rs` | Bounded model checking and concurrency schedule verification |

Every handle lookup, VM-bind range, and fence sequence comparison executes
outside `unsafe` with checked arithmetic, exercised offline under Kani
bounded model checking {{cite:kroening2014cbmc}} and Miri Tree Borrows
{{cite:villani2025treeborrows}}.

## 15.2. Multi-Vendor Open Driver Architecture

Building atop the shared `drm` core, vendor-specific pure-safe crates separate
hardware register programming from command-ring and display state machines:

- **`drm-amd`:** Models AMD Radeon 610M (`GC 10.3.6` / `DCN 3.1.5` /
  `VCN 3.1.2` / `SDMA 5.2.6`), `DRM_AMDGPU_*` / `AMDGPU_HW_IP_*`, atomic
  BO alloc/map rollback, interrupt-handler ring (`AmdIhRing`), and
  `DcnScanoutState`.
- **`drm-intel`:** Models `DRM_XE_*`, `XeEngineClass`, `XeVmBindOp`,
  `XePte` (`GGTT`/`PPGTT`), `GucSubmissionRing` with invalid-job rollback, and
  64-byte stride-aligned `IntelDisplayPipe`.
- **`drm-msm`:** Models `DRM_MSM_*` / `MSM_PARAM_*`, `GmuHfiQueue`, and
  `DpuDisplayPipeline`.

## 15.3. Wayland Display & Headless Assurance

Above DRM/KMS, Wayland compositors isolate client surfaces and input routing
without granting clients global screen-capture or key-injection rights.
Automated headless browser and desktop oracles exercise rendering correctness,
sandbox isolation, and `zswap` memory-reclaim pressure under strict security
profiles. On the mobile reference laptop,
`nix/packages/thinkpad-p16-oracle/` (`tyler274/elysian-realm#55`,
`docs/runbooks/thinkpad-p16-gen2-bringup.md`) provides a strictly read-only
Stage 4B bring-up oracle for ThinkPad P16 Gen 2 (`21FA002TUS`), probing
`i7-13700HX` hybrid topology, Intel UHD + NVIDIA RTX 2000 Ada Laptop GPUs
(PRIME offload/sync, GSP-RM, CUDA readiness notes), dual NVMe, Wi-Fi 6E AX211,
Thunderbolt 4/USB4, S0ix (`s2idle`), and `2560x1600` 165Hz HiDPI scaling with
honest `skipped:<reason>` verdicts when hardware is absent.

Real-display scanout timing, VRR, and hardware video decode/encode soak tests
on bare-metal Cyrene Radeon 610M silicon remain pending hardware bring-up;
the standalone CUDA/`dma-buf` P2P differential-oracle crate is merged in
`tyler274/elysian-realm#60` (`DAB-548`, `crates/elysian-cuda-p2p-oracle/`,
bare-metal throughput still unmeasured).

## 15.4. Pure-Rust CUDA-to-Vulkan/SPIR-V 1.5 Layer & Multi-Head Plasma 6 VM

Wave 33 added vendor-agnostic compute translation and live Wayland desktop
validation across headless and multi-display KVM topologies:

- **CUDA-to-Vulkan/SPIR-V 1.5 (`33H`, `DAB-704`, merged `8e4b3709`):**
  `crates/elysian-cuda-vk-core/` (`#![forbid(unsafe_code)]`, zero deps) compiles
  PTX kernels directly to SPIR-V 1.5 with Kani `5/5` and Miri `6/6`, while
  `crates/elysian-cuda-vk/` dynamically loads `libvulkan.so.1` (automatic Mesa
  Lavapipe CPU fallback) and exports `55/55` CUDA Driver/Runtime symbols. Seven
  real PTX kernels (`7/7`) executed live on Lavapipe with zero NVIDIA GPU
  attached; bare-metal `GB202`/Blackwell execution remains pending.
- **Multi-CRTC Atomic KMS (`33I.1`, `DAB-705`, `Elysia#38` open):** Adds a
  const-generic pure-safe `KmsTable<NC, NCONN, NP, NFB>` atomic commit/rollback
  state machine (`9/9` host tests, `9/9` Miri, `3/3` zero-`kani::assume` Kani
  harnesses; currently open in review, not yet merged).
- **KDE Plasma 6.8.4 Wayland KVM bring-up (`33E` `#71` `4d94b17e`, `33F` `#72`
  `12a76043`, `33I.2` `#77` `caddf176`, all merged):** Progressed from `2/2`
  single-head encrypted-ZFS Plasma 6.8.4 Wayland boots and 7-stage branded
  interactive desktop runs (canon Hi Love Elf v8.5 / Miss Pink Elf artwork,
  left-shifted Qt6 SDDM card with circular avatar, `0` failed units, `0`
  coredumps) to dual-head extended displays, mixed `1.25` fractional scaling,
  live hotplug survival, and dual-head lockscreen verification.

## 15.5. Formal CFG Proofs, Khronos `spirv-val` Gate & Real-World CUDA-Samples Kernels

Wave 39 Track `39E.1` (`DAB-735`, `Refs #43`) hardens the pure-Rust
CUDA-to-Vulkan/SPIR-V 1.5 stack with structural CFG verification, an external
Khronos conformance gate, and expanded compute-kernel coverage on Mesa
Lavapipe:

- **SPIR-V 1.5 CFG well-formedness & block-termination validator:**
  `crates/elysian-cuda-vk-core/src/spirv.rs` adds pure-safe
  `is_spirv_terminator`, `is_valid_cfg_terminators`, and
  `validate_cfg_terminators`, wired directly into `compile_entry`. It enforces
  that every basic block ends with a valid terminator (`OpBranch`,
  `OpBranchConditional`, `OpSwitch`, `OpKill`, `OpReturn`, `OpReturnValue`,
  `OpUnreachable`, or `OpTerminateInvocation`), rejects instructions following a
  terminator inside a block, and rejects unclosed functions. Negative unit tests
  cover missing branches before `OpLabel`, missing returns before
  `OpFunctionEnd`, post-terminator dead instructions, unclosed `OpFunction`
  bodies, and non-zero reserved version bytes (`0xFF00_00FF` mask).
- **Zero-`kani::assume` formal verification & Miri:**
  `crates/elysian-cuda-vk-core/src/kani_proofs.rs` expands verification to
  `7/7` Kani `0.68.0` / CBMC `6.11.0` (`--solver cadical`) harnesses with `0`
  failures and `0` `kani::assume` calls, adding proofs for the CFG terminator
  validator (valid witness acceptance, missing-branch rejection, symbolic opcode
  classification) and 3-allocation `CUdeviceptr` range-table alignment,
  pairwise non-overlap, capacity conservation, and negative overlap rejection.
  Miri strict-provenance Tree Borrows passes `7/7`.
- **Khronos `spirv-val --target-env vulkan1.3` differential gate:**
  `crates/elysian-cuda-vk/` optionally dumps emitted modules via
  `ELYSIAN_CUDA_VK_DUMP_SPV_DIR`, and
  `nix/packages/cuda-vk-oracle/run_oracle.py` adds `--spirv-val` and
  `--require-spirv-val` to fail closed on any spec violation. On Mesa Lavapipe
  (`llvmpipe`, LLVM 21.1.8), Khronos `spirv-val` (`SPIRV-Tools v2026.4`,
  `1.4.363.0`) validates **`8/8`** emitted SPIR-V 1.5 modules with `0` failures
  (`skipped: false`).
- **Expanded 10-kernel Mesa Lavapipe CUDA-samples suite:**
  `nix/packages/cuda-vk-oracle/cuda_sdk_smoke.c` adds three real-world
  CUDA-samples-style PTX kernels with CPU reference checks alongside the seven
  Wave 33 kernels, bringing live Lavapipe execution to **`10/10` (`all_ok:
  true`)**:
  - `sgemm_tiled`: `16x16` tiled matrix multiplication (`2x2` grid of `8x8`
    blocks, shared-memory `tileA`/`tileB`, `bar.sync 0`, `fma.rn.f32`),
    `max_err=0.00e+00`.
  - `prefix_scan`: Hillis-Steele inclusive workgroup scan (`N=64` `u32`,
    shared-memory `sdata[64]`, `bar.sync 0` per pass), `final=381`.
  - `atomic_histogram`: `256`-element `16`-bin histogram using
    `atom.global.add.u32`.
  - Existing seven kernels: `shared_reduce` (`sum=2080`), `int32_atomic_sum`
    (`sum=-128`), `fill_2d` (`16x8`), `vector_add` (`N=256`),
    `vector_add_offset` (`base+256B`, `N=64`), `saxpy` (`FMA`, `N=256`), and
    `runtime_api`.
- **Planned `39E.2` real-world conformance roadmap:**
  Follow-up verification will layer external upstream test suites onto this
  baseline as headless and hardware bring-up environments permit:
  - **Vulkan conformance:** `VK-GL-CTS` / `deqp-vk` compute, barrier, shared
    memory, and SPIR-V robustness groups against Lavapipe and bare-metal GPUs.
  - **DRM/KMS regression:** `igt-gpu-tools` atomic modesetting, timeline
    `syncobj`, and PRIME `dma-buf` suites covering the open `drm*` crates.
  - **Shader and compute parity:** `Mesa Piglit` shader/compute tests and
    unmodified upstream `cuda-samples` binaries compiled through PTX-to-SPIR-V
    translation.
  - **Hardware scope:** Bare-metal `GB202`/Blackwell CUDA-on-Vulkan execution
    and real-display scanout timing remain blocked on physical hardware
    bring-up (`DAB-638`).

## 15.6. ML Runtime Shims and `NVIDIA/cuda-rust` Compatibility

Wave 39 Track `39E.1b` (`DAB-735`, `Refs DAB-719`) extends
`crates/elysian-cuda-vk/` with vendor-agnostic ML compute runtime shims and
official `NVIDIA/cuda-rust` dual-track compatibility backed by the existing
`elysian-cuda-vk-core` PTX-to-SPIR-V 1.5 compiler and dynamic `libvulkan.so.1`
backend (with Mesa Lavapipe CPU fallback):

| Module | Responsibility |
| --- | --- |
| `ml_kernels.rs` | Embedded PTX 8.0 kernels (`StorageBuffer`, `<= 128 B` push constants, shared memory, `bar.sync 0`, IEEE-754 `f32` `rsqrt` and range-reduced `exp`) |
| `ml_runtime.rs` | `libcublas`/`libcublasLt`/`libcudnn` C ABI shims, `CudaGraphManager` + `GraphLifecycleFsm`, `ManagedMemoryTracker`, and overflow-checked shape validators |
| `cuda_rust.rs` | `cuda-oxide` SIMT `DisjointSliceDesc` aliasing checks and `cuTile` / `cutile-rs` tile-IR lowering to SPIR-V 1.5 |
| `ml_kani_proofs.rs` | Zero-`kani::assume` bounded model-checking proofs for aliasing, tile budgets, graph lifecycle FSM, shape overflow, and managed memory non-overlap |

- **`libcublas` / `libcublasLt` shims:** Exports `cublasCreate_v2`,
  `cublasDestroy_v2`, `cublasSetStream_v2`, `cublasSgemm_v2`,
  `cublasSgemmStridedBatched`, `cublasLtCreate`, `cublasLtDestroy`, and
  `cublasLtMatmul`, dispatching `8x8` shared-memory tiled FP32 GEMM kernels
  (`sgemm_tiled`, `sgemm_batched`) with arbitrary `M, N, K` bounds guards.
- **`libcudnn` core operators:** Exports `cudnnCreate`, `cudnnDestroy`,
  `cudnnSetStream`, `cudnnConvolutionForwardF32`, `cudnnLayerNormForwardF32`,
  `cudnnRmsNormForwardF32`, `cudnnSoftmaxForwardF32`, and
  `cudnnScaledDotProductAttentionF32` (flash-attention-style online softmax
  with optional causal mask and butterfly dot reduction for `head_dim <= 64`).
- **CUDA Graphs and unified/managed memory:** Exports `cudaStreamBeginCapture`,
  `cudaStreamEndCapture`, `cudaGraphCreate`, `cudaGraphDestroy`,
  `cudaGraphInstantiate`, `cudaGraphExecDestroy`, `cudaGraphLaunch`,
  `cudaMallocManaged`, `cudaMemAdvise`, and `cudaMemPrefetchAsync` with
  automatic managed-metadata cleanup on `cuMemFree_v2` / `cudaFree`.
- **`NVIDIA/cuda-rust` dual-track layer:**
  - **SIMT track (`cuda-oxide`):** `DisjointSliceDesc` and
    `validate_disjoint_slices` enforce checked byte arithmetic and reject any
    overlap involving a mutable slice while allowing shared read-only aliasing.
  - **Tile track (`cuTile` / `cutile-rs`):** `TileKernelDesc`,
    `validate_tile_desc`, `lower_tile_to_ptx`, and `compile_tile_to_spirv`
    lower cooperative `Gemm` (`8x8x8`) and `FlashAttention` (`head_dim <= 64`)
    descriptors within `<= 48 KiB` shared memory and `<= 128 B` push constants.
- **Verification (Mesa Lavapipe + Khronos `spirv-val --target-env vulkan1.3`):**
  All **`20/20`** emitted SPIR-V 1.5 modules pass Khronos `spirv-val`
  (`SPIRV-Tools v2026.4`, `1.4.363.0`, `0` failed). Live Mesa Lavapipe
  (`llvmpipe`, LLVM 21.1.8) max absolute errors:
  - `cublasSgemm_v2` (`16x16`, `alpha=1.5`, `beta=0.5`): `4.77e-7`
  - `cublasSgemmStridedBatched` / `cublasLtMatmul` (`batch=2`, `8x8`): `1.19e-7`
  - `cudnnConvolutionForwardF32` (`NCHW 2x2x6x6`, `3x3`, `pad=1`): `1.19e-7`
  - `cudnnLayerNormForwardF32` (`2x16`): `2.38e-7`
  - `cudnnRmsNormForwardF32` (`2x16`): `1.19e-7`
  - `cudnnSoftmaxForwardF32` (`2x16`): `8.94e-8`
  - `sdpa_attention_full` / `sdpa_attention_causal` (`bh=2`, `seq=8`, `dim=16`):
    `2.98e-8` / `5.96e-8`
  - `cuda_oxide_saxpy` (`N=128`): `0.00e0`
  - `cutile_gemm_f32` (`8x8x8`): `1.19e-7`
  - `cutile_flash_attn_f32` (`bh=2`, `seq=8`, `dim=16`): `2.98e-8`
- **Follow-up notes:**
  `elysian-cuda-vk-core::spirv` currently emits `OpBitwiseAnd %uint` into a
  `%bool` variable for `and.pred`, so `ml_kernels.rs` combines predicates via
  `selp.u32` + `and.b32` + `setp.ne.u32` to keep all emitted modules
  `spirv-val`-clean; fixing `and.pred` / `or.pred` / `xor.pred` in
  `elysian-cuda-vk-core` is tracked under `DAB-735`. Bare-metal
  `GB202`/Blackwell execution remains pending hardware bring-up (`DAB-638`).

## 15.7. Cross-Vendor Hardware GPU Acceleration

Wave 41 Track `41H.1-cuda-vk-hw-gpu` (`Part of DAB-749`, `Refs DAB-735`,
`Refs DAB-719`, `Refs DAB-741`) promotes `crates/elysian-cuda-vk/` from
Lavapipe-only verification to cross-vendor hardware Vulkan GPU execution with
fail-closed backend policy, `DEVICE_LOCAL` VRAM backing, and persistent
`VkPipelineCache`:

- **Safe hardware selection policy (`hw_policy.rs`, `#![forbid(unsafe_code)]`):**
  Ranks physical devices strictly as `Discrete > Integrated > Virtual > CPU`,
  parses `ELYSIAN_CUDA_VK_BACKEND` (`auto`, `hardware-only`, `nvidia`, `amd`,
  `intel`, `lavapipe`), and fails closed on `hardware-only` or vendor-pinned
  modes when no matching non-CPU device is available.
- **VRAM memory tiers and chunked DMA staging:**
  Selects `ReBAR` (`DEVICE_LOCAL | HOST_VISIBLE | HOST_COHERENT`) first, then
  pure `DEVICE_LOCAL` VRAM backed by overflow-checked chunked DMA staging
  (`vkCmdCopyBuffer` for `HtoD`, `DtoH`, and `DtoD`), and finally
  `HOST_VISIBLE | HOST_COHERENT`. `vulkan_memory_tier_stats()` reports live
  allocation counts across all three tiers.
- **Vulkan capability discovery and API negotiation:**
  Negotiates Vulkan `1.3 -> 1.2`, queries `VkPhysicalDeviceSubgroupProperties`
  (wired directly into `CU_DEVICE_ATTRIBUTE_WARP_SIZE`), enumerates
  `VK_KHR_shader_float16_int8`, `VK_KHR_cooperative_matrix`,
  `VK_KHR_external_memory_fd`, and `VK_EXT_external_memory_dma_buf`, and
  discovers dedicated async compute and transfer queue families.
- **Persistent `VkPipelineCache`:**
  Loads and saves driver pipeline caches via `ELYSIAN_CUDA_VK_PIPELINE_CACHE`,
  falling back cleanly to an empty cache if existing cache bytes are
  incompatible. `flush_vulkan_pipeline_cache()` writes updated bytes on demand
  and during backend teardown.
- **Queue synchronization:**
  Compute dispatches emit a pre-dispatch `HOST_WRITE | TRANSFER_WRITE ->
  SHADER_READ | SHADER_WRITE` barrier and a post-dispatch `SHADER_WRITE ->
  HOST_READ | TRANSFER_READ | SHADER_READ | SHADER_WRITE` barrier matching the
  corresponding pipeline stage masks.

### Live 3-Driver Verification on Cyrene (`nix/packages/cuda-vk-hw-bench`)

Measured in isolated subprocesses using release integration test binaries
(`hw_gpu_cross_vendor` and `fail_closed_cpu`) via
`nix/packages/cuda-vk-hw-bench/run_bench.py`:

| Backend | Device (Vendor ID) | Vulkan API | Type / Subgroup | Queue Families | `VkPipelineCache` | `256x256` GEMM | `512x512` GEMM | `16 MiB` `DtoD` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `nvidia` | NVIDIA GeForce RTX 4090 (`0x10de`) | `1.4.357` | Discrete / `32` | compute `2` (dedicated), transfer `1` | `79015 B` | `0.225 ms` (`148.888 GFLOPS`) | `0.299 ms` (`898.306 GFLOPS`) | `0.239 ms` (`65.474 GiB/s`) |
| `amd` | AMD Ryzen 9 9950X3D iGPU, RADV RAPHAEL_MENDOCINO (`0x1002`) | `1.4.363` | Integrated / `64` | compute `1` (dedicated), transfer `1` | `8124 B` | `0.448 ms` (`74.831 GFLOPS`) | `4.020 ms` (`66.782 GFLOPS`) | `0.635 ms` (`24.614 GiB/s`) |
| `lavapipe` | llvmpipe, LLVM 21.1.8 (`0x10005`) | `1.4.363` | CPU / `8` | compute `0` (shared), transfer `0` | `32 B` | `1.863 ms` (`18.015 GFLOPS`) | `11.525 ms` (`23.293 GFLOPS`) | `0.568 ms` (`27.501 GiB/s`) |

All three backends passed **8/8** kernels (`cublasSgemm_v2`,
`cublasSgemmStridedBatched`, `cudnnConvolutionForwardF32`,
`cudnnLayerNormForwardF32`, `sdpa_attention_f32`, `cuda_oxide_saxpy`,
`cutile_gemm_f32`, and `cutile_flash_attn_f32`) with `max_err <= 4.77e-7`
(threshold `1e-5`), passed byte-exact `1 MiB` `HtoD -> DtoD -> DtoH` VRAM
roundtrips, and reported `fp16=true` and `dmabuf_interop=true` (`cooperative_matrix=true`
on RTX 4090 and Lavapipe, `false` on RADV Raphael Mendocino). Negative
fail-closed checks confirmed `ELYSIAN_CUDA_VK_BACKEND=hardware-only` and
`ELYSIAN_CUDA_VK_BACKEND=nvidia` both reject `lvp_icd.x86_64.json`.

All three Cyrene ICDs expose ReBAR (`DEVICE_LOCAL | HOST_VISIBLE | HOST_COHERENT`),
so live allocations landed in `RebarDeviceLocalHostVisible` (`rebar=2,
device_local_staged=0, host_visible=0`). The non-ReBAR `DeviceLocalStaged`
chunked DMA staging planner is covered by unit tests, Miri, and Kani proofs.

## 15.8. Wave 52 PTX-to-SPIR-V 1.5 Expansion & Cross-Platform CUDA 12.x ABI

Wave 52 merged two foundational upgrades across `crates/elysian-cuda-vk-core/`
and `crates/elysian-cuda-vk/`:

- **Wave 52A (`elysian-realm#162`, `c913abdb`, `DAB-786`, merged):** Expanded
  the `#![forbid(unsafe_code)]` PTX parser and SPIR-V 1.5 compute compiler
  {{cite:khronos2024spirv15}} while keeping downstream `CompileOptions` and
  `CompiledKernel` compatibility intact:
  - Added `PtxType::F16` and `PtxType::BF16` with pure-integer IEEE-754
    conversions (`f16_to_f32_bits`, `f32_to_f16_rn`, `bf16_to_f32_bits`,
    `f32_to_bf16_rn`), vendor-agnostic SPIR-V 1.5 lowering requiring zero
    `Float16`/`BFloat16` device capabilities, and overflow-checked
    `is_shared_offset_in_bounds`.
  - Failed closed on predicated non-uniform `@p bar.sync` / `@p barrier`,
    added `atom.shared.<op>.<type>`, added `GLSL.std.450` math (`sqrt`,
    `rsqrt`, `ex2`, `lg2`, `sin`, `cos`), and added warp shuffle
    (`shfl.sync.{idx,bfly,down,up}`) behind
    `CompileCapabilities::subgroup_shuffle`.
  - Added `is_valid_structured_merges` / `validate_structured_cfg` enforced in
    `compile_entry_detailed` and the `CoOpMatrixTileSpec` /
    `select_mma_lowering` hook negotiating `SPV_KHR_cooperative_matrix` with
    portable scalar/shared FMA fallback.
  - Verified with `13/13` unit tests, Miri Tree Borrows (`13/13`, `0` leaks),
    `4/4` new zero-`kani::assume` Kani `0.68.0` harnesses (`0/82` failed), and
    Verus (`formal/verus/cuda_vk_ptx_spirv_invariants.rs`, `13` verified, `0`
    errors).
- **Wave 52B (`elysian-realm#164`, `b32fcc72`, `DAB-785`, merged):** Hardened
  `crates/elysian-cuda-vk/` for cross-platform Vulkan {{cite:khronos2022vulkan13}}
  loading and CUDA 12.x ABI parity:
  - Isolated raw `dlopen`/`dlsym`/`dlclose` and Windows `kernel32` FFI inside
    the RAII `VulkanLibrary` wrapper (`platform.rs`, covering Linux, FreeBSD,
    Android, macOS MoltenVK portability extensions, and Windows) and switched
    all `57` Vulkan function-pointer typedefs to `extern "system"`.
  - Pinned `#[repr(C)]` CUDA 12.x ABI structs (`CUuuid`, `CudaDeviceProp` at
    `1032` bytes, `CudaPointerAttributes`, `CUmemLocation`, `CUmemAccessDesc`)
    with `size_of` / `offset_of!` unit tests, implemented `cuGetProcAddress` /
    `cuGetProcAddress_v2`, and switched opaque handle conversions to strict
    provenance (`ptr::without_provenance_mut` / `.addr()`).
  - Exported `81/81` required symbols (`155` total `cu*`/`cuda*`/`__cuda*`
    dynamic exports) and verified with `29/29` unit tests,
    `c_abi_conformance` (`1/1`), `hw_gpu_cross_vendor` (`1/1`), Miri Tree
    Borrows (`27/27`, `0` leaks), Loom DPOR (`2/2`), Kani `0.68.0`
    zero-`kani::assume` harnesses (`6/6`), and Verus
    (`formal/verus/cuda_vk_abi_invariants.rs`, `20` verified, `0` errors).

Follow-up cross-platform packaging and extra shim work (`elysian-realm#163`,
`DAB-787`) remains open in review. Native macOS MoltenVK, Windows `vulkan-1.dll`,
FreeBSD/Android dynamic-loader runs, and bare-metal multi-vendor discrete GPU
matrix validation (`DAB-638`) remain unverified.
