# Chapter 22: Vulkan Tensor Cores, XMX, WMMA, and Ray Tracing Cores

> **Status:** `[In Progress]` (Vulkan tensor/RT shader validators); physical XMX/WMMA/RT hardware remains `[hardware-blocked: DAB-638]`.

`DAB-750` delivers cross-vendor hardware-acceleration support for Vulkan
matrix engines (NVIDIA Tensor Cores, AMD WMMA, Intel XMX) and hardware ray
tracing pipelines (`VK_KHR_acceleration_structure`, `VK_KHR_ray_query`,
`VK_KHR_ray_tracing_pipeline`, SER, mesh shaders, and opacity micromaps).

## Crate Layout

The standalone workspace lives in `crates/elysian-vk-hw-accel/` and is
dual-licensed under `MIT OR Apache-2.0`:

- `elysian-vk-hw-accel-core`: pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]`
  library with zero external dependencies. Provides:
  - `extensions`: 29-entry registry covering `VK_KHR_*`, `VK_EXT_*`, `VK_NV_*`,
    `VK_INTEL_*`, and `VK_AMD_*` matrix and ray-tracing extensions, transitive
    dependency closure resolver (`resolve_dependency_closure`), and
    `HardwareCapabilities` classifier.
  - `spirv`: minimal section-ordered SPIR-V 1.6 (`0x0001_0600`) word builder.
  - `coop_matrix`: `CoopMatrixTile` validation, overflow-checked GEMM buffer
    sizing, IEEE-754 binary16 conversion, CPU FP32 reference GEMM, and pure-safe
    `SPV_KHR_cooperative_matrix` shader emitter (`D = A * B + C`).
  - `ray_query`: `RayDesc` validation, 256-byte BLAS/TLAS backing and
    scratch-alignment sizing, Moller-Trumbore CPU reference intersection, and
    pure-safe `SPV_KHR_ray_query` compute shader emitter.
  - `kani_proofs`: 4 zero-`kani::assume` formal proofs verified with Kani
    `0.68.0` / CBMC `6.11.0`.
- `elysian-vk-hw-accel-runner`: zero-external-dependency live Vulkan probe and
  compute execution harness loading `libvulkan.so.1` via `dlopen`. Supports
  `dump-spv`, `probe`, and `run-live`.
- `nix/packages/vk-hw-accel-oracle/`: Nix-packaged Python oracle validating
  both emitted SPIR-V modules with Khronos `spirv-val --target-env vulkan1.3`
  and executing `run-live` across discovered Vulkan ICDs.

## SPIR-V 1.6 Shaders

Both emitted compute shaders pass `spirv-val --target-env vulkan1.3`:

| Shader | Size | Required Capabilities / Extension | Bindings (set 0) |
| --- | ---: | --- | --- |
| `coop_matrix_gemm.spv` | 1084 bytes | `Float16`, `StorageBuffer16BitAccess`, `VulkanMemoryModel`, `SPV_KHR_cooperative_matrix` | 0: `A` (f16), 1: `B` (f16), 2: `C/D` (f32) |
| `ray_query_trace.spv` | 1720 bytes | `RayQueryKHR`, `SPV_KHR_ray_query` | 0: `TLAS`, 1: `rays[]`, 2: `hits[]` |

## Live Cyrene Hardware Measurements

Observed directly on host Cyrene via `elysian-vk-hw-accel-runner run-live` and
`vk_hw_accel_oracle.py run` (all three installed Vulkan ICDs tested):

| Device | Type | Driver / API | Subgroup | Tracked Exts | Coop Matrix GEMM | Ray Query Trace |
| --- | --- | --- | ---: | ---: | --- | --- |
| `NVIDIA GeForce RTX 4090` (`0x10de:0x2684`) | `DISCRETE_GPU` | NVIDIA `620.85.02` / `1.4.357` | 32 | 25/29 | `ok` (`16x16x16`, `max_err=0.000000`) | `ok` (`hit0_t=5.000000`, `t_err=0.000000`, `hit1_type=0`) |
| `AMD Ryzen 9 9950X3D 16-Core Processor (RADV RAPHAEL_MENDOCINO)` (`0x1002:0x13c0`) | `INTEGRATED_GPU` | Mesa `26.3.2` / `1.4.363` | 64 | 14/29 | `unsupported` (no `VK_KHR_cooperative_matrix` on RDNA2 iGPU) | `ok` (`hit0_t=5.000000`, `t_err=0.000000`, `hit1_type=0`) |
| `llvmpipe (LLVM 21.1.8, 256 bits)` (`0x10005:0x0000`) | `CPU` | Mesa `26.3.2` / `1.4.363` | 8 | 14/29 | `ok` (`8x8x8`, `max_err=0.000000`) | `ok` (`hit0_t=5.000000`, `t_err=0.000000`, `hit1_type=0`) |

Notes:

- Host Cyrene carries an **RTX 4090** (`0x10de:0x2684`), advertising 21
  cooperative-matrix tile shapes including `16x16x16` FP16-to-FP32, `16x8x16`,
  `16x8x8`, `16x16x32` INT8/UINT8, and 5 lower-precision FP8/BF16 tiles, plus
  `VK_NV_cooperative_matrix2`, `VK_NV_cooperative_vector`,
  `VK_KHR_shader_bfloat16`, `VK_EXT_shader_float8`,
  `VK_NV_ray_tracing_invocation_reorder`, `VK_EXT_opacity_micromap`,
  `VK_NV_cluster_acceleration_structure`, and
  `VK_NV_partitioned_acceleration_structure`.
- On AMD RADV (`RAPHAEL_MENDOCINO`, RDNA2 iGPU), `VK_AMD_shader_core_properties2`
  and full `VK_KHR_ray_query` / `VK_KHR_ray_tracing_pipeline` /
  `VK_EXT_mesh_shader` are present, while `VK_KHR_cooperative_matrix` is
  correctly reported as unsupported.
- Intel XMX hardware execution and discrete AMD RDNA3/4 WMMA execution are not
  present on Cyrene and remain tracked as hardware-blocked follow-up checks.

## Verification

- `cargo +1.100.1 clippy --all-targets -D warnings`, `fmt --check`, `rustdoc`
  (`-D warnings -D rustdoc::broken_intra_doc_links`), and unit tests pass on
  both crates.
- Miri with `-Zmiri-tree-borrows -Zmiri-strict-provenance` and leak detection
  enabled passes on `elysian-vk-hw-accel-core` (`5/5`, 0 leaks).
- Khronos `spirv-val --target-env vulkan1.3` accepts both emitted shaders.
- `vk_hw_accel_oracle.py` passes `py_compile -W error -B`, `unittest` (`4/4`),
  `self-test`, and live 3-ICD execution (`all_ok: true`).
- `nixfmt --check` and `nix-instantiate --parse` pass on
  `nix/packages/vk-hw-accel-oracle/default.nix`.
- Kani `0.68.0` / CBMC `6.11.0` (`--solver cadical`, zero `kani::assume`):
  `4/4` harnesses verified (`kani_as_sizing_alignment_and_overflow_safety`
  `0/56` `3.78s`, `kani_ray_desc_validation_rejects_invalid_rays` `0/263`
  `12.28s`, `kani_coop_matrix_tile_alignment_and_buffer_bounds` `0/250`
  `14.38s`, `kani_extension_dependency_closure_sound` `0/66` `10.91s`).

## Extension Registry Highlights

- **Tensor / Matrix**: `VK_KHR_cooperative_matrix`, `VK_KHR_shader_bfloat16`,
  `VK_EXT_shader_float8`, `VK_NV_cooperative_matrix`,
  `VK_NV_cooperative_matrix2`, `VK_NV_cooperative_vector`,
  `VK_NV_optical_flow`, `VK_INTEL_shader_integer_functions2`,
  `VK_INTEL_performance_query`, `VK_AMD_shader_core_properties2`.
- **Ray Tracing / Geometry**: `VK_KHR_acceleration_structure`,
  `VK_KHR_ray_tracing_pipeline`, `VK_KHR_ray_query`,
  `VK_KHR_ray_tracing_maintenance1`, `VK_KHR_ray_tracing_position_fetch`,
  `VK_EXT_mesh_shader`, `VK_NV_mesh_shader`,
  `VK_NV_ray_tracing_invocation_reorder`, `VK_NV_ray_tracing_motion_blur`,
  `VK_EXT_opacity_micromap`, `VK_NV_displacement_micromap`,
  `VK_NV_cluster_acceleration_structure`,
  `VK_NV_partitioned_acceleration_structure`.
- **Core Dependencies**: `VK_KHR_16bit_storage`, `VK_KHR_8bit_storage`,
  `VK_KHR_shader_float16_int8`, `VK_KHR_buffer_device_address`,
  `VK_KHR_deferred_host_operations`, `VK_KHR_pipeline_library`.
