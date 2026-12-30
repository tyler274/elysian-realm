# elysian-dx12-runtime

Clean-room, pure-Rust, `#![cfg_attr(not(any(test, loom)), no_std)]` (`+ alloc`),
`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` contracts mediating Windows
DX12 and Agility SDK workloads over `vkd3d-proton` and Vulkan 1.3 (`DAB-1718`,
Milestone M39.3). Licensed `MIT OR Apache-2.0` with zero external runtime or C
dependencies.

## Modules

- `display`: `elysia-drm` explicit sync, VRR range checks, HDR10/PQ
  `VK_EXT_hdr_metadata`, `wp_color_management_v1` surface validation, and
  direct-scanout pacing plan construction.
- `write_watch`: Bounded `MEM_WRITE_WATCH` coherent heap dirty-page bitmap
  tracking with overflow-safe range mapping and reset operations.
- `capabilities`: DXC/DXIL shader model, Agility SDK, and Ray Tracing
  (`VK_KHR_ray_tracing_pipeline` / `VK_KHR_ray_query`) negotiation plus
  graceful RenoDX, FSR-FG, Streamline, and Aftermath mediation across
  Lavapipe, AMD Radeon iGPU, and opt-in RTX 4090 profiles.
- `shader_cache`: Deterministic shader cache lifecycle rooted under
  `/agents/elysian/host/cache` with FIPS 180-4 SHA-256 pipeline keys,
  strict path and lowercase-hex key confinement, 24-byte header framing, and
  bounded LRU eviction.
- `latch`: Single-word lock-free `AtomicDx12Latch` tracking pipeline compile
  count, cache epoch, and a permanent absorbing fault bit
  (`#[cfg(all(test, loom))]`).

## Hardware Status

Lavapipe and AMD Radeon 610M iGPU profiles are supported without claiming
physical NVIDIA silicon. Opt-in RTX 4090 execution, hardware `Streamline` /
`Aftermath` checkpoints, and bare-metal VRR/HDR10 direct-scanout timing
remain `[hardware-blocked: DAB-638]` until a dedicated test GPU is attached
with explicit opt-in.
