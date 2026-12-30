# elysian-cuda-vk

Minimal-unsafe Vulkan 1.2/1.3 compute backend and CUDA Driver/Runtime C ABI shim for Elysian Realm (`publish = false`).

Part of the **Elysian Systems Stack**: [PhiLia093](https://github.com/tyler274/PhiLia093) | [Elysia](https://github.com/tyler274/Elysia) | [ElyLD](https://github.com/tyler274/ElyLD) | [ElyMalloc](https://github.com/tyler274/ElyMalloc) | [elysian-realm](https://github.com/tyler274/elysian-realm).

## Features

- Dynamic `libvulkan.so.1` compute dispatch (`vulkan`) with automatic Mesa Lavapipe CPU ICD fallback and zero NVIDIA proprietary driver requirement.
- Exports 37 CUDA Driver API (`cu*`) and 18 CUDA Runtime API (`cuda*` / `__cuda*`) symbols as both `cdylib` and `rlib`, backed by the pure-safe `elysian-cuda-vk-core` PTX-to-SPIR-V 1.5 compiler.
- ML runtime shims (`ml_runtime`, `ml_kernels`) for `libcublas`, `libcublasLt`, `libcudnn`, CUDA Graphs, and managed memory tracking.
- Dual-track `NVIDIA/cuda-rust` compatibility layer (`cuda_rust`) covering `cuda_oxide` disjoint slices and `cuTile` tile-IR descriptors.
- Clean-room `cuGetExportTable` UUID registry (`abi_export_table`) for static `cudart` (`11.x`-`13.x`), documented strictly as observed behavior (zero copied proprietary code/headers). Registers the publicly observed `cudart_interface` GUID `{6BD5FB6C-5BF4-E74A-8987-D93912FD9DF9}` with fail-closed slots pending live `nvcc -cudart=static` traces; unknown UUIDs return `CUDA_ERROR_NOT_SUPPORTED` and log the requested hex UUID to `stderr`.
- Per-thread default stream (`_ptds` / `_ptsz`) driver variants (`cudaStreamLegacy = 0x1`, `cudaStreamPerThread = 0x2`) and legacy unversioned aliases forwarding to `_v2` exports.

## Usage

Note: this crate is currently marked `publish = false` in `Cargo.toml`.

```sh
cargo test --locked --target x86_64-unknown-linux-gnu -p elysian-cuda-vk
```

## Safety and Verification

- `unsafe` is confined to the dynamic Vulkan / C ABI FFI boundaries; PTX parsing, SPIR-V compilation, and runtime handle/range tracking stay in pure-safe `elysian-cuda-vk-core`.
- Generated SPIR-V 1.5 modules are validated with Khronos `spirv-val --target-env vulkan1.3`.
- Verified with host tests, Mesa Lavapipe execution, strict-provenance Miri Tree Borrows, and zero-`kani::assume` Kani/CBMC proofs (`ml_kani_proofs` under `#[cfg(kani)]`).

## Links and License

- Repository: https://github.com/tyler274/elysian-realm
- Documentation: `docs/book/src/ch15-graphics-and-gpu.md`
- License: MIT OR Apache-2.0.
