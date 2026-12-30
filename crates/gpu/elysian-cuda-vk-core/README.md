# elysian-cuda-vk-core

Pure-safe PTX parser, pure-Rust SPIR-V 1.5 compute compiler, and CUDA-on-Vulkan runtime state/address-table core for Elysian Realm.

Part of the **Elysian Systems Stack**: [PhiLia093](https://github.com/tyler274/PhiLia093) | [Elysia](https://github.com/tyler274/Elysia) | [ElyLD](https://github.com/tyler274/ElyLD) | [ElyMalloc](https://github.com/tyler274/ElyMalloc) | [elysian-realm](https://github.com/tyler274/elysian-realm).

## Modules

- `ptx`: bounded PTX parser, IR, and NVIDIA `.nv_fatbin` PTX extractor.
- `spirv`: pure-Rust PTX to SPIR-V 1.5 `GLCompute` compiler using `StorageBuffer` descriptors and push constants (no BDA, fp64, or int64-atomic requirement).
- `state`: non-overlapping `CUdeviceptr` range allocator supporting pointer arithmetic (`base + offset`), `dma-buf` external memory metadata, and CUDA Driver/Runtime handle tracking.

## Usage

```sh
cargo test --locked --target x86_64-unknown-linux-gnu -p elysian-cuda-vk-core
```

## Safety and Verification

- `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, zero external crate dependencies.
- Verified with host unit tests, strict-provenance Miri Tree Borrows, and Kani/CBMC proofs (`kani_proofs` under `#[cfg(kani)]`).

## Links and License

- Repository: https://github.com/tyler274/elysian-realm
- Documentation: `docs/book/src/ch15-graphics-and-gpu.md`
- License: MIT OR Apache-2.0.
