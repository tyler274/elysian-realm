# elysian-vk-hw-accel-core

Pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]`, zero-dependency core crate
for Vulkan Tensor Core (`VK_KHR_cooperative_matrix`, `VK_NV_cooperative_matrix2`),
Intel XMX, AMD WMMA, and Ray Tracing Core (`VK_KHR_acceleration_structure`,
`VK_KHR_ray_query`) support in Elysian Realm.

## Features

- Complete extension dependency closure across 28 Tensor/Matrix Core and Ray
  Tracing Core Vulkan extensions with fail-closed validation.
- Overflow-safe cooperative matrix tile validation, FP16 codec, CPU reference
  GEMM, and pure-safe SPIR-V 1.6 `SPV_KHR_cooperative_matrix` bytecode emitter.
- BLAS/TLAS acceleration structure buffer/scratch sizing, ray validation,
  Moller-Trumbore CPU reference tracer, and pure-safe SPIR-V 1.6
  `SPV_KHR_ray_query` bytecode emitter.
- Four zero-`kani::assume` Kani formal proofs verified with CBMC/CaDiCaL.

## Verification

- Host tests: `cargo test -p elysian-vk-hw-accel-core --target x86_64-unknown-linux-gnu`
- Miri Tree Borrows (leak detection enabled): `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-vk-hw-accel-core --target x86_64-unknown-linux-gnu`
- Kani proofs: `cargo kani -p elysian-vk-hw-accel-core -j --solver cadical`

## License

Dual-licensed under MIT or Apache-2.0.
Repository: <https://github.com/tyler274/elysian-realm>
