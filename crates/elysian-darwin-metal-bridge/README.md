# elysian-darwin-metal-bridge

Pure-safe `#![no_std]` (`#![forbid(unsafe_code)]`) dual-ABI Darwin syscall personality and Metal-over-Vulkan bridge (`DAB-269`).

## Modules

- **`darwin_abi`**: BSD (`0x200_0000`) vs Mach trap (`0x100_0000`) syscall router, `kqueue`/`kevent` filter mapping, and bounded `MachPortTable<N>` right refcount/transfer conservation.
- **`metal_vk`**: `MTLDevice` / `MTLCommandBuffer` / SPIR-V bridge state machine enforcing strict lifecycle phase order, paired encoders, and bounded descriptor limits.
- **`loom_tests`**: exhaustive Loom DPOR models for concurrent Mach port right conservation and command buffer commit/complete ordering.
- **`kani_proofs`**: 4 zero-`kani::assume` CBMC proofs.
- **`verus/darwin_metal_invariants.rs`**: unbounded Verus `proof fn` invariants (`snake_case`, zero escapes).

## License

Dual-licensed under `MIT OR Apache-2.0`.
