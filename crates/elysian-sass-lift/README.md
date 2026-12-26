# elysian-sass-lift

Clean-room `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` SASS-to-SPIR-V 1.6 lifter targeting Vulkan 1.3 (`DAB-1606`).

Consumes typed SM75/SM80/SM89/SM90 instructions from `elysian-sass-ir` and `elysian-sass-decode`, constructs a bounded structured CFG with `BSSY`/`BSYNC` reconvergence, builds SSA form with explicit value and predicate phi nodes, performs checked Buffer Device Address (BDA) and `Workgroup` shared-memory lowering, and emits Khronos `spirv-val --target-env vulkan1.3`-validated SPIR-V 1.6 modules.

Properties:

- Bounded structured control-flow nesting (`MAX_STRUCTURED_CFG_DEPTH = 64`), matching `elysian-cuda-vk-core::spirv`
- Explicit fail-closed diagnostics for irreducible CFGs, unmatched `BSSY`/`BSYNC` tokens, unsupported tensor ops (`WMMA`), misaligned or out-of-bounds memory accesses, and excessive nesting depth
- Checked `PhysicalStorageBuffer64` (BDA) and `Logical` `StorageBuffer` memory modes, plus bounded `Workgroup` shared-memory arrays
- Pure-Rust SPIR-V 1.6 (`0x00010600`) emitter verified against `spirv-val --target-env vulkan1.3`
- Loom-verified monotonic `AtomicLiftLatch`, standalone Verus model, zero-assume Kani harnesses, and Miri-clean unit tests
- Zero NVIDIA decrypted opcode tables or proprietary vendor blobs.
