# elysian-metal-runtime

Clean-room, pure-Rust, `#![cfg_attr(not(any(test, loom)), no_std)]` (`+ alloc`),
`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` contracts modeling Metal
AIR/MetalLib container validation, binding-slot checks, deterministic Vulkan 1.3
lowering plans, and unified-memory heap mediation (`DAB-3500`, Milestone M43).
Licensed `MIT OR Apache-2.0` with zero external runtime or C dependencies.

## Modules

- `air`: LLVM bitcode / MetalLib (`MTLB`) container header validation, stage
  classification (`Vertex`, `Fragment`, `Kernel`), and bounded Vulkan 1.3
  lowering plan construction.
- `pipeline`: Pipeline descriptor validation, unified-memory heap mapping
  (`DEVICE_LOCAL | HOST_VISIBLE`), and bounded command-buffer encoding limits.
- `latch`: Single-word lock-free absorbing `AtomicMetalLatch` tracking compiled
  shaders, cache epoch, and a permanent fault bit (`#[cfg(all(test, loom))]`).

## Hardware Status

Container validation, binding verification, and lowering plans execute purely
on CPU without Apple Silicon hardware. Physical Apple AGX execution remains
`[hardware-blocked: DAB-638]`.
