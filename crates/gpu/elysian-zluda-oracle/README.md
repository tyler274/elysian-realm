# elysian-zluda-oracle

Pure-safe `#![no_std]` (`+ alloc`) differential trace comparator and
conformance baseline ratchet validator for the opt-in userspace `vosen/ZLUDA`
oracle (`DAB-1560`, Milestone M31.4).

## Scope

- Bounded CUDA driver API trace sequence comparator (`zluda_trace*` vs
  `elysian-cuda-vk`) detecting symbol, return-code, length, and handle-poison
  divergences.
- Non-regressing conformance baseline ratchet across NVIDIA RTX 4090, AMD
  Radeon iGPU, and Mesa Lavapipe ICDs with explicit `EnvBlocked` and
  `HardwareBlocked` statuses.
- Lock-free single-word `AtomicOracleLatch` with absorbing regression state.
- Zero C++, ROCm, or LLVM dependencies linked into kernel or core crates.

## License

Dual-licensed under `MIT OR Apache-2.0`.
