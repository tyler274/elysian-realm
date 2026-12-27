# elysian-sys

Clean-room pure-Rust, zero-`libc` direct-to-kernel syscall, linear RAII capability handle, and `elysian-rt` bootstrap crate (`DAB-1873`, Milestone M41.2). Complements `elysian-relibc` for native static Rust binaries that avoid C runtime dependencies.

## Contents

- `src/error.rs`: typed `ElysiaError` backed by `NonZeroI32` errno/status values (zero thread-local `errno`).
- `src/cap.rs`: linear RAII `OwnedCap` and `BorrowedCap` capability handles with `CapRights` bitmasks and `CapKind` tags (non-`Copy`, non-`Clone`, closed exactly once via `RawKernelBackend`).
- `src/backend.rs`: `RawKernelBackend` direct-dispatch trait, `KernelArch` (`X86_64`, `Aarch64`), bare-metal `SyscallFrame` contracts, and host/Miri/Kani `MockKernelBackend`.
- `src/linux74.rs`: structured Linux 7.4+ syscall builders (`io_uring` 7.4+, `pidfd`, `clone3`, `openat2`, `statmount`, `futex_waitv`, `rseq`, `userfaultfd`, `mseal`, `landlock` v6+).
- `src/native.rs`: typed Elysia-native wrappers (`ntsync`/IOCP, Fast-VEH/Dual-GS, `VirtualAlloc2`/`MEM_WRITE_WATCH`, `dmabuf-nvme` P2P, `vgsp`/`vfio-mdev`, ALSA zero-copy mmap ring, ZFS dataset/snapshot caps).
- `src/rt.rs`: pure-Rust `elysian-rt` startup and TLS bootstrap validator (`ElfAuxv`, `TlsBlockSpec`, `StartupPlan`) for zero-`libc` static Rust ELFs.
- `src/latch.rs`: single-word lock-free absorbing `AtomicSysLatch` (`#[cfg(all(test, loom))]`).

## Safety

- `#![cfg_attr(not(any(test, loom)), no_std)]` + `alloc`, `#![forbid(unsafe_code)]`, zero `libc` or C dependencies in the dependency closure.
- Clean-room `MIT OR Apache-2.0`; zero GPL/LGPL source copied.
- Linear capability lifecycle rejects unknown handles, double-close, and insufficient rights fail-closed.

## Status

- Live bare-metal static ELF `asm` syscall entry trampoline awaits integration with the live L1 Elysia userland cutover (`DAB-1829`).
- Formal verification: standalone Verus model `formal/verus/w100d_elysian_sys_caps.rs`, Kani harnesses, Loom DPOR, and Miri Tree Borrows strict-provenance leak-ON tests.
