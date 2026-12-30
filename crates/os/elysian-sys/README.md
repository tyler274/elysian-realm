# elysian-sys

Clean-room pure-Rust, zero-`libc` direct-to-kernel syscall, linear RAII capability handle, and `elysian-rt` bootstrap crate (`DAB-1873`, Milestone M41.2; live `core::arch::asm!` syscall trampoline added in `DAB-3410`, Milestone M49.3). Complements `elysian-relibc` for native static Rust binaries that avoid C runtime dependencies.

## Contents

- `src/abi.rs`: pure-safe Linux 7.4+ and Elysia syscall number table (`DirectSyscall` for `x86_64` and `aarch64`), flag bitmasks (`OPEN_ALLOWED_FLAGS`, `RESOLVE_ALLOWED_FLAGS`, `PIPE2_ALLOWED_FLAGS`, `MFD_ALLOWED_FLAGS`, `GRND_ALLOWED_FLAGS`, Netlink protocol IDs), `ClockId`, `Timespec`, and `OpenHow`.
- `src/arch/x86_64.rs`: minimal audited `unsafe fn syscall6` trampoline using `core::arch::asm!("syscall", ...)` with explicit `# Safety` and `// SAFETY:` comments.
- `src/arch/aarch64.rs`: minimal audited `unsafe fn syscall6` trampoline using `core::arch::asm!("svc #0", ...)` with explicit `# Safety` and `// SAFETY:` comments.
- `src/arch/mod.rs`: `raw_syscall6` dispatch and safe Linux host wrappers (`host_getpid`, `host_gettid`, `host_clock_gettime`, `host_getrandom`, `host_pipe2`, `host_openat2`, `host_read`, `host_write`, `host_close`) with zero `libc` dependency.
- `src/core.rs`: linear RAII `Fd` handle (`new`, `from_live`, `as_raw`, `into_raw`, `close_with`, auto-close `Drop` on Linux hosts), flag validators, `is_supported_netlink_proto`, and `encode_cstr_path`.
- `src/errno.rs`: typed `Errno` alias, additional POSIX/Linux errno constants, and allocation-free `errno_name` (zero thread-local `errno`).
- `src/elysia_ext.rs`: validated descriptors for Elysia-native extensions (`ElysiaVehDesc`, `ElysiaNtsyncDesc`).
- `src/types.rs`: unified re-export module for ABI, descriptor, errno, and Elysia-native types.
- `src/error.rs`: typed `ElysiaError` backed by `NonZeroI32` errno/status values (zero thread-local `errno`).
- `src/cap.rs`: linear RAII `OwnedCap` and `BorrowedCap` capability handles with `CapRights` bitmasks and `CapKind` tags (non-`Copy`, non-`Clone`, closed exactly once via `RawKernelBackend`).
- `src/backend.rs`: `RawKernelBackend` direct-dispatch trait, `KernelArch` (`X86_64`, `Aarch64`), bare-metal `SyscallFrame` contracts, and host/Miri/Kani `MockKernelBackend`.
- `src/linux74.rs`: structured Linux 7.4+ syscall builders (`io_uring` 7.4+, `pidfd`, `clone3`, `openat2`, `statmount`, `futex_waitv`, `rseq`, `userfaultfd`, `mseal`, `landlock` v6+).
- `src/native.rs`: typed Elysia-native wrappers (`ntsync`/IOCP, Fast-VEH/Dual-GS, `VirtualAlloc2`/`MEM_WRITE_WATCH`, `dmabuf-nvme` P2P, `vgsp`/`vfio-mdev`, ALSA zero-copy mmap ring, ZFS dataset/snapshot caps).
- `src/rt.rs`: pure-Rust `elysian-rt` startup and TLS bootstrap validator (`ElfAuxv`, `TlsBlockSpec`, `StartupPlan`) for zero-`libc` static Rust ELFs.
- `src/latch.rs`: single-word lock-free absorbing `AtomicSysLatch` (`#[cfg(all(test, loom))]`).

## Safety

- `#![cfg_attr(not(any(test, loom)), no_std)]` + `alloc`, `#![deny(unsafe_code)]`, `#[forbid(unsafe_code)]` on every pure module, and `unsafe` strictly isolated to `src/arch/` with `// SAFETY:` on every block (`missing_safety = 0`).
- Zero `libc` or C dependencies in the dependency closure.
- Clean-room `MIT OR Apache-2.0`; zero GPL/LGPL source copied.
- Linear capability and descriptor lifecycles reject negative handles, double-close, invalid flags, and insufficient rights fail-closed.

## Verification

- Live Linux host smoke tests (`tests/live_syscalls.rs`) invoke real `getpid`, `gettid`, `clock_gettime`, `getrandom`, `pipe2`, `openat2`, `read`, `write`, and `close` syscalls directly through `core::arch::asm!` without `libc`.
- Formal verification: standalone Verus models `formal/verus/w100d_elysian_sys_caps.rs` and `formal/verus/m49_3_elysian_sys.rs`, Lean 4 certificate `formal/lean/M49_3ElysianSys.lean`, assume-free Kani harnesses, Loom DPOR, and Miri Tree Borrows strict-provenance leak-ON tests.
