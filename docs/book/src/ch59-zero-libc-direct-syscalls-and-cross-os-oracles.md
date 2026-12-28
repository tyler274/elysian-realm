# Chapter 59. Zero-`libc` Direct Syscalls and Cross-OS Binary Oracles (`M49`)

Milestone M49 closes the gap between clean-room pure-Rust system libraries and
real unmodified userland consumers: exact `libudev.so.1` and `libsystemd.so.0`
symbol parity, split `libnss_systemd.so.2` and `pam_systemd.so` shared objects,
a zero-`libc` raw `asm!` syscall runtime (`elysian-sys`), and a cross-OS binary
corpus compatibility oracle (`elysian-app-corpus-oracle`).

## 59.1 Milestone M49 Architecture (`M49.1`-`M49.5`)

| Track | Crates | Highlight |
| --- | --- | --- |
| `M49.1` (`DAB-3408`) | `elysian-libudev-abi`, `elysian-systemd-oracle` | `libudev.so.1` `92/92` exact symbol/version parity |
| `M49.2` (`DAB-3409`) | `elysian-libsystemd-abi`, `elysian-libnss-systemd-abi`, `elysian-pam-systemd-abi` | `libsystemd.so.0` `108/110` parity + split `cdylib` objects |
| `M49.3` (`DAB-3410`) | `elysian-sys` | Live `x86_64` `syscall` and `aarch64` `svc #0` trampolines with zero `libc` dependency |
| `M49.4` (`DAB-3411`) | `elysian-app-corpus-oracle` | Mode 1 ELF64/PE64/Mach-O W^X parsers + Mode 2 default-off confined runner gate |
| `M49.5` (`DAB-3412`) | `elysian-m49-audit` | Independent Purple-Team audit, zero-GPL/LGPL proof, Zen 5 benchmarks |

## 59.2 Security Boundaries & Audit Findings

All seven audited M49 crates carry `MIT OR Apache-2.0` licensing with zero
copied GPL/LGPL source code or vendor blobs. The independent `M49.5` audit
(`docs/security/m49-abi-sys-corpus-audit.md`) found zero `CRITICAL` or `HIGH`
issues and documented three non-blocking `LOW` hardening notes:

1. `M49-01`: `ElysiaError::from_raw_result` rejects all negative `isize` values;
   future `mmap`-like wrappers should check strictly `-4095..=-1`.
2. `M49-02`: `sd_listen_fds` casts `entries.len() as c_int` (bounded today by
   `MAX_LISTEN_FDS = 64`).
3. `M49-03`: `parse_macho_or_fat` validates bounds and overflow but does not yet
   reject overlapping Fat32 slice ranges.

## 59.3 Zen 5 `--release` Highlights

Measured on `AMD Ryzen 9 9950X3D` (`iters = 100000`, `VmHWM = 2964 KiB`, see
`docs/benchmarks/m49-direct-syscall-and-abi-bench.md`):

- `elysian_sys::arch::host_getpid`: `186.99 ns` warm (vs `std::process::id` `190.00 ns`).
- `elysian_sys::arch::host_gettid`: `185.15 ns` warm.
- `elysian_libudev_abi::ffi::udev_new_unref`: `73.24 ns` warm.
- `elysian_libsystemd_abi::ffi::sd_listen_fds`: `392.73 ns` warm.
- `elysian_pam_systemd_abi::pam_sm_acct_mgmt`: `1.08 ns` warm.
- `elysian_app_corpus_oracle::parse_elf64` (120 B): `2.31 ns` warm.
