# elysian-libc-oracle

Pure-safe (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`) multi-libc conformance oracle for `DAB-609`, `DAB-615`, and `DAB-616` (`[M7.14]`):

- Canonical conformance & ABI matrix across `glibc`, `elysian-relibc`, `eyra`/`c-ward` static zero-C, and `musl`.
- Linux v7.4 syscall parity, errno range (`-4095..=-1`), and ABI struct-layout checker (`statx`, `timespec`, `iovec`, `futex_waitv`, `sigset_t`, `open_how`).
- Zero-C binary ELF `DT_NEEDED`/`PT_INTERP` static-purity verifier for core CLIs, initrd, and ZFS binaries.
- Differential latency and RSS benchmark schema (`elysian-libc-bench/v1`) using overflow-free integer basis points.
