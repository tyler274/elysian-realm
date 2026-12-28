# Milestone M49 Direct-Syscall, ABI Facade & Corpus Oracle Benchmarks (AMD Ryzen 9 9950X3D)

- **Ticket**: `DAB-3412` (`M49.5`)
- **Host**: `x86_64` Linux, `AMD Ryzen 9 9950X3D 16-Core Processor` (`32` logical CPUs)
- **Driver**: `crates/elysian-m49-audit/examples/bench_m49.rs` (`--release`, `iters = 100000`)
- **Peak RSS (`VmHWM`)**: `2964 KiB` (cumulative single-process footprint)

## Measured Results (`--release`, real Zen 5 run)

| Benchmark | Cold (ns) | Warm (ns/iter) | Notes |
| --- | ---: | ---: | --- |
| `elysian_sys::arch::host_getpid` | `360.00` | `186.99` | Zero-`libc` raw `asm! syscall` |
| `std::process::id` (libc baseline) | `340.00` | `190.00` | Host Rust/glibc `getpid(2)` baseline |
| `elysian_sys::arch::host_gettid` | `510.00` | `185.15` | Zero-`libc` raw `asm! syscall` |
| `elysian_libsystemd_abi::ffi::sd_listen_fds` | `12350.00` | `392.73` | Env lookup + `parse_listen_env` + `catch_unwind` |
| `elysian_libudev_abi::ffi::udev_new_unref` | `68629.00` | `73.24` | Handle slot alloc, refcount, and drop |
| `elysian_pam_systemd_abi::pam_sm_acct_mgmt` | `40.00` | `1.08` | Zero-`unsafe`-block C export (`PAM_IGNORE`) |
| `elysian_app_corpus_oracle::parse_elf64` (120 B) | `350.00` | `2.31` | Overflow-safe ELF64 + `PT_LOAD` W^X check |

## 4-Point Benchmark & Methodology Audit

1. **Zero synthetic placeholders**: every figure above was measured directly
   via `cargo run --release -p elysian-m49-audit --example bench_m49` on the
   host Zen 5 processor.
2. **Cold vs warm separated**: cold time captures the first uncached invocation
   (including `OnceLock` runtime init on `sd_listen_fds` and `udev_new`); warm
   time averages `100000` iterations wrapped in `std::hint::black_box`.
3. **Apples-to-apples direct syscall comparison**: `host_getpid` (`186.99 ns`)
   matches and edges `std::process::id` (`190.00 ns`) on the same host kernel
   and process without going through `libc`.
4. **Shared-process RSS & scope caveat**: `VmHWM = 2964 KiB` is cumulative
   across one benchmark process. Live `aarch64` `svc #0` latency, multi-MiB
   corpus parsing, and L1/L2 guest sandbox runs are unmeasured in this host
   microbenchmark.
