# Milestone M50 Rattle, AnTT & Formal Machine Model Benchmarks (AMD Ryzen 9 9950X3D)

- **Ticket**: `DAB-3420` (`M50.7`)
- **Host**: `x86_64` Linux, `AMD Ryzen 9 9950X3D 16-Core Processor` (`32` logical CPUs)
- **Driver**: `crates/elysian-m50-audit/examples/bench_m50.rs` (`--release`, `iters = 100000`)
- **Peak RSS (`VmHWM`)**: `2984 KiB` (cumulative single-process footprint)

## Measured Results (`--release`, real Zen 5 run)

| Benchmark | Cold (ns) | Warm (ns/iter) | Notes |
| --- | ---: | ---: | --- |
| `elysian_antt_bridge::validate_isolated_cache_dir` | `1380.00` | `76.92` | Isolated cache-dir policy gate |
| `elysian_antt_bridge::parse_show_output` | `1080.00` | `17.50` | `antt-core --show` axiom parser |
| `elysian_rattle_target::validate_target_spec` (`x86_64`) | `4450.00` | `3.80` | Freestanding `no_std` target validator |
| `elysian_rattle_target::validate_target_spec` (`aarch64`) | `260.00` | `3.60` | Freestanding `no_std` target validator |
| `elysian_x86_model_oracle::validate_confined_path` | `1050.00` | `26.92` | Separator-bounded sandbox path gate |
| `elysian_aarch64_model::mmu::translate_stage1` | `180.00` | `2.65` | ARMv8-A Stage-1 `G4K` execute check |
| `elysian_uefi_model::tpm::sha256` (64 B) | `2000.00` | `348.61` | Pure-Rust measured-boot SHA-256 |

## 4-Point Benchmark & Methodology Audit

1. **Zero synthetic placeholders**: every value above was measured directly via
   `cargo run --release -p elysian-m50-audit --example bench_m50` on the host
   Zen 5 processor.
2. **Cold vs warm separated**: cold time captures the first uncached invocation;
   warm time averages `100000` iterations with `std::hint::black_box`.
3. **Host baseline comparison**: all six M50 validators run in single-digit to
   sub-100 ns latency inside a `2984 KiB` resident footprint, orders of
   magnitude below invoking external `rustc` or `lean` subprocesses (milliseconds
   to seconds per invocation).
4. **Scope caveat**: full cold `rustc` vs Rattle compilation, live `antt-core`
   proof checking, and external `lean` subprocess timings are unmeasured in this
   host validator microbenchmark (`[toolchain-optional]`).
