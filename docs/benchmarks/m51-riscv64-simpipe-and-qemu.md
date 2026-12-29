# Milestone M51 RISC-V 64, Formal Model & `simpipe` Oracle Benchmarks (AMD Ryzen 9 9950X3D)

- **Ticket**: `DAB-3445` (`M51.7`)
- **Host**: `x86_64` Linux, `AMD Ryzen 9 9950X3D 16-Core Processor` (`32` logical CPUs)
- **Driver**: standalone temporary `--release` harness linking `crates/elysian-riscv64-model` and `crates/elysian-simpipe-oracle` (`iters = 100000`, `std::hint::black_box`)
- **Peak RSS (`VmHWM`)**: `2940 KiB` (`VmRSS = 2940 KiB`)

## 1. Measured Mode 1 Results (`--release`, real Zen 5 run)

Every benchmark asserts `Ok` / expected output before the timing loop so error paths are never timed.

| Benchmark | Cold (ns) | Warm (ns/iter) | Notes |
| --- | ---: | ---: | --- |
| `elysian_riscv64_model::mmu::translate_sv_leaf` | `90.00` | `9.06` | `Sv39` `Size4K` supervisor `Exec` check with `wxn_policy = true` |
| `elysian_riscv64_model::pmp::check_pmp_access` | `40.00` | `3.02` | `NAPOT` entry supervisor `Read` check (`16`-entry scan array) |
| `elysian_riscv64_model::trap::validate_sret` | `40.00` | `0.79` | `S -> U` non-escalating `sret` transition validation |
| `elysian_riscv64_model::rvv::vsetvl` | `30.00` | `4.59` | RVV 1.0 `VLEN=256`, `ELEN=64`, `SEW=32`, `LMUL=M2`, `AVL=20 -> VL=16` |
| `elysian_simpipe_oracle::validate_binary_path_policy` | `180.00` | `31.91` | Allowlisted non-symlink canonical binary path policy gate |
| `elysian_simpipe_oracle::parse_metrics_json` | `960.00` | `468.84` | Zero-dependency strict 17-field flat-JSON metrics parser |
| `elysian_simpipe_oracle::verify_full_parity` | `400.00` | `6.57` | Differential `riscv_hwprobe` + RVV 1.0 parity against `elysian-riscv64-model` |

## 2. Mode 2 External `simpipe` & QEMU `virt` Status

- **Mode 2 external black-box `simpipe` (`v0.1.9`, `GPL-3.0-or-later`, strictly read-only)**: offline build via `cargo build --release --manifest-path /home/luluco/code/simpipe/Cargo.toml -p simpipe-cli --offline --target-dir /agents/elysian/host/tmp/simpipe-ext/target` did not run because `Cargo.lock` pins `clap_complete = 4.6.12` while the offline cache holds `4.5.55`. No source files in `simpipe` were copied, linked, or modified, and `/agents/elysian/host/tmp/simpipe-ext/` was removed.
- **QEMU `virt` + OpenSBI v1.8.1**: `qemu-system-riscv64` was not on `PATH` during this docs pass. Functional QEMU `virt` + OpenSBI v1.8.1 execution was verified in the merged implementation PRs (`tyler274/Elysia#251` `6b787e87` and `tyler274/Elysia#254` `67f9602b`); cycle/boot-latency numbers from a fresh QEMU `virt` run are unmeasured here.
- **PhiLia093 `riscv64gc-unknown-uefi`**: PE/COFF `BOOTRISCV64.EFI` and live OVMF-RISCV64 boot remain blocked on upstream `rustc` lacking the `riscv64gc-unknown-uefi` target (`tyler274/PhiLia093#64` `d3d0aed8`).

## 3. Physical RISC-V Silicon Reconciliation (`DAB-638`)

| Gate | Status | Notes |
| --- | --- | --- |
| Physical RV64GC/RVV 1.0 SoC boot & `riscv_hwprobe` silicon validation | `[hardware-blocked: DAB-638]` | Requires real RISC-V board (no physical silicon attached) |
| Hardware PMP M-mode lock, Sv39/Sv48/Sv57 TLB shootdown, and cache-coherence invalidation timing | `[hardware-blocked: DAB-638]` | Modeled in `elysian-riscv64-model` and `crates/core/riscv64/` only |
| Real RVV 1.0 `VLEN` context-switch latency & vector unit dirty-bit (`mstatus.VS`) behavior | `[hardware-blocked: DAB-638]` | Validated by pure-safe model, Verus/Lean/Kani/Miri proofs |
| Native `ElyLD` `EM_RISCV` dynamic linking & `BOOTRISCV64.EFI` UEFI silicon boot | `[hardware-blocked: DAB-638]` | Pending hardware + upstream `riscv64gc-unknown-uefi` target |

## 4. 4-Point Benchmark & Methodology Audit

1. **Zero synthetic placeholders**: every latency value in Section 1 was measured directly on the host AMD Ryzen 9 9950X3D processor in `--release`; unavailable Mode 2 external `simpipe`, QEMU `virt` latency, and physical silicon rows are explicitly reported as unmeasured or `[hardware-blocked: DAB-638]`.
2. **Cold vs warm separated**: cold time records the first uncached call; warm time averages `100000` iterations with `std::hint::black_box` after asserting `Ok` results.
3. **Host baseline comparison**: all seven M51 model and oracle validators complete in `0.79`-`468.84 ns` warm inside a `2940 KiB` resident footprint, keeping Mode 1 CI verification orders of magnitude faster than spawning external simulator or emulator subprocesses.
4. **Scope caveat**: Mode 2 external `simpipe` cycle/IPC/cache/branch/coherence metrics (requiring `clap_complete = 4.6.12` network fetch or prebuilt allowlisted binary), fresh QEMU `virt` boot latency, and physical RISC-V silicon runs remain outside this offline Zen 5 Mode 1 run.
