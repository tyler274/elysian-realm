# Milestone M47 Zen 5 Benchmarks: Pure-Rust Systemd vs Stock C `systemd`

- **Ticket**: `DAB-2007` (`M47.7`)
- **Host**: `Linux 7.3.8 x86_64`, `AMD Ryzen 9 9950X3D 16-Core Processor` (`32` logical CPUs)
- **Driver**: `crates/elysian-systemd-audit/examples/bench_systemd_zen5.rs` (`--release`, `ITERS = 2000`)
- **Host C reference**: `systemd 262 (262.2)` read-only CLI probes (`20` iterations each via Python `subprocess.run`)

## Measured In-Process Pure-Rust Results (`--release`, Zen 5)

| Component Benchmark | Cold (us) | Warm (us/op) | Throughput (ops/s) | Cumulative `VmHWM` (KiB) |
| --- | ---: | ---: | ---: | ---: |
| `unit_parse_dag_solve` (`elysian-systemd-core`) | `1031.92` | `4.86` | `205,681` | `3,472` |
| `journal_append_query` (`elysian-journald`) | `45.56` | `2.21` | `453,146` | `5,820` |
| `udevd_rule_parse_eval` (`elysian-udevd`) | `44.52` | `1.25` | `800,837` | `5,872` |
| `cli_systemctl_is_active` (`elysian-systemd-cli`) | `1.79` | `0.13` | `7,606,067` | `5,928` |
| `cli_journalctl_json` (`elysian-systemd-cli`) | `50.20` | `0.33` | `3,016,983` | `5,980` |
| `oracle_parse_and_diff` (`elysian-systemd-oracle`) | `6.25` | `1.21` | `824,485` | `5,980` |

## Measured Host C `systemd 262 (262.2)` Read-Only CLI Baselines

| Command | Exit | Cold (us) | Warm (us/invocation) | Scope Note |
| --- | ---: | ---: | ---: | --- |
| `systemctl --version` | `0` | `3,483.7` | `2,771.1` | Full fork/exec + dynamic link |
| `systemd-analyze --version` | `0` | `3,029.6` | `3,320.3` | Full fork/exec + dynamic link |
| `udevadm --version` | `0` | `16,132.4` | `2,479.2` | Full fork/exec + dynamic link |

## 4-Point Benchmark & Methodology Audit

1. **Zero synthetic placeholders**: every figure above was measured directly
   on the Zen 5 host via
   `cargo +1.100.1 run --release -p elysian-systemd-audit --example bench_systemd_zen5`
   and read-only `subprocess.run` probes against `/run/current-system/sw/bin`.
2. **Cold vs warm separated**: cold time records the first uncached invocation
   before allocator/cache warm-up; warm time averages `2,000` Rust iterations
   (with `std::hint::black_box`) or `20` C CLI subprocess invocations.
3. **Apples-to-apples boundary disclosed**: the pure-Rust benchmarks measure
   in-process parsing, DAG solving, journal ring ops, rule evaluation, CLI
   dispatch, and oracle diffing without fork/exec or IPC socket round-trips,
   whereas the C `systemd 262` numbers include full process startup and dynamic
   linking. Do not divide the two columns to claim a speedup factor.
4. **Live PID 1 boot metrics pending**: full Stage-2 boot time, per-daemon RSS,
   and IPC throughput under `elysian-init` remain unmeasured and are tracked
   under `DAB-3380` (`M45.19`). `VmHWM` above is cumulative across the single
   benchmark process (`3,472 KiB` to `5,980 KiB`).
