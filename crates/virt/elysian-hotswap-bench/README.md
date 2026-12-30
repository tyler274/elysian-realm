# elysian-hotswap-bench

Pure-safe (`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, zero external
runtime dependencies) Zen 5 benchmark and differential parity crate for Wave 83
Track 83D (`DAB-1431`, `M23.4`).

## Purpose

- Profiles sub-millisecond hot-swap quiesce transition and uevent-framing
  latencies (`SUB_MS_BUDGET_US = 1000`, `p50`/`p95`/`p99`/`max`).
- Compares GNU coreutils and Rust `uutils` stdout, stderr, and exit codes
  byte-for-byte (preserving non-UTF-8 sequences) and reports exact `parity_bps`.
- Exposes lock-free `AtomicBenchCounters` verified with Loom DPOR.
- Emits real Zen 5 `--release` measurements in JSON via `hotswap-bench` and
  honestly reports `env_blocked` when `uutils-coreutils-noprefix` is absent.
