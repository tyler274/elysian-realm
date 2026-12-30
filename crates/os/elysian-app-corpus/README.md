# elysian-app-corpus

Clean-room `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` crate providing versioned manifest validation, read-only offline sandbox policy, and UX/performance scorecard aggregation for external cross-OS release binary testing on Elysia (`DAB-1843`, `M44.1`).

## Modules

- `manifest`: Schema-versioned manifest validation covering pinned lowercase-hex SHA-256 digests, OS ABI tags (`linux-elf`, `win-pe64`, `macos-macho`), license classification, resource caps, symlink/traversal rejection, and strict confinement under `/agents/elysian/host/cache/app-corpus/` with network disabled and read-only mounts.
- `scorecard`: UX and performance scorecard aggregation (launch latency, p99/p99.9 frametime monotonicity, audio xruns, peak RSS, I/O throughput, Wayland/input/clipboard pass rate in basis points), non-regression ratcheting, and graceful skip reporting when the external cache is absent.
- `latch`: Lock-free absorbing `AtomicCorpusLatch` (`#[cfg(all(test, loom))]`-aware).

Zero third-party binaries, GPL/LGPL/APSL sources, copyrighted assets, or runtime/C dependencies are included.

## Hardware Gates

Live L1/L2 execution awaits `DAB-1829` boot cutover; physical RTX 4090 and silicon timing gates remain tagged `[hardware-blocked: DAB-638]`.
