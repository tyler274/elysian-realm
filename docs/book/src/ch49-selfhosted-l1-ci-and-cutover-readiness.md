# Chapter 49. Self-Hosted L1 CI, Degraded Soak, and Cutover Readiness (`M35`)

Milestone `M35` closes the operational gap between nested-lab prototypes and repeatable bare-metal cutover without relaxing host-storage, supply-chain, or formal-verification boundaries. Four pure-safe crates shipped across Wave 94 Phase 1 (`94A`-`94D`), paired with an independent Zen 5 verification report and final `DAB-638` reconciliation.

## 49.1 Self-Hosted L1 CI Isolation (`94A`, `DAB-1647`)

`crates/elysian-l1-ci-runner` and `nix/modules/l1-selfhosted-ci.nix` isolate per-job CI runners under `CI_DATASET_PREFIX = "agents/elysian/ci"` with bounded resources (`MAX_CONCURRENT_JOBS = 8`, `MAX_JOB_TIMEOUT_SECS = 7200`, `MAX_JOB_MOUNTS = 16`). Host NVMe controllers (`144d:a80a`, `144d:a80c`) remain unconditionally denylisted, shared caches are mounted read-only, and host paths are masked via `InaccessiblePaths`. The release integration suite (`l1_ci_tests`) passes **`3/3` in `4.19 ms` median**.

## 49.2 Degraded-Mode Soak Harness (`94B`, `DAB-1648`)

`crates/elysian-degraded-soak` composes `6` fault scenarios across all `4` filesystems (`elysia-zfs`, `fs-xfs`, `fs-f2fs`, `fs-bcachefs`) with a monotonic basis-point ratchet (`FULL_PASS_BPS = 10000`, `MAX_SOAK_STEPS = 128`, `MAX_LINK_FLAPS = 8`). The committed baseline `tests/degraded-soak-baseline.json` records **`6/6` passed (`75` checks, `10000 bps`)**, while honestly marking `live_vm_injection` as `vm_or_hardware_gated`. Release lib tests pass **`3/3` in `3.48 ms` median**.

## 49.3 crates.io Burst Publishing & Ledger (`94C`, `DAB-1649`)

`crates/elysian-release-guard/src/crates_io_burst.rs` and `scripts/crates_io_burst_publish.py` harden release automation with a strict `MAX_BURST_SIZE = 5` publish batch cap, bounded HTTP 429 `Retry-After` clamping (`MAX_RETRY_AFTER_SECS = 3600`), in-memory token checks, and a packed 64-bit `AtomicBurstLedger` with disjoint 21-bit counters (`published`, `skipped`, `retry_429`) and an absorbing fault bit (`LEDGER_FAULT_BIT = 0x8000_0000_0000_0000`). Release tests pass **`5/5` integration (`6.39 ms` median)** and **`2/2` lib (`4.34 ms` median)**.

## 49.4 Zero-Mutation 3-Device Cutover Preflight (`94D`, `DAB-1650`)

`crates/elysian-cutover-preflight` validates BootNext slot bounds (`MAX_BOOT_SLOT = 255`), Secure Boot state, ZFS rollback generation monotonicity (`MAX_ZFS_GEN = 1000000`), and pool allowlisting across the 3-device hardware matrix (`cyrene-x86_64`, `laptop-x86_64`, `tablet-aarch64`) without mutating firmware or disks. Its packed atomic word keeps the fault bit in bit `0` (`CUTOVER_FAULT_BIT = 1`) and the epoch shifted by `CUTOVER_EPOCH_SHIFT = 1`. Release tests pass **`3/3` in `3.57 ms` median**.

## 49.5 Final `DAB-638` Reconciliation

Full tables and the mandatory `#4318` 4-point audit live in [`docs/benchmarks/m35-l1-ci-and-soak-report.md`](../../benchmarks/m35-l1-ci-and-soak-report.md). Across all three profiles (`cyrene-x86_64`: `8` emulated passed / `6` bare-metal remaining; `laptop-x86_64`: `8` / `4`; `tablet-aarch64`: `8` / `4`), `passed_real_hw_passthrough_count` remains honestly `0`. Protected host storage (`144d:a80a`, `144d:a80c`, `rpool`, `/boot`) is `AlwaysDenied`. Physical 2-hop VFIO passthrough, live VM fault injection, real Zen 5 PMU/IBS, physical Wi-Fi/BT radios, and cold power-loss tests stay tagged **`[hardware-blocked: DAB-638]`** or **`[env-blocked]`**.

## 49.6 Formal Parity Invariants

Standalone Verus proof `formal/verus/m35_perf_invariants.rs` (manifest `formal/proof-manifest.d/w94f-m35-perf.toml`, `binding = "model-bound"`, `unbound = 0`) proves:

- CI concurrency, timeout, and mount bound validation (`validate_runner_limits`).
- Soak pass-rate basis-point monotonicity, non-regression ratchet, and link-flap fail-closed transition above `MAX_LINK_FLAPS = 8`.
- Burst batch validity, HTTP 429 retry-after clamping, disjoint 21-bit ledger lanes, and absorbing fault bit (`bit 63`).
- Cutover-word injectivity (`pack_cutover_word` / `unpack_cutover_word`) and absorbing fault bit (`bit 0`).
