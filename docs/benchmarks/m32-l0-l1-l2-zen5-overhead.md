# M32 Live Nested-SVM L0 vs L1 vs L2 Overhead Benchmarks (Zen 5)

Measured with the identical `--release` binary `crates/elysian-nested-overhead-bench` (`nested-overhead-bench`) executed on **L0** (`AMD Ryzen 9 9950X3D`, `Linux 7.3.8 x86_64`) and inside the live **L1** nested-SVM sub-host VM (`Linux 6.18.67 x86_64`, `8` vCPUs, `32,088` MiB RAM) for Wave 89 Track `89G` (`DAB-1581`).

Machine-readable report: [`tests/l1-zen5-overhead-report.json`](../../tests/l1-zen5-overhead-report.json).

## 1. L0 vs L1 Identical-Binary Comparison (`--release`, steady-state)

| Workload | L0 `p50` | L1 `p50` | `p50` Ratio (`L1/L0`) | L0 `p99` | L1 `p99` | `p99` Ratio (`L1/L0`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `instant_now_10k` | `20 ns` | `20 ns` | `1.00x` (`10000 bps`) | `20 ns` | `21 ns` | `1.05x` (`10500 bps`) |
| `stat_cwd_10k` | `390 ns` | `370 ns` | `0.95x` (`9487 bps`) | `640 ns` | `501 ns` | `0.78x` (`7828 bps`) |
| `alloc_touch_4k_2k` | `2,030 ns` | `120 ns` | `0.06x` (`591 bps`) | `3,160 ns` | `131 ns` | `0.04x` (`414 bps`) |
| `compute_fnv4k_10k` | `3,000 ns` | `2,990 ns` | `1.00x` (`9966 bps`) | `3,940 ns` | `4,030 ns` | `1.02x` (`10228 bps`) |

### Root-Cause Notes (Honest Environment Deltas)

- **`alloc_touch_4k_2k` (`2,030 ns` L0 vs `120 ns` L1)**: L0 runs with kernel hardening flags `slab_nomerge`, `page_alloc.shuffle=1`, and `init_on_alloc=1` in `/proc/cmdline`. L1 runs without those three flags, so single-page reuse avoids zero-on-alloc and page shuffling overhead.
- **`stat_cwd_10k`**: L0 ran on ZFS (`/agents/elysian/host/work/w89g-l1-perf-book`); L1 ran on ext4 (`~/w89g`).
- **`instant_now_10k` & `compute_fnv4k_10k`**: Pure-CPU IPC and `kvm-clock` vDSO reads achieve near-1.00x parity inside the live nested-SVM L1 guest (`0.997x`-`1.02x`).

## 2. L2 Nested Elysia Boot Timing

From Wave 89 Track `89A` (`tyler274/elysian-realm#319`, `bc062785`):

- **L2 nested Elysia (`OVMF-202611-fd` + `swtpm 0.11.0` + `elysia-x86_64.efi`, `accel=kvm`)**: `297 ms` boot-to-exit (`ELYSIA_EXIT=0`, `np=true`, `nrips=true`, `SMEP/SMAP/UMIP/FSGSBASE=on`, SMP `2/2`, ElyMalloc stress PASS, Ring-3 smoke PASS).
- **Honest gaps**: `tpm2_quote` is `[env-blocked]` (unprivileged L1 user lacks `sudo -n` and `tpm2-tools`); `acpi_tpm2_table_present: false`. Side-by-side L0->L1 Elysia boot delta is tagged `[env-blocked]` while parallel Wave 89 tracks share the live L1 VM.

## 3. Reconciled `DAB-638` Hardware Matrix

Cross-checked against `docs/security/m28-nested-escape-audit.md`:

| Class | Disposition | Status |
| --- | --- | --- |
| `NestedSvmExit` | `NestedLabValidated` | Verified in live L1->L2 nested-SVM boot (`#319`) |
| `NvmeBlkdebugChaos` | `NestedLabValidated` | Reproducible via QMP `blkdebug` fault injection (Track `89B`) |
| `PcieSurprisePull` | `NestedLabValidated` | Reproducible via hot-unplug + all-ones MMIO poison (Track `89C`) |
| `SwtpmPcrLock` | `NestedLabValidated` | Per-VM `swtpm` PCR sealing (`tpm2_quote` unpriv `[env-blocked]`) |
| `MultiFsCrashReplay` | `NestedLabValidated` | Reproducible via torn-write replay across 4 filesystems (Track `89B`) |
| `QmpFaultInjection` | `NestedLabValidated` | Reproducible on owner-only UDS QMP sockets |
| `RealZen5PmuIbs` | `BareMetalOnly` | `[hardware-blocked: DAB-638]` |
| `PhysicalRtx4090BarP2p` | `BareMetalOnly` | `[hardware-blocked: DAB-638]` |
| `PhysicalUsb3Rtl9210` | `BareMetalOnly` | `[hardware-blocked: DAB-638]` |
| `PhysicalWifiBtRadio` | `BareMetalOnly` | `[hardware-blocked: DAB-638]` |
| `ColdPowerLossCapacitor` | `BareMetalOnly` | `[hardware-blocked: DAB-638]` |
| `RealDisplayEdidHdr` | `BareMetalOnly` | `[hardware-blocked: DAB-638]` |

All 117 Wave 88A hardware-noted tickets remain strictly `BareMetalOnly` until physical cutover/silicon bring-up; emulated or nested results never close bare-metal gates.

## 4. Security-Invariant Preservation Audit (`#4318`)

1. **Disjoint Gate Classification**: `is_closed_by_nested_lab` returns `false` for `GateDisposition::BareMetalOnly`, enforced by unit test, Kani (`0` `kani::assume`), and standalone Verus (`fn main() {}`, `0` escapes).
2. **Overflow-Safe Ratio Math**: `overhead_bps` uses a `u64` fast path avoiding CBMC `6.11.0` `u128` symbolic division `SIGFPE`, saturates at `MAX_OVERHEAD_BPS = 1_000_000`, returns `0` when `host_ns == 0`, and exercises both fast and wide paths in tests and Kani.
3. **Concurrency**: `AtomicRunLatch` packs a 63-bit saturating counter and absorbing `LATCH_FAULT_BIT` (`1 << 63`) in one `AtomicU64` verified by Loom DPOR (`loom_run_latch_fault_absorbing`).
4. **Honest Evidence & Sanitization**: Zero fabricated L2 or bare-metal timings; zero drive serials, SSH keys, or `/home/` paths in `tests/l1-zen5-overhead-report.json` (`tests/test_l1_overhead_report.py`).
