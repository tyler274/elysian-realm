# Chapter 39. Flake Consolidation, Scoped ZFS Delegation, and NFSoRDMA

> **Status:** `[In Progress - Wave 82 / M30]` (`DAB-1487` through `DAB-1492`).
> Bare-metal `0bda:9210` L1 NVMe passthrough and live RNIC `NFSoRDMA` remain
> `[hardware-blocked: DAB-638]`.

This chapter covers Milestone `M30` (Wave 82): consolidating duplicated NixOS
modules into `elysian-realm`, delegating scoped `agents/` ZFS datasets to
guest VMs without exposing `rpool` or secrets, preparing autonomous encrypted
L1 NVMe provisioning, validating `NFSv4.2` and `NFSoRDMA` (`uverbs0`) storage
transports, and recording the independent AMD Zen 5 comparative storage
benchmark baseline.

## 39.1. Milestone `M30` Track Map

| Track | Ticket | Scope | Primary Boundary |
| --- | --- | --- | --- |
| `82A` | `DAB-1487` | Flake consolidation (`elysian-realm.nixosModules.*`) | Thin host-only configs in `hosts/cyrene/`; zero secret/serial leaks |
| `82B` | `DAB-1488` | Scoped host-to-VM ZFS `agents/` delegation | RO CAS vs RW clones; denylist blocks `rpool`, `/boot`, `/etc/nixos`, `/var/lib/sbctl`, `.zfs/..`, keys |
| `82C` | `DAB-1489` | L1 autonomous ZFS provisioning (`0bda:9210`, `ashift=12`) | Gated by `M28.6` denylist + sentinel; never touches `144d:a80a` / `144d:a80c` |
| `82D` | `DAB-1490` | `NFSv4.2` & `NFSoRDMA`/`uverbs0` storage transport | `root_squash`, zero `rpool` exposure, vs Linux `knfsd` + `rpcrdma` |
| `82E` | `DAB-1491` | Independent Purple-Team audit (`DAB-1213`) | Symlink/key/denylist bypasses, stateid forgery, MR/rkey OOB/UAF |
| `82F` | `DAB-1492` | Independent Zen 5 storage benchmarks & Chapter 39 | Real host measurements + `#4318` audit; unrun paths tagged honestly |

## 39.2. Storage Hygiene & License Firewalls

1. **Pool separation**: All agent clones, `CARGO_TARGET_DIR`, `TMPDIR`, and VM
   disks reside exclusively on the dedicated `agents` ZFS pool
   (`/agents/elysian/host/{work,cache,tmp}` and `/agents/elysian/vms`,
   `1.74 TiB` free). Zero new builds or clones touch `/tmp` or `rpool`.
2. **Fail-closed host isolation**: Guest VMs never receive `rpool`, `/boot`,
   `/etc/nixos`, `/var/lib/sbctl`, ZFS encryption keys, or hardcoded personal
   drive serials.
3. **Clean-room licensing**: Every new crate under `elysian-realm` and `Elysia`
   uses `MIT OR Apache-2.0` with `#![forbid(unsafe_code)]`; zero `GPL-2.0` or
   `CDDL-1.0` source code enters kernel crates.
4. **Formal reporting standard**: All Verus verification results are reported
   strictly as `N verified (0 errors)` with standalone `fn main() {}` and zero
   escapes, paired with zero-`kani::assume` Kani harnesses, Loom DPOR models
   where atomics exist, and Miri Tree Borrows strict-provenance leak-ON runs.

## 39.3. Zen 5 Storage & Transport Benchmark Summary

Full tables, raw sample counts, and reproduction steps live in
`docs/benchmarks/m30-storage-transport-zen5.md`. Summary of measured results on
`AMD Ryzen 9 9950X3D` (`Linux 7.3.8 x86_64`, `agents/elysian/host` ZFS `zstd`,
`recordsize=128K`, `rustc -O`):

| Workload | Block Size | p50 | p95 | p99 | p50 Throughput |
| --- | --- | ---: | ---: | ---: | ---: |
| Host ZFS sequential write (64 MiB) | `4 KiB` | `45.00 ms` | `54.70 ms` | `54.70 ms` | `1.491 GB/s` |
| Host ZFS sequential write (64 MiB) | `64 KiB` | `11.59 ms` | `15.12 ms` | `15.12 ms` | `5.792 GB/s` |
| Host ZFS sequential write (64 MiB) | `1 MiB` | `10.51 ms` | `15.47 ms` | `15.47 ms` | `6.385 GB/s` |
| Host ZFS sequential write + `fsync` | `64 KiB` | `23.82 ms` | `26.73 ms` | `26.73 ms` | `2.818 GB/s` |
| Host ZFS sequential write + `fsync` | `1 MiB` | `21.76 ms` | `29.74 ms` | `29.74 ms` | `3.084 GB/s` |
| Host ZFS sequential read (64 MiB, warm ARC) | `64 KiB` | `7.81 ms` | `14.23 ms` | `14.23 ms` | `8.597 GB/s` |
| Host ZFS random write + `fdatasync` | `4 KiB` | `2.02 ms` | `4.35 ms` | `5.65 ms` | ~`496` IOPS |
| Host ZFS metadata `create` / `stat` / `unlink` | `1 B` | `18.14` / `2.04` / `16.33 us` | `30.85` / `2.72` / `22.44 us` | `44.77` / `3.20` / `31.02 us` | N/A |
| Loopback TCP RPC proxy (`TCP_NODELAY`) | `4 KiB` | `8.44 us` | `14.55 us` | `26.91 us` | `0.971 GB/s` |
| Loopback TCP RPC proxy (`TCP_NODELAY`) | `64 KiB` | `17.21 us` | `49.97 us` | `150.16 us` | `7.616 GB/s` |
| Loopback TCP RPC proxy (`TCP_NODELAY`) | `1 MiB` | `279.90 us` | `815.67 us` | `841.14 us` | `7.493 GB/s` |

Unmeasured transports in this unprivileged session remain explicitly flagged:

- `virtiofs` (`virtiofsd` + KVM guest mount): `[env-blocked]`
- `NFSv4.2-TCP` (`knfsd` + `mount.nfs`): `[env-blocked]`
- `blkdebug` fault-injection resilience: `[env-blocked]`
- `NFSv4.2-RDMA` (`rpcrdma` / `rdma_rxe` / `siw` / `uverbs0`): `[hardware-blocked: DAB-638]`
- Direct-passthrough L1 NVMe ZFS (`0bda:9210`): `[hardware-blocked: DAB-638]`

## 39.4. Takeaways for `M30` Transport Selection

1. **Coalesce RPCs to `>= 64 KiB`**: Small `4 KiB` TCP round-trips incur a
   `4.14x` latency penalty over direct ZFS `stat` and stall at `0.971 GB/s`,
   whereas `64 KiB` reaches `7.616 GB/s`.
2. **Match ZFS `recordsize=128K`**: Sequential writes jump `3.88x` buffered and
   `4.26x` synced when moving from `4 KiB` to `64 KiB`.
3. **Sync commits are I/O-bound**: Random `4 KiB` `fdatasync` tail latency
   (`p99 5.65 ms`) motivates separating ephemeral `CARGO_TARGET_DIR` / `TMPDIR`
   scratch from synced metadata/ledger datasets.

## 39.5. Book Wiring Note

`docs/book/src/SUMMARY.md` and `tests/test_m12_docs.py` are intentionally
left untouched in this PR to remain conflict-free with open `80E-Perf` (`#269`)
and `81F` (`#274`). Wire Chapter 39 immediately after both land.
