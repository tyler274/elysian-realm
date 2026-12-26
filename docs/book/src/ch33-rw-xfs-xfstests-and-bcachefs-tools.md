# Chapter 33. RW XFS v5, `xfstests`, `bcachefs-tools`, and Filesystem Profiling

> **Status:** `[In Progress]` (RW XFS v5, `xfstests`, and license-isolated `bcachefs-tools`); bare-metal NVMe runs remain `[hardware-blocked: DAB-638]`.

This chapter documents Wave 76's multi-filesystem hardening, differential
compatibility harnesses, strict license firewall, and independent Zen 5
baseline profiling across `fs-xfs`, `elysia-zfs`, and `fs-ext4`
(`DAB-1384` through `DAB-1388`, `DAB-1373`).

## 33.1. Architecture & License Firewall

Wave 76 splits filesystem advancement across five strictly separated tracks
with explicit author-vs-auditor isolation:

| Track | Scope | License Boundary |
| --- | --- | --- |
| `76A` (`DAB-1384`) | On-disk RW XFS v5 over `BlockDevice` (`bnobt`/`cntbt`/`inobt`/`finobt`/`bmbt`, `dir2`, xattrs, XLOG/CIL replay, `fallocate`/`punch_hole`, `fsync`), `mkfs.xfs -m crc=1` <-> `xfs_repair -n` | Clean-room `MIT OR Apache-2.0` |
| `76B` (`DAB-1385`) | Bootable KVM rootfs bundling `xfstests-dev`, `xfsprogs`, `f2fs-tools`, `e2fsprogs`, and `bcachefs-tools` + `scripts/run-xfstests-kvm.py` + `tests/xfstests-baseline.json` ratchet | Userspace test harness only |
| `76C` (`DAB-1386`) | Standalone userspace `bcachefs-tools` Nix package + `ElyLD` link-audit + differential oracle (`format`/`show-super`/`fsck -n`/`fusemount`) + RFC | **GPL-2.0 strictly isolated in userspace**; zero GPL code in kernel crates |
| `76D` (`DAB-1387`, `DAB-1373`) | Independent purple-team corrupt-XFS & faulty block-device audit + x86_64 100 ms AP boot timeout & `kbuf` stability hardening | Clean-room `MIT OR Apache-2.0` |
| `76E` (`DAB-1388`) | Independent Zen 5 paired A/B profiling across `fs-xfs`, `elysia-zfs`, and `fs-ext4` + `fs-ext4` `InodeCache` geometric reap watermark | Clean-room `MIT OR Apache-2.0` |

Physical NVMe/hardware `xfstests` and live `bcachefs` multi-device runs remain
honestly flagged `[hardware-blocked: DAB-638]` until bare-metal capture.

## 33.2. Independent Zen 5 Filesystem Profiling (`76E`, `DAB-1388`)

All measurements below were collected on AMD Ryzen 9 9950X3D (`--release`,
`core::hint::black_box`, 31-round p50/p95/p99 paired A/B sampling; 15 rounds
for the 2,048-live-inode cache benchmark).

### `fs-xfs` CRC32C Finding (handed to Track `76A`)

`crates/fs/fs-xfs/src/crc32c.rs` (`crc32c_update`) currently uses a bit-by-bit
inner loop (`while b < 8`). Paired A/B against a compile-time slicing-by-8
table (`CRC32C_POLY = 0x82f6_3b78`, RFC 3720 vector `0xe306_9283`):

| Benchmark | Bitwise p50 (p95 / p99) | Slicing-by-8 p50 (p95 / p99) | Throughput | Speedup |
| --- | --- | --- | --- | --- |
| `xfs_crc32c_512b_sb` | `752 ns` (`778` / `800`) | `266 ns` (`273` / `279`) | `0.68 -> 1.92 GB/s` | **`2.83x`** |
| `xfs_crc32c_4k_meta` | `6,199 ns` (`6,374` / `6,436`) | `2,499 ns` (`2,568` / `2,881`) | `0.66 -> 1.64 GB/s` | **`2.48x`** |
| `xfs_crc32c_64k_xlog` | `96,710 ns` (`97,454` / `97,684`) | `36,298 ns` (`39,798` / `39,829`) | `0.68 -> 1.81 GB/s` | **`2.66x`** |

### `elysia-zfs` Checksum Baseline (`checksum/fletcher.rs`)

| Benchmark | p50 | p95 | p99 | Throughput |
| --- | --- | --- | --- | --- |
| `zfs_fletcher4_4k` | `215 ns` | `228 ns` | `275 ns` | `19.05 GB/s` |
| `zfs_fletcher4_128k` | `6,688 ns` | `6,839 ns` | `7,659 ns` | `19.60 GB/s` |
| `zfs_fletcher4_bswap_128k` | `7,444 ns` | `14,228 ns` | `14,410 ns` | `17.61 GB/s` |
| `zfs_fletcher2_128k` | `3,132 ns` | `3,172 ns` | `3,177 ns` | `41.85 GB/s` |

A 4-way unrolled scalar Fletcher-4 loop matched the existing
`as_chunks::<4>()` implementation (`1.00x`: `216 ns` at 4 KiB, `6,696 ns` at
128 KiB), confirming Zen 5 scalar execution is already saturated.

### `fs-ext4` `InodeCache` Geometric Reap Watermark

`crates/fs/fs-ext4/src/cache.rs` previously ran `BTreeMap::retain` on every
cache miss (`O(N^2)` weak-reference scans for `N` concurrently open inodes).
Introducing `next_reap_threshold(live_count) = live_count.saturating_mul(2).max(2)`
preserves the `<= 2` entry bound on transient traversals while amortizing live
working sets to `O(N)`:

| Benchmark | Before p50 (p95 / p99) | After p50 (p95 / p99) | Speedup |
| --- | --- | --- | --- |
| `ext4_inode_cache_512_live` | `1,043,919 ns` (`1,409,836` / `1,955,950`) | `817,572 ns` (`1,033,519` / `1,741,092`) | **`1.28x`** |
| `ext4_inode_cache_2048_live` | `4,495,035 ns` (`5,170,728` / `5,170,728`) | `2,752,752 ns` (`3,492,495` / `3,492,495`) | **`1.63x`** |
| `ext4_inode_cache_4096_walk` | `4,331,266 ns` (`5,839,491` / `5,908,241`) | `4,355,056 ns` (`5,940,280` / `6,236,067`) | `0.99x` |

## 33.3. Verification & Ratchet Discipline

Every Wave 76 track carries a standalone Verus proof module (`fn main() {}`,
zero escapes, reported strictly as `N verified (0 errors)`), drop-in
`formal/proof-manifest.d/*.toml` (`unbound = 0`), zero-`kani::assume` Kani
harnesses, Miri Tree Borrows strict-provenance leak-ON checks, and Loom DPOR
coverage where atomics exist. Baseline `xfstests` counts and Wave 76
cumulative proof totals are recorded strictly from executed runs once each
track merges; `docs/book/src/metrics-snapshot.md` remains owned by the
dedicated post-drain ratchet refresh.
