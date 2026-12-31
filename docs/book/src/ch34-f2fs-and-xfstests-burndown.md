# Chapter 34. Clean-Room RW F2FS, `xfstests` Burn-Down, and XLOG Performance

> **Status:** `[In Progress]` (clean-room RW F2FS and Zen 5 XLOG optimizations); bare-metal NVMe runs remain `[hardware-blocked: DAB-638]`.

This chapter documents Wave 77's clean-room RW F2FS filesystem (`77A`),
`xfstests` burn-down and Wave 76 `fs-xfs` follow-ups (`77B`), independent
purple-team corrupt-F2FS and `MemfdSecret` hardening (`77C`), CI skip/cache
acceleration (`77F`), and verified Zen 5 XFS metadata/XLOG performance wins
(`77D-1`, `DAB-1389` through `DAB-1392`, `DAB-1404`, `DAB-1419`).

## 34.1. Track Layout & License Firewall

| Track | Scope | License Boundary |
| --- | --- | --- |
| `77A` (`DAB-1389`) | Clean-room `#![forbid(unsafe_code)]`, `#![no_std]` `crates/fs/fs-f2fs` (dual superblocks `0xF2F52010`, ping-pong `CP` + CRC32, `SIT`/`NAT`/`SSA`, 6-log hot/warm/cold segments, direct/indirect nodes, inline data/dentry/xattr, `fsync` roll-forward, TRIM, casefold) + VFS `"f2fs"` RW driver | Clean-room `MIT OR Apache-2.0`; zero GPL-2.0 code copied |
| `77B` (`DAB-1390`) | `xfstests` F2FS wiring (`mkfs.f2fs`, `fsck.f2fs`) + `fs-xfs` Wave 76 follow-ups (`DiskXfs::rename` cycle/replace checks, `Superblock::decode` / `FreeExtentTree::new` bounds, `crc32c.rs` slicing-by-8) | Userspace harness isolated; kernel crates `MIT OR Apache-2.0` |
| `77C` (`DAB-1391`, `DAB-1213`) | `MemfdSecret::truncate` per-inode mutex closing `GLOBAL_SECRET_QUOTA` drift + independent non-destructive corrupt-F2FS & poisoned-flash purple-team suite (`pt_w77c_corrupt_f2fs.rs`) | Clean-room `MIT OR Apache-2.0` |
| `77D-1` (`DAB-1392`) | Independent Zen 5 paired A/B profiling & XLOG optimization (`crates/fs/fs-xfs/src/log.rs`) + Chapter 34 | Clean-room `MIT OR Apache-2.0` |
| `77D-2` (`DAB-1392`) | Post-drain `elymalloc-core` git-dep replacement with crates.io `elymalloc` (live at `3.8.5` as of `2026-12-30`) + OIDC-only GitHub Releases | Pure SemVer 2.0.0 / Trusted Publishing |
| `77E` (`DAB-1404`) | Scheduled weekly multi-upstream advisory watch CI across `linux`, `bcachefs`, `openzfs`, `freebsd`, `openbsd`, and `ecosystem` | Public metadata/advisories only |
| `77F` (`DAB-1419`) | Persistent NixOS runner `sccache`/cargo cache + `Elysia` job-level CI shard skip & `master` push cancel-in-progress | Infrastructure |

Bare-metal NVMe F2FS/XFS `xfstests` runs remain honestly tagged
`[hardware-blocked: DAB-638]` pending direct physical capture.

## 34.2. Independent Zen 5 XFS Metadata & XLOG Profiling (`77D-1`, `DAB-1392`)

All measurements below were collected on AMD Ryzen 9 9950X3D (`--release`,
`core::hint::black_box`, counting `GlobalAlloc`, 31-round paired A/B sampling):

| Benchmark | Before p50 (p95 / p99) | After p50 (p95 / p99) | Allocs / Bytes | Speedup |
| --- | --- | --- | --- | --- |
| `xfs_log_replay_512_from_0` | `8,940 ns` (`9,905` / `10,055`) | `1,263 ns` (`1,404` / `1,427`) | `8.00/8,160 B -> 1.00/4,096 B` | **`7.08x`** |
| `xfs_log_replay_512_from_256` | `7,869 ns` (`8,842` / `8,921`) | `1,357 ns` (`1,603` / `1,804`) | `7.00/4,064 B -> 1.00/2,048 B` | **`5.80x`** |
| `xfs_log_encode_16k_frame` | `2,861 ns` (`3,282` / `3,373`) | `1,248 ns` (`1,395` / `1,399`) | `1.00/16,416 B -> 1.00/16,416 B` | **`2.29x`** |
| `xfs_dir_validate_name_ascii` (rejected) | `19 ns` (`20` / `20`) | `24 ns` (`25` / `32`) | `0.00/0 B` | `0.79x` |
| `xfs_dir_validate_name_utf8` (rejected) | `8 ns` (`15` / `19`) | `13 ns` (`13` / `14`) | `0.00/0 B` | `0.62x` |

Key findings:

- **`records_to_replay`** (`crates/fs/fs-xfs/src/log.rs`): validating strictly
  increasing LSNs across the entire input while recording `first_pending` lets
  us return `records[start..].iter().collect()` in a single exact-capacity
  allocation (`7.08x` faster, `-87.5%` allocations, `-49.8%` bytes allocated).
- **`LogRecord::encode`** (`crates/fs/fs-xfs/src/log.rs`): building the 32-byte
  header on the stack and pushing header + payload into
  `Vec::with_capacity(32 + payload.len())` avoids zero-filling the entire
  payload before copying (`2.29x` faster at 16 KiB).
- **`validate_name`** (`crates/fs/fs-xfs/src/dir.rs`): deliberately kept
  unchanged because `str::contains('/')` and `slice::contains(&0)` already
  lower to SIMD byte scans that outperformed a manual byte loop.

## 34.3. Release & Verification Cadence

- Every `formal/verus/*.rs` module carries standalone `fn main() {}` (verified
  without `--crate-type=lib`), zero escapes, and is reported strictly as
  `N verified (0 errors)` alongside cumulative repo totals.
- Drop-in manifests live under `formal/proof-manifest.d/*.toml` (`unbound = 0`).
- `docs/book/src/metrics-snapshot.md` remains reserved for the post-drain
  `75B Pt 2` ratchet refresh; no unexecuted F2FS or `xfstests` counts are
  recorded here.

## 34.4. `crates.io` Subcrate Parity & `PhiLia093 v0.1.0` Readiness (`DAB-3484`, `M60.3`)

Read-only `crates.io` API snapshot across all 5 stack repositories (no releases
or tags cut):

| Repository | Live on `crates.io` | Not Yet Published (`HTTP 404`) |
| --- | --- | --- |
| `tyler274/PhiLia093` (`eac29a60`, `0.1.0-alpha.5`) | `philia093`, `philia`, `demiurge` (`0.1.0-alpha.5`, `2026-12-27`); legacy pre-rename crate (`0.0.1`, `2025-10-20`) | 12/15 publishable subcrates: `philia093-{bls,boot,build,config,eficore,eficore-abi,memtest-core,memtest-efi,menu-core,multiboot2,parsing,zfs}` (`philia093-test-payload` is `publish = false`) |
| `tyler274/ElyMalloc` | `elymalloc`, `elymalloc-c` (`3.8.5`, `2026-12-30`); `vma-core`, `vma-c` (`3.4.0`, `2026-12-22`) | none |
| `tyler274/ElyLD` | `elyld`, `elyld-elf`, `elyld-args`, `elyld-pe` (`1.2.0`, `2026-12-27`) | none |
| `tyler274/Elysia` | `elysia` (`0.1.0-alpha.4`, `2026-12-28`); `elysia-{core,vfs,fs-ext4,fs-fat32,fs-tmpfs,sync}` (`0.2.3`); `elysia-{net-fw,mount,exit-state}` (`0.1.1`) | none |
| `tyler274/elysian-realm` | `elysian-realm` (`0.1.0-alpha.2`, `2026-12-22`) | 22/23 `[[publishable]]` candidates in `docs/release/elysian-realm-publish-tiers.toml` |

`PhiLia093 v0.1.0` readiness blockers verified on `eac29a60`:

- All 15 publishable crates declare version `0.1.0-alpha.5`, non-empty
  `description`, `license`, and `readme = "README.md"`; `philia093-test-payload`
  is properly `publish = false`.
- 12 of the 15 publishable subcrates have not yet been published to `crates.io`
  (`HTTP 404`) and must publish bottom-up via OIDC Trusted Publishing before
  cutting `v0.1.0` (deferred per release freeze).
- Note minor license mix inside `PhiLia093`: `philia093-multiboot2` uses
  `MIT OR Apache-2.0`, whereas the other workspace crates use `Apache-2.0`.

In `tyler274/elysian-realm`, `docs/release/elysian-realm-publish-tiers.toml`
was reconciled to the 10-domain `crates/<domain>/` layout (`154` workspace
members: `23` `[[publishable]]` + `131` `non_publishable`, `45` `excluded`),
removing 6 consolidated `m32`..`m38` audit ghosts and marking internal harness
`elysian-systemd-audit` as `publish = false`.
