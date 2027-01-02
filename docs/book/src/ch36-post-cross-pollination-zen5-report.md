# Chapter 36. Post-Cross-Pollination Zen 5 Comparative Report

This chapter documents Wave 79 Track `79D` (`DAB-1400`): the independent
paired-A/B Zen 5 (`--release`) delta comparator (`xtask compare-4fs-zen5`),
the measured `Elysia#176` slicing-by-8 `crc32c` speedup across `fs-xfs`
compared against `elysia-zfs` and `fs-f2fs` (`tests/fs-4fs-zen5-w79-delta.json`),
the `#4318` four-point security-invariant audit, and the live five-repository
sync snapshot.

> **Book wiring note:** `docs/book/src/SUMMARY.md` and root `README.md` are
> intentionally left untouched in this PR so Track `79D` stays strictly disjoint
> from Track `79F` (`DAB-1454`, Parts I-VIII reorganization) and Track `79E`
> (`DAB-1453`, root README refresh). Link this chapter into `SUMMARY.md` after
> Track `79F` lands.

## 36.1. Paired A/B Delta Comparator

`xtask compare-4fs-zen5` (ported from `compare-4fs-zen5.py` to pure safe Rust in
`crates/xtask/src/batch6.rs`) consumes two `scripts/bench-4fs-zen5.py`
reports, validates both inputs fail-closed, computes `speedup_x` and
`delta_pct` strictly for entries measured in both runs, enforces optional
`--max-regression-pct` CI thresholds, and preserves `pending_*` / `skipped_*`
entries honestly with `null` deltas.

## 36.2. Measured Zen 5 Paired A/B Delta (AMD Ryzen 9 9950X3D)

Comparing the committed baseline (`tests/fs-4fs-zen5-baseline.json`, `Elysia`
`d6de8e44` pre-`#176`) against the candidate build (`Elysia` `4998780`
`elysia-zfs` + `Elysia#176` `d2c3f55` slicing-by-8 `fs-xfs` + `Elysia#175`
`e12091c` `fs-f2fs`), 31 rounds per Rust microbenchmark (`--release`,
`x86_64-unknown-linux-gnu`, `std::hint::black_box`,
`Linux-7.3.8-x86_64-with-glibc2.44`):

| Filesystem | Benchmark | Baseline p50 | Candidate p50 | Throughput (Base -> Cand) | Speedup | Delta |
| --- | --- | --- | --- | --- | --- | --- |
| `fs-xfs` | `crc32c_512` | `757.92 ns` | `163.93 ns` | `0.676 -> 3.123 GB/s` | **`4.623x`** | **`-78.37%`** |
| `fs-xfs` | `crc32c_4k` | `6,173.99 ns` | `1,352.35 ns` | `0.663 -> 3.029 GB/s` | **`4.565x`** | **`-78.10%`** |
| `fs-xfs` | `crc32c_64k` | `97,827.02 ns` | `21,541.59 ns` | `0.670 -> 3.042 GB/s` | **`4.541x`** | **`-77.98%`** |
| `elysia-zfs` | `fletcher2_native_64k` | `1,559.29 ns` | `1,544.17 ns` | `42.029 -> 42.441 GB/s` | `1.010x` | `-0.97%` |
| `elysia-zfs` | `fletcher4_native_64k` | `3,524.50 ns` | `3,297.21 ns` | `18.594 -> 19.876 GB/s` | `1.069x` | `-6.45%` |
| `elysia-zfs` | `fletcher4_native_4k` | `225.30 ns` | `212.31 ns` | `18.180 -> 19.293 GB/s` | `1.061x` | `-5.77%` |
| `elysia-zfs` | `fletcher4_native_512` | `26.91 ns` | `26.14 ns` | `19.026 -> 19.587 GB/s` | `1.029x` | `-2.86%` |
| `elysia-zfs` | `fletcher4_byteswap_64k` | `4,016.37 ns` | `3,907.59 ns` | `16.317 -> 16.771 GB/s` | `1.028x` | `-2.71%` |
| `fs-f2fs` | `f2fs_crc32_512` | `756.08 ns` | `720.05 ns` | `0.677 -> 0.711 GB/s` | `1.050x` | `-4.77%` |
| `fs-f2fs` | `f2fs_crc32_4k` | `6,191.22 ns` | `5,879.07 ns` | `0.662 -> 0.697 GB/s` | `1.053x` | `-5.04%` |
| `fs-f2fs` | `f2fs_crc32_64k` | `97,276.40 ns` | `95,956.29 ns` | `0.674 -> 0.683 GB/s` | `1.014x` | `-1.36%` |
| `fs-f2fs` | `dentry_hash_64_names` | `2,107.42 ns` | `1,918.94 ns` | `0.425 -> 0.467 GB/s` | `1.098x` | `-8.94%` |
| `fs-xfs` | `linux_mkfs_xfs_crc1_320m` | `5.73 ms` | `4.52 ms` | n/a | `1.267x` | `-21.04%` |
| `linux-ext4` | `linux_mkfs_ext4_64m` | `7.18 ms` | `6.38 ms` | n/a | `1.126x` | `-11.19%` |
| `fs-bcachefs` | `bcachefs_checksum_and_btree_baseline` | `null` | `null` | `pending_78a` | `null` | `null` |
| `fs-f2fs` | `linux_mkfs_f2fs_128m` | `null` | `null` | `skipped_tool_missing` | `null` | `null` |
| `fs-bcachefs` | `linux_bcachefs_format_128m` | `null` | `null` | `skipped_tool_missing` | `null` | `null` |

### Actionable Cross-Pollination Finding

`Elysia#176`'s pure-safe `const fn` slicing-by-8 table lifted `fs-xfs` `crc32c`
from `0.67 GB/s` to **`3.03-3.12 GB/s` (`4.54x-4.62x` faster)**. `fs-f2fs`
(`Elysia#175` `e12091c`) still uses a byte-at-a-time table at `0.68-0.71 GB/s`,
so porting pure-safe slicing-by-8 into `fs-f2fs/src/crc.rs` offers an
immediate `~4.5x` ceiling for Wave 79 `79B`.

Pending cross-pollination tracks (`78A` `fs-bcachefs`, `79A` `bcachefs -> zfs`,
`79B` `zfs -> fs`, `79C` 4-FS crash-chaos) will append real measurements here
once merged. Bare-metal NVMe 4-filesystem I/O remains
`[hardware-blocked: DAB-638]`.

## 36.3. Five-Repository Unsafe-Ratchet Sync (`formal/unsafe-ratchet.json`)

Live ceilings recorded on `elysian-realm` `main` `a31c3fe` (`elysian-unsafe-ratchet/v1`):

| Repository | `unsafe` Blocks | `unsafe fn`s | `unsafe impl`s | `unsafe` Lines | Missing `SAFETY:` |
| --- | ---: | ---: | ---: | ---: | ---: |
| `Elysia` | `1,201` | `166` | `125` | `11,242` | `844` |
| `PhiLia093` | `87` | `10` | `1` | `466` | `8` |
| `ElyLD` | `72` | `8` | `7` | `283` | `80` |
| `ElyMalloc` | `357` | `1,063` | `35` | `16,676` | `1,307` |
| `elysian-realm` | `496` | `155` | `4` | `4,371` | `230` |

## 36.4. Security-Invariant Preservation Audit (`#4318`)

- **Guard equivalence**: `xtask compare-4fs-zen5` validates both input
  reports fail-closed against the `bench-4fs-zen5` schema and fails closed on
  fabricated non-compared deltas, NaN/negative latencies, duplicate keys, or
  `compared_count` mismatches.
- **Concurrent ordering / Loom**: No production atomics or concurrency
  primitives are modified; comparison is pure sequential arithmetic.
- **Bounded state & ABA safety**: Inputs are read once into bounded maps keyed
  by `(fs, benchmark)`; no unbounded loops or persistent scratch state exist.
- **In-place reuse hygiene**: No source repositories or `/dev/*` devices are
  modified; temporary build/image directories are removed on exit.

## 36.5. Reproducing the Delta Report

```sh
cargo run --offline -p xtask -- compare-4fs-zen5 \
  --check-delta tests/fs-4fs-zen5-w79-delta.json
cargo run --offline -p xtask -- compare-4fs-zen5 \
  --baseline tests/fs-4fs-zen5-baseline.json \
  --candidate /path/to/candidate.json \
  --max-regression-pct 10.0 \
  --output /tmp/delta.json
```
