# Chapter 35. Unified Four-Filesystem Zen 5 Comparative Benchmarks

> **Status:** `[Shipped]` (Zen 5 paired A/B benchmark harness and results); bare-metal NVMe 4-FS I/O remains `[hardware-blocked: DAB-638]`.

This chapter documents Wave 78 Track `78D` (`DAB-1396`): the independent
reproducible Zen 5 (`--release`) comparative benchmark suite spanning Elysia's
four clean-room filesystems (`elysia-zfs`, `fs-xfs`, `fs-f2fs`, and
`fs-bcachefs` once Track `78A` lands) alongside Linux host userspace baselines,
plus the `#4318` four-point security-invariant preservation audit.

## 35.1. Suite Architecture & License Firewall

The harness lives in `scripts/bench-4fs-zen5.py` (pure Python standard library,
zero `shell=True`, zero `/dev/*` writes) with unit tests in
`scripts/test_bench_4fs_zen5.py` and the recorded baseline in
`tests/fs-4fs-zen5-baseline.json`.

| Filesystem | Crate / Source Revision | License Boundary | Status in Baseline |
| --- | --- | --- | --- |
| `elysia-zfs` | `Elysia` `master` `d6de8e44` (`crates/zfs/elysia-zfs`) | Clean-room `MIT OR Apache-2.0`; zero CDDL copied | Measured (31 rounds) |
| `fs-xfs` | `Elysia` `master` `d6de8e44` (`crates/fs/fs-xfs`) | Clean-room `MIT OR Apache-2.0`; zero GPL-2.0 copied | Measured (31 rounds) |
| `fs-f2fs` | `Elysia#175` `87635894` (`crates/fs/fs-f2fs`) | Clean-room `MIT OR Apache-2.0`; zero GPL-2.0 copied | Measured (31 rounds) |
| `fs-bcachefs` | Track `78A` (`DAB-1393`) | Clean-room `MIT OR Apache-2.0`; zero GPL-2.0 copied | `pending_78a` (`null` timings) |

Linux userspace tooling (`mkfs.xfs`, `xfs_repair`, `mkfs.ext4`, `e2fsck`,
`mkfs.f2fs`, `fsck.f2fs`, `bcachefs`) runs strictly out-of-process against
sparse files inside a `tempfile.TemporaryDirectory`. Missing crates or host
binaries are recorded explicitly as `pending_78a` or `skipped_tool_missing`
with `null` latency fields; `--check-baseline` fails closed on fabricated
numbers, NaN/negative values, duplicate keys, or broken `p50 <= p95 <= p99`
ordering.

## 35.2. Measured Zen 5 Results (AMD Ryzen 9 9950X3D)

All crate microbenchmarks compiled with `--release` targeting
`x86_64-unknown-linux-gnu`, using `std::hint::black_box` and 31 timed rounds
after 3 warmup rounds (`Linux-7.3.8-x86_64-with-glibc2.44`):

| Filesystem | Benchmark | p50 | p95 | p99 | p50 Throughput |
| --- | --- | --- | --- | --- | --- |
| `elysia-zfs` | `fletcher4_native_512` | `26.91 ns` | `29.31 ns` | `29.52 ns` | `19.026 GB/s` |
| `elysia-zfs` | `fletcher4_native_4k` | `225.30 ns` | `284.87 ns` | `309.74 ns` | `18.180 GB/s` |
| `elysia-zfs` | `fletcher4_native_64k` | `3,524.50 ns` | `4,185.22 ns` | `4,625.24 ns` | `18.594 GB/s` |
| `elysia-zfs` | `fletcher2_native_64k` | `1,559.29 ns` | `1,587.74 ns` | `1,611.87 ns` | `42.029 GB/s` |
| `elysia-zfs` | `fletcher4_byteswap_64k` | `4,016.37 ns` | `4,589.10 ns` | `5,608.16 ns` | `16.317 GB/s` |
| `fs-xfs` | `crc32c_512` (pre-`#176`) | `757.92 ns` | `772.64 ns` | `780.37 ns` | `0.676 GB/s` |
| `fs-xfs` | `crc32c_4k` (pre-`#176`) | `6,173.99 ns` | `7,758.66 ns` | `8,517.01 ns` | `0.663 GB/s` |
| `fs-xfs` | `crc32c_64k` (pre-`#176`) | `97,827.02 ns` | `99,877.42 ns` | `100,478.83 ns` | `0.670 GB/s` |
| `fs-f2fs` | `f2fs_crc32_512` | `756.08 ns` | `776.17 ns` | `791.87 ns` | `0.677 GB/s` |
| `fs-f2fs` | `f2fs_crc32_4k` | `6,191.22 ns` | `6,317.80 ns` | `6,329.43 ns` | `0.662 GB/s` |
| `fs-f2fs` | `f2fs_crc32_64k` | `97,276.40 ns` | `101,595.67 ns` | `105,332.67 ns` | `0.674 GB/s` |
| `fs-f2fs` | `dentry_hash_64_names` | `2,107.42 ns` | `2,355.03 ns` | `2,439.36 ns` | `0.425 GB/s` |
| `fs-bcachefs` | `bcachefs_checksum_and_btree_baseline` | `pending_78a` | `pending_78a` | `pending_78a` | `null` |

Linux host userspace format baselines (5 rounds on sparse temp images, zero
`/dev/*` writes):

| Filesystem | Benchmark | Status | p50 | p95 | p99 |
| --- | --- | --- | --- | --- | --- |
| `fs-xfs` | `linux_mkfs_xfs_crc1_320m` | `measured` | `5.73 ms` | `9.00 ms` | `9.28 ms` |
| `linux-ext4` | `linux_mkfs_ext4_64m` | `measured` | `7.18 ms` | `11.66 ms` | `12.52 ms` |
| `fs-f2fs` | `linux_mkfs_f2fs_128m` | `skipped_tool_missing` | `null` | `null` | `null` |
| `fs-bcachefs` | `linux_bcachefs_format_128m` | `skipped_tool_missing` | `null` | `null` | `null` |

### Key Optimization Finding

On `Elysia#175` (`87635894`), `fs-f2fs::crc::f2fs_crc32` achieves `0.662-0.677 GB/s`,
matching the pre-`#176` byte-at-a-time `fs-xfs` `crc32c` baseline (`0.663-0.676 GB/s`).
Promoting `f2fs_crc32` to pure-safe compile-time slicing-by-8 tables (mirroring
`Elysia#176`'s `crc32c.rs` optimization) is the highest-leverage next speedup
once `fs-f2fs` lands on `master`.

Bare-metal NVMe 4-filesystem I/O remains `[hardware-blocked: DAB-638]`.

## 35.3. Security-Invariant Preservation Audit (`#4318`)

- **Guard equivalence**: `scripts/bench-4fs-zen5.py` is strictly read-only on
  Elysia sources and rejects fabricated timings on `pending_78a` /
  `skipped_tool_missing` entries, negative/NaN latencies, duplicate entries,
  and non-monotonic percentile triples (`p50 <= p95 <= p99`).
- **Concurrent ordering / Loom**: No production atomics or concurrency
  primitives are modified; the harness executes sequential deterministic rounds
  under `black_box`.
- **Bounded state & ABA safety**: Each benchmark run uses bounded round counts
  (`rounds >= 1`, Linux image rounds capped at `5`), fixed buffer sizes
  (`512 B`, `4 KiB`, `64 KiB`), and `tempfile.TemporaryDirectory` cleanup on
  every image.
- **In-place reuse hygiene**: Buffers are allocated once outside the timed loop
  and never write to `/dev/*`; `shell=True` is never invoked anywhere in the
  suite.

## 35.4. Reproducing the Baseline

```sh
python3 scripts/bench-4fs-zen5.py --mode plan
python3 scripts/bench-4fs-zen5.py --check-baseline tests/fs-4fs-zen5-baseline.json
python3 scripts/bench-4fs-zen5.py --mode run --rounds 31 \
  --elysia-repo /path/to/Elysia \
  --output tests/fs-4fs-zen5-baseline.json
```

Once Track `78A` (`DAB-1393`) adds `crates/fs/fs-bcachefs`, re-run with
`--bcachefs-crate` (or directly against `Elysia` `master`) to populate the
`fs-bcachefs` entry in `tests/fs-4fs-zen5-baseline.json`.
