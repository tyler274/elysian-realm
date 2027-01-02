# Milestone M61.4 Zen 5 ZFS SIMD Benchmark & Gate Specification

- **Ticket**: `DAB-3485` (`M61.4`, `#4318` benchmark specification)
- **Target crate**: `tyler274/Elysia` `crates/zfs/elysia-zfs-simd` (`master` @ `af53bdacfb230c2bd83dddfad526739cb22ecff2`)
- **Existing runner**: `tyler274/Elysia` `crates/zfs/elysia-zfs-cli/src/bench_simd.rs` (`elysia-zfs bench-simd [--bytes <size>] [--json]`)
- **Target host class**: `AMD Ryzen 9 9950X3D` (Zen 5, `AVX-512F/DQ/BW/VL`, `SHA-NI`, `AES-NI`, `PCLMULQDQ`, `VAES`, `VPCLMULQDQ`)

## 1. Provenance Separation: Verified Structure vs Pending Live

No fabricated throughput, speedup, or latency numbers are recorded in this
specification. Every gate below is tagged **`PendingLive`** until executed on
Zen 5 hardware (or isolated L1/L2 capture) with `--release` and pinned affinity:

| Workload | Accelerated Path | Existing `bench-simd` Coverage | Evidence Status |
| --- | --- | --- | --- |
| `fletcher4_native` | `AVX-512F` 8-lane (`fletcher4.rs:164`) | Yes (`bench_simd.rs:67-74`) | `PendingLive` |
| `fletcher4_byteswap` | `AVX-512F` 8-lane + `VPSHUFB` (`fletcher4.rs:142`) | No (gap) | `PendingLive` |
| `sha256_zio` | `SHA-NI` (`sha256.rs:55`) | Yes (`bench_simd.rs:77-84`) | `PendingLive` |
| `blake3_zio` (native) | `AVX-512F` 16-way chunks (`blake3.rs:406`) | Yes (`bench_simd.rs:87-94`) | `PendingLive` |
| `blake3_zio` (byteswap) | `AVX-512F` 16-way + swap (`blake3.rs:95`) | No (gap) | `PendingLive` |
| `aes256_gcm_encrypt` | `VAES` 4-block CTR + 128-bit `PCLMULQDQ` GHASH (`aes_gcm.rs:463`) | No (gap) | `PendingLive` |
| `aes256_gcm_decrypt` | `VAES` 4-block CTR + 128-bit `PCLMULQDQ` GHASH (`aes_gcm.rs:499`) | No (gap) | `PendingLive` |
| `raidz1_p_erasure` | Scalar/SIMD P parity + single-column rebuild | Yes (`bench_simd.rs:97-104`) | `PendingLive` |
| `raidz2_pq_erasure` | Scalar/SIMD P+Q parity + dual-column rebuild | Yes (`bench_simd.rs:107-114`) | `PendingLive` |

Note on `aes256_gcm_*` architecture (`M61-5` in `docs/security/m61-workstation-purple-team-audit.md`):
`cpuid.rs:80` checks `VPCLMULQDQ` when enabling `vaes_avx512`, but
`compute_ghash` (`aes_gcm.rs:232`) currently executes 128-bit
`_mm_clmulepi64_si128` rather than 512-bit `VPCLMULQDQ`. Gate targets below
account for this split implementation until 4-way `VPCLMULQDQ` GHASH lands.

## 2. Measurement Protocol (`#4318` Specification)

Before promoting any Zen 5 gate from `PendingLive` to `Pass` or `Fail`:

1. **Build**: `--release` on `x86_64-unknown-linux-gnu` with **runtime** dispatch only (do not pass `-C target-cpu=native`, so `CPUID` + `XGETBV` gating is exercised honestly).
2. **Environment capture**: record exact `rustc -V`, git SHA, kernel version, CPU governor/EPP (`amd-pstate-epp`), `AMDI0101` X3D mode (`frequency` vs `cache`), core pinning (`taskset -c`), and `CpuSimdCaps` flags JSON.
3. **Warmup & repetition**: extend `bench_simd.rs` (currently `16` iterations for `<= 128 KiB`, `4` iterations for `> 128 KiB`, zero warmup, single pass) to run at least `3` unmeasured warmup iterations followed by `5` independent timed batches; report **median**, **min**, **max**, and **p95** GiB/s per payload size.
4. **Payload matrix**:
   - Small metadata/ZAP tail path: `4 KiB` and `32 KiB`
   - Default OpenZFS record size: `128 KiB`
   - Large sequential scrub/backup record: `1 MiB` and `16 MiB`
   - Unaligned / tail stress: `128 KiB + 4 B` (Fletcher-4), `16 KiB + 1 B` (BLAKE3), `128 KiB + 13 B` (AES-GCM)
5. **Differential correctness gate (blocking)**: every row MUST satisfy `matched == true` (bit-for-bit equality against scalar `elysia-zfs` reference). Any single mismatch fails the gate unconditionally regardless of throughput.
6. **Negative / fail-closed gate**: verify `CpuSimdCaps::from_raw_cpuid` with `OSXSAVE = 0` or `XCR0 = 0x06` forces scalar fallback, and verify `aes_gcm_decrypt_simd` returns `ZfsError::MacVerificationFailed` with zeroed `plaintext_out` on 1-bit tag/AAD/ciphertext flips.

## 3. Target Acceptance Gates (`PendingLive`)

All thresholds below are **target criteria** (not measured results) for `1 MiB`
pinned single-core Zen 5 `--release` runs relative to the scalar `elysia-zfs`
baseline:

| Gate ID | Workload | Correctness Requirement | Target Speedup vs Scalar (1 MiB) | Current Status |
| --- | --- | --- | --- | --- |
| `SIMD-G1` | `fletcher4_native` / `byteswap` | Bit-for-bit `ZioCksum` match | `>= 2.0x` | `PendingLive` |
| `SIMD-G2` | `sha256_zio` | Bit-for-bit `ZioCksum` match | `>= 4.0x` | `PendingLive` |
| `SIMD-G3` | `blake3_zio` (native / byteswap) | Bit-for-bit `ZioCksum` match | `>= 4.0x` | `PendingLive` |
| `SIMD-G4` | `aes256_gcm_{encrypt,decrypt}` (current `VAES` CTR + 128-bit GHASH) | Exact ciphertext, tag, fail-closed wipe | `>= 3.0x` | `PendingLive` |
| `SIMD-G5` | `aes256_gcm_{encrypt,decrypt}` (post-`VPCLMULQDQ` 4-way GHASH) | Exact ciphertext, tag, fail-closed wipe | `>= 6.0x` | `PendingLive` |
| `SIMD-G6` | `raidz1_p_erasure` / `raidz2_pq_erasure` | Exact parity and reconstructed columns | `>= 1.0x` (no regression vs baseline) | `PendingLive` |
| `SIMD-G7` | Soft-float kernel `GuardedSimdAccel` | `None` guard fails closed to scalar; ZMM clean on drop | Overhead recorded in `ns/call` | `PendingLive` (`[hardware-blocked: DAB-638]`) |

## 4. Runner Gaps to Close Before Live Gate Execution

- Add `aes256_gcm_encrypt` / `aes256_gcm_decrypt`, `fletcher4_byteswap`, and `blake3_byteswap` rows to `crates/zfs/elysia-zfs-cli/src/bench_simd.rs`.
- Add warmup passes, multi-run median/p95 reporting, and explicit `OSXSAVE`/scalar fallback verification row.
- Land `M61-1` (NIST SP 800-38D counter limit guard) and `M61-2` (volatile key/round-key zeroization) before benchmarking `aes256_gcm_*` for release sign-off.
- Re-run `elysia-zfs bench-simd --bytes 1048576 --json` on physical Zen 5 hardware (`[hardware-blocked: DAB-638]`) and replace `PendingLive` entries with raw captured JSON artifacts.
