# Chapter 70. M61 Workstation Purple-Team Audit & Zen 5 ZFS SIMD Gates (`M61`)

Milestone `M61.4` (`DAB-3485`, `DAB-1213`) delivers an independent static
Purple-Team audit across all 16 M61 workstation crates in
`tyler274/Elysia@af53bdac` (`37,871` Rust LOC) and the `#4318` Zen 5 ZFS SIMD
benchmark acceptance-gate specification.

## 70.1 Purple-Team Audit Summary (`docs/security/m61-workstation-purple-team-audit.md`)

- **Isolation**: `15/16` crates enforce `#![forbid(unsafe_code)]`; all `64`
  production `unsafe` keyword tokens reside strictly inside
  `crates/zfs/elysia-zfs-simd`. Test-only `unsafe impl GlobalAlloc` lives in
  `crates/sched/cpufreq/tests/perf_bench.rs:23-30`.
- **Formal hygiene**: `15/16` crates use zero `kani::assume(` calls; all `18`
  calls in `crates/core/ftmr` are grandfathered in
  `Elysia/formal/proof-ratchet.json` `approved_escapes` (`18/143`).
- **Key findings (`0` Critical, `1` High, `3` Medium, `4` Low, `3` Pass)**:
  - `M61-1` (High): `ctr_xor_aesni` / `ctr_xor_vaes` (`aes_gcm.rs:303,356`)
    lack an explicit NIST SP 800-38D `(2^32 - 2)` block counter guard.
  - `M61-2` (Medium): raw key copies (`k32`), expanded round keys (`rk`,
    `rk512`), and keyed BLAKE3 key words (`kw`) are not volatile-zeroized.
  - `M61-3` (Medium): `SimdAccel::detect()` is safe without an `FpuGuardToken`
    (kernel callers properly use `GuardedSimdAccel::from_optional_guard`).
  - `M61-4` (Medium): `zcp` `validate_name` (`host.rs:111-122`) rejects NUL,
    space, and `\n`, but permits `\r`, `\t`, other C0/DEL bytes, `.`/`..`, `//`,
    and trailing `/`.
  - `M61-5..8` (Low): split `VAES`/128-bit `PCLMULQDQ` GHASH path, narrow
    symbolic coverage in `kani_fletcher4_8lane_reduction_matches_scalar`,
    grandfathered `ftmr` `kani::assume` calls, and minor dead intrinsic no-ops.
  - `M61-9..11` (Info/Pass): verified fail-closed AES-GCM decrypt wipe,
    UABI/hotswap/recover/flash-tier poison and bounds checks, and non-TCB ATG
    guardrail.

## 70.2 Zen 5 ZFS SIMD Acceptance Gates (`docs/benchmarks/m61-zen5-zfs-simd-gates.md`)

Grounded against `Elysia/crates/zfs/elysia-zfs-cli/src/bench_simd.rs`. Every
gate (`SIMD-G1`..`SIMD-G7`) is tagged **`PendingLive`** with zero fabricated
throughput or speedup numbers. The spec documents runner gaps to close before
hardware sign-off (`aes256_gcm_*`, `fletcher4_byteswap`, `blake3_byteswap`,
warmup iterations, and multi-run median/p95 reporting) alongside `M61-1`/`M61-2`
remediations. Physical Zen 5 verification remains
`[hardware-blocked: DAB-638]`.
