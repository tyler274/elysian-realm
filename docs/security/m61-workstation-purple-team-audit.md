# Milestone M61.4 Purple-Team Audit: Workstation Storage, Power, Recovery, and Scheduling

- **Ticket**: `DAB-3485` / `DAB-1213` (follow-up audit on M61 workstation deliverables)
- **Audited snapshot**: `tyler274/Elysia` `master` @ `af53bdacfb230c2bd83dddfad526739cb22ecff2`
- **Documentation host**: `tyler274/elysian-realm` `main` @ `2e71d05723c8760899097ea11350682c4e8c20eb`
- **Method**: Independent static source, unsafe-boundary, cryptographic-contract, input-validation, and formal-proof-ratchet review (zero L0 Rust/Nix compilation; no fabricated runtime measurements).
- **Summary**: Zero Critical findings; **1 High** (defense-in-depth AES-GCM counter-limit guard gap), **3 Medium**, **4 Low**, and **3 Info/Pass** observations across 16 crates (`37,871` Rust LOC across crate trees). `15/16` crates enforce `#![forbid(unsafe_code)]`; all `64` production `unsafe` token occurrences live solely inside `crates/zfs/elysia-zfs-simd`.

## 1. Crate Surface & Formal-Proof Coverage Matrix

Measured directly on `tyler274/Elysia@af53bdac` (non-comment code scan; `prod_u`/`test_u` count `unsafe` keyword tokens outside `proofs/` and lint attributes):

| Crate | `#![no_std]` | `#![forbid(unsafe_code)]` | `prod_u` | `test_u` | Prod `Atomic*` | `#[kani::proof]` | `kani::assume(` | `loom::model` | Verus files | Lean 4 files |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `crates/zfs/elysia-zfs-simd` | Yes | No (`deny(undocumented_unsafe_blocks)`) | 64 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| `crates/zfs/zcp` | Yes | Yes | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| `crates/fs/fs-flash-tier` | Yes | Yes | 0 | 0 | 17 | 5 | 0 | 4 | 1 | 0 |
| `crates/sched/cpufreq` | Yes | Yes | 0 | 5 | 13 | 16 | 0 | 2 | 2 | 0 |
| `crates/sched/cpufreq-amd` | Yes | Yes | 0 | 0 | 0 | 11 | 0 | 0 | 1 | 0 |
| `crates/sched/cpufreq-intel` | `cfg_attr` | Yes | 0 | 0 | 14 | 5 | 0 | 2 | 1 | 0 |
| `crates/sched/cpufreq-arm` | Yes | Yes | 0 | 0 | 0 | 12 | 0 | 0 | 0 | 0 |
| `crates/sched/cpufreq-rv` | Yes | Yes | 0 | 0 | 4 | 5 | 0 | 1 | 1 | 0 |
| `crates/drivers/elysia-nv-uabi` | Yes | Yes | 0 | 0 | 7 | 7 | 0 | 2 | 1 | 0 |
| `crates/drivers/elysia-hotswap-ctrl` | `cfg_attr` | Yes | 0 | 0 | 8 | 3 | 0 | 1 | 1 | 0 |
| `crates/core/elysia-recover` | Yes | Yes | 0 | 0 | 33 | 12 | 0 | 2 | 2 | 0 |
| `crates/sched/atg` | Yes | Yes | 0 | 0 | 0 | 13 | 0 | 0 | 2 | 2 |
| `crates/sched/atg-sched` | Yes | Yes | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| `crates/sched/elysia-atg-cyrene-sim` | No (bin/sim) | Yes | 0 | 0 | 0 | 3 | 0 | 0 | 0 | 1 |
| `crates/core/ftmr` | `cfg_attr` | Yes | 0 | 0 | 29 | 26 | 18 | 6 | 2 | 0 |
| `crates/net/tt-sync` | Yes | Yes | 0 | 0 | 22 | 5 | 0 | 2 | 1 | 0 |

Notes:
- `cfg_attr` means `#![cfg_attr(not(any(test, loom)), no_std)]` (or `not(test)` for `elysia-hotswap-ctrl`).
- `crates/zfs/elysia-zfs-simd` mentions `#![forbid(unsafe_code)]` in its module doc comment (`src/lib.rs:4`) describing `elysia-zfs`, not as a crate attribute; it uses `#![deny(clippy::undocumented_unsafe_blocks)]` (`src/lib.rs:18`).
- `crates/sched/cpufreq/tests/perf_bench.rs:23-30` contains test-only `unsafe impl GlobalAlloc for CountingAlloc`; production code remains `#![forbid(unsafe_code)]`.
- All `18` `kani::assume(` calls in `crates/core/ftmr` are explicitly recorded under `formal/proof-ratchet.json` `approved_escapes` (`18` of `143` workspace-wide entries).

## 2. Findings & Remediation Table

| ID | Severity | Location (`tyler274/Elysia@af53bdac`) | Finding | Recommended Remediation | Status |
| --- | --- | --- | --- | --- | --- |
| `M61-1` | High | `crates/zfs/elysia-zfs-simd/src/aes_gcm.rs:303,356` | `ctr_xor_aesni` and `ctr_xor_vaes` increment the 32-bit GCM counter via `wrapping_add(1)` with no NIST SP 800-38D plaintext/ciphertext length guard (`<= (2^32 - 2) * 16` bytes). Exceeding `64 GiB - 32 B` under one `(key, iv)` wraps `ctr` through `0`/`1`, colliding with `J0` and breaking confidentiality and authenticity (CWE-323). | Reject `len > MAX_GCM_PLAINTEXT_BYTES` (or enforce OpenZFS record-size limit) before entering HW CTR loops; add unit + Kani proof for the bound check. | Open (`[followup-required: DAB-3485]`) |
| `M61-2` | Medium | `crates/zfs/elysia-zfs-simd/src/aes_gcm.rs:29,65,136,344,397,434,473,510` and `blake3.rs:59` | Stack copies of raw key bytes (`k32: [u8; 32]`), expanded 128-bit and 512-bit AES round keys (`rk`, `rk512`), and keyed BLAKE3 key words (`kw: [u32; 8]`) are not volatile-zeroized before return. Line `414` contains an unused `let _ = _mm_set_epi32(0, 0, 0, 0);` statement. | Zeroize `k32`, `rk`, `rk512`, and `kw` via volatile write + compiler fence on all exit paths (including MAC mismatch early returns), and consider a volatile wipe for `plaintext_out` on error at line `75`. | Open (`[followup-required: DAB-3485]`) |
| `M61-3` | Medium | `crates/zfs/elysia-zfs-simd/src/lib.rs:50-158` | `SimdAccel::detect()` is a safe public constructor implementing `elysia_zfs::ZfsAccel` without requiring an `FpuGuardToken`. Kernel wiring (`crates/kernel/src/drivers/fs/zfs.rs:88-104`) correctly uses `GuardedSimdAccel::from_optional_guard`, but nothing prevents a future soft-float kernel call site from accidentally calling `SimdAccel::detect()` without a `KernelFpuGuard` (unlike host CLI callers such as `crates/zfs/elysia-zfs-cli/src/ztest.rs:580`). | Gate `SimdAccel::detect()` / `SimdAccel::new()` behind `#[cfg(any(test, feature = "std"))]` or require `unsafe` attestation on soft-float `#![no_std]` builds so kernel callers can only use `GuardedSimdAccel`. | Open (`[followup-required: DAB-3485]`) |
| `M61-4` | Medium | `crates/zfs/zcp/src/host.rs:111-122` | `validate_name` rejects empty strings, `> 255` bytes, `0x00`, `' '`, and `'\n'`, but accepts `'\r'`, `'\t'`, other C0/DEL control bytes (`0x01..=0x1f`, `0x7f`), `.`/`..` path segments, and repeated/trailing `/`. (Contrast `elysia-hotswap-ctrl/src/lib.rs:170-209`, which rejects control bytes, whitespace, traversal segments, `//`, and trailing `/`.) | Reject all C0/DEL bytes (`b < 0x20 || b == 0x7f`), `.`/`..` segments, `//`, and trailing `/` in `validate_name`, with negative unit tests and Kani coverage. | Open (`[followup-required: DAB-3485]`) |
| `M61-5` | Low | `crates/zfs/elysia-zfs-simd/src/aes_gcm.rs:33,232,463-529` and `cpuid.rs:80` | `cpuid.rs:80` gates `vaes_avx512` on `VPCLMULQDQ`, but `aes256_gcm_{encrypt,decrypt}_vaes` still call the 128-bit `_mm_clmulepi64_si128` `compute_ghash` path. Correct functionally, but leaves Zen 5 GHASH throughput unaccelerated and couples VAES CTR enablement to an unused `VPCLMULQDQ` bit. | Either implement 4-way 512-bit `VPCLMULQDQ` GHASH or document the split capability accurately until implemented (tracked in `docs/benchmarks/m61-zen5-zfs-simd-gates.md`). | Open (non-blocking) |
| `M61-6` | Low | `crates/zfs/elysia-zfs-simd/src/verify.rs:71-108` | `kani_fletcher4_8lane_reduction_matches_scalar` holds words `1..=6` constant (only `w0` and `w7` are symbolic) and checks only a single 32-byte stride starting from zero accumulators. Crate also has zero Verus proofs for `from_raw_cpuid` / `reduce_fletcher4_8lanes`. | Make all 8 input words symbolic (or split lane-wise algebraic lemmas) and add multi-stride/nonzero-accumulator coverage plus a Verus proof module. | Open (non-blocking) |
| `M61-7` | Low | `crates/core/ftmr/src/bus_guardian.rs:126` and `kani_proofs.rs:18,24,33,175,215,281,283,317,326,338,359,361,378,391,412,413,430` | `18` `kani::assume(` calls remain grandfathered in `formal/proof-ratchet.json` `approved_escapes` (`18/143` total workspace entries). While each carries a written justification, they weaken alignment with the zero-`kani::assume` policy enforced across the other `15/16` M61 crates. | Replace input-domain `kani::assume` calls with total constructors/bounded index clamping (`% N`, `kani::any::<u8>()` mapped via total helper) over time. | Open (grandfathered) |
| `M61-8` | Low | `crates/zfs/elysia-zfs-simd/src/aes_gcm.rs:226,273-274,414`, `sha256.rs:280,308`, `blake3.rs:118-120` | Dead no-op intrinsic statements (`let _ = _mm_and_si128(tmp3, tmp3);`, `let _ = _mm_set_epi32(0, 0, 0, 0);`, `let _ = _mm_set_epi64x(0, 0);`), `wrapping_mul(8)` for bit-length encoding (unreachable on 48/57-bit VA but unguarded against theoretical `>= 2^61` bytes), and a stale inline comment in `plan_blake3_16way_batches`. | Remove dead statements, replace `wrapping_mul(8)` with checked bounds or documented invariant, and clean up the stale comment. | Open (non-blocking) |
| `M61-9` | Info | `crates/zfs/elysia-zfs-simd/src/aes_gcm.rs:74-77,448-450,524-526` | Verified fail-closed decrypt behavior: `ct_eq_16(&expected, tag)` runs strictly before `ctr_xor_{aesni,vaes}`, and `aes_gcm_decrypt_simd` zeroes `plaintext_out` on mismatch. | None required (combine with `M61-2` volatile zeroize improvement). | Pass |
| `M61-10` | Info | `crates/drivers/elysia-nv-uabi/src/{ioctl_abi.rs:113-146,prime_uabi.rs:22-37}`, `elysia-hotswap-ctrl/src/lib.rs:114-209`, `elysia-recover/src/scope.rs:77-93`, `fs-flash-tier/src/p2p_stream.rs:123-140` | Verified fail-closed guards across workstation UABI and recovery surfaces: ioctl magic/size/direction/4096B ceiling, all-ones MMIO poison rejection (`POISON_U32`/`POISON_U64`/`NV_UABI_POISON_U32`/`MMIO_POISON_U64`), absorbing `Faulted` hot-swap state, strict `devpath`/`subsystem` validation, default `ElysiaFaultPolicy::FailClosed`, and non-monotonic clock preserving active `RecoveryBudget` window. | None required. | Pass |
| `M61-11` | Info | `crates/sched/{atg,atg-sched}/src/lib.rs`, `cpufreq-amd/src/{cppc,x3d_cas}.rs`, `net/tt-sync/src/lib.rs` | Verified `#![forbid(unsafe_code)]`, checked/saturating integer math (`cas_effective_rank` isolates offline cores to `0` and separates CCD bias by `256`), and non-TCB ATG guardrail preventing unrefereed preprints from overriding affinity, `uclamp`, or `rt_isolated_cpu_mask`. | None required. | Pass |

## 3. Unverified Live / Hardware Items

- Live Zen 5 bare-metal execution of `elysia-zfs-simd` (`AVX-512F`, `SHA-NI`, `VAES`) inside a soft-float kernel under `KernelFpuGuard`, including ZMM save/restore latency and IRQ preemption safety.
- Live `AMDI0101` 3D V-Cache mode switching, `MSR_AMD_CPPC_REQ2` writes, and dual-CCD scheduling on physical `Ryzen 9 9950X3D` (`[hardware-blocked: DAB-638]`).
- Live AD102 PRIME `dma-buf` export and PCIe ACS/IOMMU-enforced GPUDirect NVMe-to-GPU P2P transfers (`fs-flash-tier`, `elysia-nv-uabi`) (`[hardware-blocked: DAB-638]`).
- Live hot-swap device/CPU removal and `elysia-recover` `userfaultfd`/MPK trampoline fault injection in Stage-2 Elysia guests.
- Note on proof execution: this audit verified static source and `formal/proof-ratchet.json` metadata on L0 without running `cargo`, `rustc`, `kani`, `miri`, `loom`, `verus`, or `lean`. Latest CI execution status lives in `tyler274/Elysia` GitHub Actions.
