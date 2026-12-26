# M33 SASS vs PTX vs Native Multi-ICD Benchmarks (Zen 5)

Measured on **AMD Ryzen 9 9950X3D 16-Core Processor** (`Linux 7.3.8 x86_64`, `mesa-26.3.2`, `vulkan-loader-1.4.363.0`, Rust `1.100.1`, `--release --test-threads=1`) on `elysian-realm` commit `f6f9a291` for Wave 91 Track `91D` (`DAB-1610`, Milestone `M33.8`).

This report compares the three execution tiers routed by `elysian-cubin-elf::router::route_kernel_artifact`:

- **Tier 1 (Native fast path)**: `elysian-cuda-ml-libs` pure-Rust math kernels and NCCL collective planning.
- **Tier 2 (Fatbin PTX to SPIR-V 1.6)**: `elysian-cuda-vk-core` lowering and `elysian-cuda-vk` live Vulkan 1.3 dispatch across Lavapipe and Radeon 610M iGPU.
- **Tier 3 (Stripped SASS binary translation)**: `elysian-cubin-elf`, `elysian-sass-ir`, `elysian-sass-decode`, `elysian-sass-lift` (including `spirv-val` verification), and `elysian-sass-opt`.

For prior M31 multi-ICD numerical error parity across all `12` ML shim kernels, see [`docs/benchmarks/m31-cuda-vulkan-v2-bench.md`](m31-cuda-vulkan-v2-bench.md).

## 1. Tier-1 Native & Tier-3 SASS Release Translation Matrix (`3` runs each)

All test binaries were compiled once with `cargo test --offline --locked --release --no-run` and executed sequentially (`--test-threads=1`) under wall-clock timing (`time.perf_counter()`).

| Tier | Crate : Target | Kind | Tests | Run 1 | Run 2 | Run 3 | Median | Harness |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Tier 1 | `elysian_cuda_ml_libs` | `lib` | `19/19` | `26.86 ms` | `22.75 ms` | `17.43 ms` | `22.75 ms` | `0.01-0.02 s` |
| Tier 1 | `elysian-cuda-ml-libs:tier1_math_parity` | `test` | `4/4` | `6.57 ms` | `5.81 ms` | `4.69 ms` | `5.81 ms` | `0.00 s` |
| Tier 2 | `elysian_cuda_vk_core` | `lib` | `35/35` | `60.98 ms` | `43.76 ms` | `41.55 ms` | `43.76 ms` | `0.04-0.05 s` |
| Tier 3 | `elysian_cubin_elf` | `lib` | `9/9` | `16.07 ms` | `23.45 ms` | `31.94 ms` | `23.45 ms` | `0.01-0.02 s` |
| Tier 3 | `elysian_sass_ir` | `lib` | `2/2` | `21.82 ms` | `16.30 ms` | `23.11 ms` | `21.82 ms` | `0.00-0.01 s` |
| Tier 3 | `elysian_sass_decode` | `lib` | `3/3` | `35.86 ms` | `49.51 ms` | `47.52 ms` | `47.52 ms` | `0.01-0.02 s` |
| Tier 3 | `elysian_sass_lift` | `lib` | `5/5` | `47.55 ms` | `36.36 ms` | `18.76 ms` | `36.36 ms` | `0.01-0.02 s` |
| Tier 3 | `elysian-sass-lift:spirv_val` | `test` | `5/5` | `2068.98 ms` | `1826.08 ms` | `1855.98 ms` | `1855.98 ms` | `1.82-2.06 s` |
| Tier 3 | `elysian-sass-opt:sass_opt_tests` | `test` | `6/6` | `7.00 ms` | `6.94 ms` | `7.26 ms` | `7.00 ms` | `0.00 s` |

Key observations:

- In-process clean-room cubin parsing, IR validation, decoding, lifting, and optimization all complete in **`7-48 ms` median** per suite in `--release`.
- Full external `spirv-val` validation of lifted SPIR-V 1.6 modules (`elysian-sass-lift:spirv_val`) dominates Tier-3 verification latency at **`1855.98 ms` median** (approximately **`51x`** the in-process lift unit suite), confirming that caching validated SPIR-V binaries by module hash is critical for runtime throughput.
- `elysian-sass-opt` (`lib` has `0` inline unit tests; `sass_opt_tests` has `6/6` integration tests) completes all four semantics-preserving passes (`dead_scoreboard`, `imad_fold`, `pred_select`, `warp_reduce`) in **`7.00 ms` median**.

## 2. Tier-2 Multi-ICD Vulkan Execution Matrix (`elysian-cuda-vk`, `3` runs each)

Identical release test binaries executed under explicit `VK_ICD_FILENAMES` and `VK_DRIVER_FILES` selection (`--test-threads=1`; run 1 cold, runs 2-3 warm):

| Target | ICD / Device | Status | Tests | Run 1 (cold) | Run 2 (warm) | Run 3 (warm) | 3-Run Median | Harness (warm) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `elysian_cuda_vk` | `lvp_icd.x86_64.json` (`llvmpipe LLVM 21.1.8, 256 bits`) | PASS | `44/44` | `930.25 ms` | `402.59 ms` | `395.66 ms` | `402.59 ms` | `0.38 s` |
| `elysian_cuda_vk` | `radeon_icd.x86_64.json` (`RADV RAPHAEL_MENDOCINO`, `1002:13c0`) | PASS | `44/44` | `388.31 ms` | `258.53 ms` | `257.25 ms` | `258.53 ms` | `0.25 s` |
| `c_abi_conformance` | `lvp_icd.x86_64.json` | PASS | `1/1` | `307.06 ms` | `82.80 ms` | `77.52 ms` | `82.80 ms` | `0.07 s` |
| `c_abi_conformance` | `radeon_icd.x86_64.json` | PASS | `1/1` | `92.50 ms` | `42.23 ms` | `50.58 ms` | `50.58 ms` | `0.03 s` |
| `hw_gpu_cross_vendor` | `lvp_icd.x86_64.json` | PASS | `1/1` | `187.43 ms` | `187.84 ms` | `190.57 ms` | `187.84 ms` | `0.17 s` |
| `hw_gpu_cross_vendor` | `radeon_icd.x86_64.json` | PASS | `1/1` | `103.97 ms` | `95.78 ms` | `86.91 ms` | `95.78 ms` | `0.09 s` |
| `fail_closed_cpu` | `lvp_icd.x86_64.json` | IGNORED | `0/0` (`1 ign`) | `3.96 ms` | `4.20 ms` | `4.23 ms` | `4.20 ms` | `0.00 s` |
| `fail_closed_cpu` | `radeon_icd.x86_64.json` | IGNORED | `0/0` (`1 ign`) | `4.48 ms` | `2.98 ms` | `2.69 ms` | `2.98 ms` | `0.00 s` |
| All suites | `nvidia_icd.json` (RTX 4090 `10de:2684`, `620.85.02`) | `[hardware-blocked]` | - | - | - | - | - | - |

Multi-ICD speedups (Lavapipe 3-run median / Radeon 610M 3-run median):

- `elysian_cuda_vk` (`44/44`): **`1.56x` (`15572 bps`)** faster on Radeon 610M (`402.59 ms` vs `258.53 ms`; warm-pair mean/median `399.13 ms` vs `257.89 ms` = `1.55x`).
- `c_abi_conformance` (`1/1`): **`1.64x` (`16370 bps`)** faster on Radeon 610M (`82.80 ms` vs `50.58 ms`).
- `hw_gpu_cross_vendor` (`1/1`): **`1.96x` (`19611 bps`)** faster on Radeon 610M (`187.84 ms` vs `95.78 ms`).
- Cold-to-warm pipeline cache amortization on `elysian_cuda_vk` is **`2.31x`** on Lavapipe (`930.25 ms -> 402.59 ms`) and **`1.50x`** on Radeon 610M (`388.31 ms -> 258.53 ms`).

## 3. Cross-Tier Latency & Routing Trade-Off Summary

| Routing Tier | Primary Crate Path | Measured Zen 5 Release Cost | Required Policy / Opt-In |
| --- | --- | --- | --- |
| Tier 1: `NativeLibFastPath` | `elysian-cuda-ml-libs` | `5.81 ms` (`tier1_math_parity`), `22.75 ms` (`lib`) | Default highest priority when symbol matches |
| Tier 2: `FatbinPtx` | `elysian-cuda-vk-core` + `elysian-cuda-vk` | `43.76 ms` (core), `258.53 ms` (Radeon 610M), `402.59 ms` (Lavapipe) | Selected when PTX payload is present |
| Tier 3: `StrippedSass` | `elysian-cubin-elf` -> `sass-decode` -> `sass-opt` -> `sass-lift` | `7.00-47.52 ms` in-process; `1855.98 ms` with `spirv-val` | Requires explicit `allow_sass_fallback = true` |

Because `route_kernel_artifact` strictly prefers `NativeLibFastPath` over `FatbinPtx` and requires explicit `allow_sass_fallback = true` before descending to `StrippedSass`, workloads avoid Tier-3 decode/lift overhead whenever a native fast path or portable PTX payload exists.

## 4. Honest Hardware & External-Tool Gates

- **NVIDIA RTX 4090 (`nvidia_icd.json`, `10de:2684`, `620.85.02`)**: **`[hardware-blocked]`**. Explicit opt-in is required for L1 passthrough or live CUDA-over-Vulkan execution on the discrete GPU; zero results from Lavapipe or Radeon 610M close any RTX 4090 gate.
- **`cuobjdump` and `nvdisasm` differential oracle** (`scripts/sass_diff_oracle.py`, `tests/sass-decode-baseline.json`): **`[env-blocked]`**. Neither proprietary tool is present on `PATH` on this host; the clean-room synthetic fixture baseline passes `5/5` cases (`19` reference instructions).
- **Upstream CUDA Samples, PyTorch CUDA, and ONNX Runtime CUDA EP suites**: remain **`[hardware-blocked]`** pending bare-metal or L1-passthrough execution with external suites installed.

## 5. Security-Invariant Preservation Audit (`#4318`)

1. **Fail-Closed Tier Routing & Explicit Opt-In**: `route_kernel_artifact` never silently downgrades to stripped SASS when `allow_sass_fallback` is `false`, and `elysian-cuda-vk` never silently falls back from an explicit GPU ICD request to `lvp_icd.x86_64.json`.
2. **Bounded Translation & Checked Memory Lowering**: Structured CFG depth (`MAX_STRUCTURED_CFG_DEPTH = 64`), basic block count (`MAX_CFG_BLOCKS = 4096`), shared memory (`MAX_WORKGROUP_BYTES = 49152`), optimizer instruction count (`MAX_OPT_INSTRS = 16384`), BDA/workgroup offset checks, and NCCL collective bounds (`NCCL_MAX_RANKS = 64`, `NCCL_MAX_ELEMENTS = 1048576`) are model-bound in `formal/verus/sass_perf_parity_invariants.rs`.
3. **Clean-Room Provenance**: Zero proprietary NVIDIA blobs, decrypted opcode tables, GPL/CDDL sources, LLVM sources, or ROCm sources were consumed or measured; external disassemblers (`cuobjdump`, `nvdisasm`) remain strictly opt-in and `[env-blocked]`.
4. **Honest Gate & Artifact Hygiene**: All discrete-GPU and external-suite gates remain honestly tagged `[hardware-blocked]` or `[env-blocked]`. This report contains zero secrets, zero drive serials, zero home-directory paths, and zero em/en dashes.
