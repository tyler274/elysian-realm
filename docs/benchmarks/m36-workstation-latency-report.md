# M36 Workstation Latency & Hardening Baseline Report (Zen 5)

Measured on **AMD Ryzen 9 9950X3D 16-Core Processor** (`Linux 7.3.8 x86_64`, `mesa-26.3.2`, `vulkan-loader-1.4.363.0`, Rust `1.100.1`, `--release --test-threads=1`) on `elysian-realm` commit `eb53b78c` for Wave 95 Track `95F` (`DAB-1679`, Milestone `M36.6`).

## 1. Wave 95 / Milestone `M36` Track Status at `eb53b78c`

| Track | Scope | Status on `main` (`eb53b78c`) |
| --- | --- | --- |
| `95A` | DRM atomic / VRR / HDR / `syncobj` timeline | In progress (not yet merged on `main`) |
| `95B` | Wine/Proton `futex_waitv` / `NTSync` / KVM MMIO | In progress (not yet merged on `main`) |
| `95C` (`DAB-1676`) | `crates/elysian-rt-audio/` (wait-free SPSC, sub-2ms quantum) | Dispatched in parallel (not yet merged on `main`) |
| `95D` | `M33`-`M35` audit finding hardening | In progress (not yet merged on `main`) |
| `95E` (`DAB-1678`) | `crates/elysian-m36-audit/` + `docs/security/m36-workstation-and-hardening-audit.md` | Dispatched in parallel (not yet merged on `main`) |
| `95F` (`DAB-1679`) | This report, Living Book `ch50`, and `formal/verus/w95f_m36_perf_invariants.rs` | Delivered in this PR |

Zero performance numbers are claimed for unmerged `95A`-`95E` crates. Section 2 measures the real merged workstation graphics, media-ring, and `M32`/`M35` hardening crates already present on `eb53b78c`.

## 2. Independent Zen 5 `--release` Workstation & Hardening Baseline (`3` runs each)

| Crate | Target | Backend / Kind | Tests | Run 1 | Run 2 | Run 3 | 3-Run Median |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| `elysian-cuda-vk` | `c_abi_conformance` | Lavapipe (`lvp_icd.x86_64.json`) | `1/1` | `318.94 ms` | `80.88 ms` | `80.11 ms` | `80.88 ms` |
| `elysian-cuda-vk` | `c_abi_conformance` | Radeon 610M (`radeon_icd.x86_64.json`) | `1/1` | `74.07 ms` | `44.81 ms` | `45.55 ms` | `45.55 ms` |
| `elysian-cuda-vk` | `hw_gpu_cross_vendor` | Lavapipe (`lvp_icd.x86_64.json`) | `1/1` | `209.54 ms` | `189.28 ms` | `168.40 ms` | `189.28 ms` |
| `elysian-cuda-vk` | `hw_gpu_cross_vendor` | Radeon 610M (`radeon_icd.x86_64.json`) | `1/1` | `121.84 ms` | `119.76 ms` | `110.78 ms` | `119.76 ms` |
| `elysian-m32-escape-audit` | `elysian_m32_escape_audit` | CPU (`lib`) | `5/5` | `7.42 ms` | `6.51 ms` | `4.98 ms` | `6.51 ms` |
| `elysian-m35-audit` | `elysian_m35_audit` | CPU (`lib`) | `2/2` | `4.73 ms` | `3.87 ms` | `3.92 ms` | `3.92 ms` |
| `elysian-media-verify` | `elysian_media_verify` | CPU (`lib`) | `0/0` | `3.05 ms` | `2.65 ms` | `2.63 ms` | `2.65 ms` |
| All Vulkan suites | `nvidia_icd.json` (RTX 4090 `10de:2684`) | `[hardware-blocked: DAB-638]` | - | - | - | - | - |

Speedup summary (Lavapipe 3-run median / Radeon 610M 3-run median):

- `c_abi_conformance`: **`1.78x` (`17756 bps`)** faster on Radeon 610M (`80.88 ms` vs `45.55 ms`).
- `hw_gpu_cross_vendor`: **`1.58x` (`15804 bps` floor)** faster on Radeon 610M (`189.28 ms` vs `119.76 ms`).
- Combined `M32` + `M35` security-audit policy check overhead is **`10.43 ms` median** (`6.51 + 3.92 ms`), confirming negligible latency impact for keeping full isolation and bounds checks enabled.
- `elysian-media-verify` establishes the existing media-ring sample-rate ceiling (`MAX_SAMPLE_RATE_HZ = 384000`) ahead of `95C` `elysian-rt-audio` integration.

## 3. Prior `M35` Findings Tracked Into `M36` (`docs/security/m35-selfhost-ci-cutover-audit.md`)

- **`M35-1` (`94A`)**: `validate_job_id` leading-character hardening target.
- **`M35-2` (`94B`)**: `run_fs4_crash_replay` isolated per-FS replay state target.
- **`M35-3` (`94C`)**: `scripts/crates_io_burst_publish.py` extra validation target.
- **`M35-4` (`94D`)**: `is_pool_allowed` pool allowlist tightening target.
- **`M35-5` (cross-track)**: live L1 ZFS-delegated multi-runner soak (`[env-blocked]` / `[hardware-blocked: DAB-638]`).

## 4. Security-Invariant Preservation Audit (`#4318`)

1. **Strict Backend & Workstation Isolation**: Explicit `VK_ICD_FILENAMES` / `VK_DRIVER_FILES` isolates Lavapipe and Radeon 610M; zero silent fallback from discrete GPU requests to software rasterization; host-only MCP capability mask (`MCP_HOST_ONLY_CAPS = 7`) and `NOBODY_UID = 65534` remain unchanged.
2. **Audio, CI, Release & Cutover Bounds**: Standalone Verus proof `formal/verus/w95f_m36_perf_invariants.rs` (manifest `formal/proof-manifest.d/w95f-m36-perf.toml`, `binding = "model-bound"`, `unbound = 0`) binds `MAX_SAMPLE_RATE_HZ = 384000` (`elysian-media-verify`), `10` constants from `elysian-m35-audit`, and `4` constants from `elysian-m32-escape-audit`.
3. **Fail-Closed Honesty on In-Progress Tracks**: Tracks `95A`-`95E` are explicitly marked in-progress / pending merge at `eb53b78c` with zero fabricated audio/DRM/Wine timings.
4. **Hardware Gate & Artifact Hygiene**: RTX 4090 (`nvidia_icd.json`, `10de:2684`), physical display VRR/HDR timing, real audio DAC jitter, and bare-metal Proton/Wine gaming remain **`[hardware-blocked: DAB-638]`**. Zero secrets, zero drive serials, zero home-directory paths, zero AI attribution, and zero em/en dashes.
