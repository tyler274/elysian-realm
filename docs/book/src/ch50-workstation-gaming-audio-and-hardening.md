# Chapter 50. Workstation Gaming, Real-Time Audio, and Cross-Milestone Hardening (`M36`)

Milestone `M36` marks the fiftieth numbered chapter of *The Design and Implementation of the Elysian Realm Operating System - As I've Written*. Building on the verified `M31`-`M35` foundation (Vulkan 1.3 CUDA lowering, live nested SVM, clean-room SASS translation, dual-Elysia bare-metal lab, and self-hosted L1 CI / cutover preflight), `M36` targets daily-driver workstation readiness: atomic DRM/VRR/HDR display timing (`95A`), Wine/Proton synchronization (`95B`), sub-2ms real-time audio (`95C`), cross-milestone hardening (`95D`), independent Purple-Team audit (`95E`), and Zen 5 latency tracking (`95F`).

## 50.1 Baseline Architecture on `main` (`eb53b78c`)

At `eb53b78c`, tracks `95A`-`95E` are running in parallel and not yet merged; this chapter records the verified baseline already on `main` without speculating on unmerged APIs:

- **Graphics & Compute Dispatch (`elysian-cuda-vk`)**: Explicit ICD isolation separates `lvp_icd.x86_64.json` (LLVM 21.1.8) from `radeon_icd.x86_64.json` (`RADV RAPHAEL_MENDOCINO`, `1002:13c0`), preserving identical numerical bounds without silent software fallback (Chapter 45).
- **Media Ring & Sample-Rate Bounds (`elysian-media-verify`)**: Provides the existing pure-safe ring-buffer invariant model and `MAX_SAMPLE_RATE_HZ = 384000` ceiling that anchors `95C` `elysian-rt-audio` integration (48/96/192 kHz quanta sit cleanly inside the bound).
- **Cross-Milestone Security Suites (`elysian-m32-escape-audit`, `elysian-m35-audit`)**: Enforce MCP host-only capability masking (`MCP_HOST_ONLY_CAPS = 7`), unprivileged isolation (`NOBODY_UID = 65534`), RDMA permission bit orthogonality (`RDMA_PERM_READ = 1`, `RDMA_PERM_WRITE = 2`), CI concurrency/timeout caps (`MAX_CONCURRENT_JOBS = 8`, `MAX_JOB_TIMEOUT_SECS = 7200`), link-flap fencing (`MAX_LINK_FLAPS = 8`), crates.io burst/retry clamping (`MAX_BURST_SIZE = 5`, `MAX_RETRY_AFTER_SECS = 3600`), token bounds (`8..=256`), and cutover limits (`MAX_BOOT_SLOT = 255`, `MAX_ZFS_GEN = 1000000`).

## 50.2 Zen 5 Multi-ICD & Hardening Latency Baseline

Full per-run data and the mandatory `#4318` 4-point audit live in [`docs/benchmarks/m36-workstation-latency-report.md`](../../benchmarks/m36-workstation-latency-report.md). Measured on **AMD Ryzen 9 9950X3D** (`Linux 7.3.8`, `mesa-26.3.2`, `vulkan-loader-1.4.363.0`, Rust `1.100.1`, `--release --test-threads=1`):

| Crate : Target | Backend | Result | 3-Run Median |
| --- | --- | --- | ---: |
| `elysian-cuda-vk:c_abi_conformance` | Lavapipe | `1/1 passed` | `80.88 ms` |
| `elysian-cuda-vk:c_abi_conformance` | Radeon 610M | `1/1 passed` | `45.55 ms` |
| `elysian-cuda-vk:hw_gpu_cross_vendor` | Lavapipe | `1/1 passed` | `189.28 ms` |
| `elysian-cuda-vk:hw_gpu_cross_vendor` | Radeon 610M | `1/1 passed` | `119.76 ms` |
| `elysian-m32-escape-audit` (`lib`) | CPU | `5/5 passed` | `6.51 ms` |
| `elysian-m35-audit` (`lib`) | CPU | `2/2 passed` | `3.92 ms` |
| `elysian-media-verify` (`lib`) | CPU | `0/0 passed` | `2.65 ms` |

Radeon 610M runs **`1.78x` (`17756 bps`)** faster on `c_abi_conformance` and **`1.58x` (`15804 bps` floor)** faster on `hw_gpu_cross_vendor` than Lavapipe, while the combined `M32` + `M35` audit suites execute in **`10.43 ms` median**.

## 50.3 Open Hardening Targets & Honest Hardware Gates

From `docs/security/m35-selfhost-ci-cutover-audit.md`, findings `M35-1` through `M35-4` track targeted policy tightenings across `94A`-`94D` (`validate_job_id`, per-FS replay state in `run_fs4_crash_replay`, Python burst-script validation, and `is_pool_allowed`), while `M35-5` remains tied to live multi-runner ZFS soak validation.

All physical display VRR/HDR frame-pacing measurements, real audio DAC round-trip jitter, bare-metal Wine/Proton gaming benchmarks, and RTX 4090 (`nvidia_icd.json`, `10de:2684`) execution stay honestly tagged **`[hardware-blocked: DAB-638]`**.

## 50.4 Formal Workstation & Hardening Parity Invariants

Standalone Verus proof `formal/verus/w95f_m36_perf_invariants.rs` (manifest `formal/proof-manifest.d/w95f-m36-perf.toml`, `binding = "model-bound"`, `unbound = 0`) proves:

- All three RT-Audio target sample rates (`48000`, `96000`, `192000` Hz) sit strictly within `MAX_SAMPLE_RATE_HZ = 384000`, and sub-2ms quantum frame counts (`96`, `192`, `384` frames) fit cleanly without overflow.
- Multi-ICD basis-point speedup parity and monotonicity, witnessed by the measured `c_abi_conformance` (`80880 us` vs `45550 us` -> `17756 bps`) and `hw_gpu_cross_vendor` (`189280 us` vs `119760 us` -> `15804 bps`) medians.
- `M32`/`M35` isolation invariants: `RDMA_PERM_READ` and `RDMA_PERM_WRITE` orthogonality, `MCP_HOST_ONLY_CAPS` masking, link-flap fencing, burst/retry clamping, token length bounds, and cutover limits.
