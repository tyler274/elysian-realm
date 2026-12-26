# M35 Self-Hosted L1 CI, Degraded Soak, and Cutover Readiness Report (Zen 5)

Measured on **AMD Ryzen 9 9950X3D 16-Core Processor** (`Linux 7.3.8 x86_64`, Rust `1.100.1`, `--release --test-threads=1`) on `elysian-realm` commit `81a59768` for Wave 94 Track `94F` (`DAB-1652`, Milestone `M35.6`).

This report synthesizes the four merged Wave 94 Phase 1 tracks (`94A`-`94D`), adds independent Zen 5 `--release` execution timings, and records the final `DAB-638` reconciliation separating L1/L2-validated invariants from genuine bare-metal silicon `[hardware-blocked]` gates.

## 1. Wave 94 Phase 1 Tracks Covered

| Track | Ticket | Commit | Deliverable |
| --- | --- | --- | --- |
| `94A` | `DAB-1647` | `81a59768` (`#350`) | `crates/elysian-l1-ci-runner/` + `nix/modules/l1-selfhosted-ci.nix` (`ciDataset`, `roCachePaths`, `InaccessiblePaths`, PCI denylist) |
| `94B` | `DAB-1648` | `4bcfb2e6` (`#348`) | `crates/elysian-degraded-soak/` + `scripts/run-degraded-soak.py` + `tests/degraded-soak-baseline.json` |
| `94C` | `DAB-1649` | `ab5cebc2` (`#347`) | `crates/elysian-release-guard/src/crates_io_burst.rs` + `scripts/crates_io_burst_publish.py` (5-crate burst cap, HTTP 429 Retry-After parser, packed ledger) |
| `94D` | `DAB-1650` | `d3900fe1` (`#351`) | `crates/elysian-cutover-preflight/` (zero-mutation 3-device BootNext, Secure Boot, ZFS rollback verifier) |

## 2. Independent Zen 5 `--release` Verification Matrix (`3` runs each)

All test binaries were compiled in `--release` (`--locked` for workspace crates `elysian-l1-ci-runner` and `elysian-cutover-preflight`; `--manifest-path` for `elysian-degraded-soak` and `elysian-release-guard`) and executed sequentially with `--test-threads=1` (`time.perf_counter()` wall clock):

| Crate | Target | Kind | Tests | Run 1 | Run 2 | Run 3 | Median | Harness |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `elysian-l1-ci-runner` | `elysian_l1_ci_runner` | `lib` | `0/0` | `2.69 ms` | `2.73 ms` | `2.39 ms` | `2.69 ms` | `0.00 s` |
| `elysian-l1-ci-runner` | `l1_ci_tests` | `test` | `3/3` | `4.25 ms` | `3.82 ms` | `4.19 ms` | `4.19 ms` | `0.00 s` |
| `elysian-degraded-soak` | `elysian_degraded_soak` | `lib` | `3/3` | `3.88 ms` | `3.47 ms` | `3.48 ms` | `3.48 ms` | `0.00 s` |
| `elysian-degraded-soak` | `elysian-degraded-soak` | `bin` | `0/0` | `2.55 ms` | `2.71 ms` | `2.79 ms` | `2.71 ms` | `0.00 s` |
| `elysian-release-guard` | `elysian_release_guard` | `lib` | `2/2` | `4.34 ms` | `4.20 ms` | `5.85 ms` | `4.34 ms` | `0.00 s` |
| `elysian-release-guard` | `release_guard_tests` | `test` | `5/5` | `6.37 ms` | `7.34 ms` | `6.39 ms` | `6.39 ms` | `0.00 s` |
| `elysian-release-guard` | `elysian-release-guard` | `bin` | `0/0` | `2.90 ms` | `2.74 ms` | `3.79 ms` | `2.90 ms` | `0.00 s` |
| `elysian-cutover-preflight` | `elysian_cutover_preflight` | `lib` | `0/0` | `3.40 ms` | `2.70 ms` | `2.93 ms` | `2.93 ms` | `0.00 s` |
| `elysian-cutover-preflight` | `preflight_tests` | `test` | `3/3` | `3.50 ms` | `3.61 ms` | `3.57 ms` | `3.57 ms` | `0.00 s` |

Total policy-gate overhead across all four `M35` suites is **`17.63 ms` summed median** (`4.19 + 3.48 + 6.39 + 3.57 ms`, `16/16` executable test cases passing with `0` failures and `0` ignored). Compared to the `M34` nested-SVM boot baseline (`6.0541 s` in `93A`), pure-safe CI isolation, soak, release-burst, and cutover-preflight checks add **`< 0.3%`** CPU overhead.

## 3. Degraded-Mode Soak Baseline (`tests/degraded-soak-baseline.json`)

Committed schema `elysian-degraded-soak-baseline/v1` reports **`6/6` scenarios passed (`10000 bps`)** across all four filesystems (`elysia-zfs`, `fs-xfs`, `fs-f2fs`, `fs-bcachefs`), with `live_vm_injection` explicitly marked `vm_or_hardware_gated`:

| Scenario ID | Checks | Passed | Expected Health | Recovery Semantics |
| --- | ---: | --- | --- | --- |
| `fs4_crash_replay` | `24` | `true` | `Degraded` | Crash replay across all 4 filesystems without data loss |
| `surprise_hot_unplug` | `13` | `true` | `Degraded` | Clean unplug teardown and zero post-poison writes |
| `multihop_vfio_revoke` | `14` | `true` | `Healthy` | Ordered 2-hop revoke and restore path |
| `oom_pressure` | `6` | `true` | `Degraded` | Policy transitions under bounded quota (`<= 100%`) |
| `nfs_rdma_link_flap` | `12` | `true` | `Faulted` | Fail-closed latch after exceeding `MAX_LINK_FLAPS = 8` |
| `fault_lab_campaign` | `6` | `true` | `Degraded` | Composite fault-injection campaign containment |

Total checks across the 6 scenarios: **`75`**.

## 4. Final `DAB-638` Reconciliation (L1/L2 Validated vs Bare-Metal Silicon)

Three-device cutover readiness snapshots (`tests/cutover-readiness-{cyrene,laptop,tablet}.json`) and `M34`/`M35` artifacts agree on the exact boundary between software/nested-lab validation and physical hardware:

| Device Profile | Arch / Hypervisor | Real HW Passthrough | Emulated / Stub Passed | Remaining Bare-Metal Only | Gate Status |
| --- | --- | ---: | ---: | ---: | --- |
| `cyrene-x86_64` | `x86_64` / `amd_svm` | `0` | `8` | `6` | `[hardware-blocked: DAB-638]` |
| `laptop-x86_64` | `x86_64` / `intel_vmx` | `0` | `8` | `4` | `[hardware-blocked: DAB-638]` |
| `tablet-aarch64` | `aarch64` / `arm64_nv2` | `0` | `8` | `4` | `[hardware-blocked: DAB-638]` |

| Surface / Gate | Classification | Status / Evidence |
| --- | --- | --- |
| L1 CI runner policy, dataset prefix, PCI denylist (`94A`) | `NestedLabValidated` | `3/3` release tests (`4.19 ms`), `l1-selfhosted-ci.nix` |
| Degraded-mode 6-scenario / 4-FS soak harness (`94B`) | `NestedLabValidated` | `6/6` baseline (`10000 bps`, `75` checks), `3/3` lib tests (`3.48 ms`) |
| crates.io burst cap, HTTP 429 parser, packed ledger (`94C`) | `NestedLabValidated` | `5/5` integration + `2/2` lib tests (`6.39 ms` / `4.34 ms`) |
| Zero-mutation 3-device cutover preflight policy (`94D`) | `NestedLabValidated` | `3/3` release tests (`3.57 ms`), `8` emulated checks per device |
| Protected host storage (`144d:a80a`, `144d:a80c`, `rpool`, `/boot`) | `AlwaysDenied` | Blocked across all hops, CI passthrough, and cutover preflight |
| Live VM fault injection (`degraded-soak-baseline.json`) | `EnvBlocked` | Tagged `vm_or_hardware_gated` pending persistent L1 runner |
| RTX 4090 / Raphael iGPU / RTL9210 / USB 2-hop VFIO | `BareMetalOnly` | `[hardware-blocked: DAB-638]` physical test window required |
| Real Zen 5 PMU/IBS, physical Wi-Fi/BT, cold power-loss cap | `BareMetalOnly` | `[hardware-blocked: DAB-638]` physical silicon validation required |
| Intel VMX laptop (`4` gates) & ARM64 NV2 tablet (`4` gates) | `BareMetalOnly` | `[hardware-blocked: DAB-638]` physical device validation required |

## 5. Security-Invariant Preservation Audit (`#4318`)

1. **No Security-Control Relaxation**: `DENYLIST_PCI_NVME_PRIMARY` (`144d:a80a`), `DENYLIST_PCI_NVME_SECONDARY` (`144d:a80c`), `rpool`, `/boot`, `roCachePaths`, `InaccessiblePaths`, and `CI_DATASET_PREFIX` (`agents/elysian/ci`) stay strictly enforced; cutover preflight performs zero mutations.
2. **Memory Safety & Bound Preservation**: Standalone Verus proof `formal/verus/m35_perf_invariants.rs` (manifest `formal/proof-manifest.d/w94f-m35-perf.toml`, `binding = "model-bound"`, `unbound = 0`) binds `MAX_CONCURRENT_JOBS = 8`, `MAX_JOB_TIMEOUT_SECS = 7200`, `MAX_JOB_MOUNTS = 16`, `SOAK_SCENARIO_COUNT = 6`, `SOAK_FS_COUNT = 4`, `MAX_SOAK_STEPS = 128`, `MAX_LINK_FLAPS = 8`, `FULL_PASS_BPS = 10000`, `MAX_BURST_SIZE = 5`, `MAX_RETRY_AFTER_SECS = 3600`, `LEDGER_FAULT_BIT`, `LEDGER_COUNT_MASK`, `CUTOVER_FAULT_BIT`, `MAX_ZFS_GEN = 1000000`, and `MAX_BOOT_SLOT = 255`.
3. **Fail-Closed Error & Supply-Chain Paths**: `nfs_rdma_link_flap` transitions to `Faulted` above `MAX_LINK_FLAPS = 8`; burst publishing caps concurrency at `5` crates and clamps HTTP 429 `Retry-After` to `[0, 3600] s`; cutover fault bit (`bit 0`) and burst-ledger fault bit (`bit 63`) are absorbing and never alias payload lanes.
4. **Honest Gate & Artifact Hygiene**: Zero emulated or policy results close any bare-metal `DAB-638` gate. This report contains zero secrets, zero drive serials, zero home-directory paths, zero AI attribution, and zero em/en dashes.
