# Chapter 15. Graphics, Wayland Display & Open GPU Stack

Desktop and compute workloads in Elysia rely on Wayland compositors, clean
Direct Rendering Manager (DRM/KMS) buffer sharing, and explicit
synchronization fences. Rather than embedding sprawling vendor C drivers inside
the kernel TCB, Elysia decomposes DRM core and vendor protocol state machines
into pure-safe `#![forbid(unsafe_code)]` Rust crates.

## 15.1. DRM Core & Buffer Synchronization

The pure-safe `drm` core models the lifecycle primitives shared by every open
GPU driver:

| Module | Responsibility |
| --- | --- |
| `gem.rs` | GEM buffer-object handles, reference accounting, and leak-free teardown |
| `gpuvm.rs` | Per-process GPU virtual-memory interval tracking and bounds validation |
| `exec.rs` | Wound-wait mutex ordering (`drm_exec`) preventing multi-buffer ABBA deadlocks |
| `syncobj.rs` | Timeline `drm_syncobj` explicit fences bridging CPU, display, and GPU queues |
| `sched.rs` | Bounded job-queue submission and dependency resolution |
| `dma_buf.rs` | PRIME `dma-buf` import/export state transitions matching [Chapter 11](ch11-devices-and-p2p.md) |
| `kani_proofs.rs`, `loom_tests.rs` | Bounded model checking and concurrency schedule verification |

Every handle lookup, VM-bind range, and fence sequence comparison executes
outside `unsafe` with checked arithmetic, exercised offline under Kani
bounded model checking {{cite:kroening2014cbmc}} and Miri Tree Borrows
{{cite:villani2025treeborrows}}.

## 15.2. Multi-Vendor Open Driver Architecture

Building atop the shared `drm` core, vendor-specific pure-safe crates separate
hardware register programming from command-ring and display state machines:

- **`drm-amd`:** Models AMD Radeon 610M (`GC 10.3.6` / `DCN 3.1.5` /
  `VCN 3.1.2` / `SDMA 5.2.6`), `DRM_AMDGPU_*` / `AMDGPU_HW_IP_*`, atomic
  BO alloc/map rollback, interrupt-handler ring (`AmdIhRing`), and
  `DcnScanoutState`.
- **`drm-intel`:** Models `DRM_XE_*`, `XeEngineClass`, `XeVmBindOp`,
  `XePte` (`GGTT`/`PPGTT`), `GucSubmissionRing` with invalid-job rollback, and
  64-byte stride-aligned `IntelDisplayPipe`.
- **`drm-msm`:** Models `DRM_MSM_*` / `MSM_PARAM_*`, `GmuHfiQueue`, and
  `DpuDisplayPipeline`.

## 15.3. Wayland Display & Headless Assurance

Above DRM/KMS, Wayland compositors isolate client surfaces and input routing
without granting clients global screen-capture or key-injection rights.
Automated headless browser and desktop oracles exercise rendering correctness,
sandbox isolation, and `zswap` memory-reclaim pressure under strict security
profiles. On the mobile reference laptop,
`nix/packages/thinkpad-p16-oracle/` (`tyler274/elysian-realm#55`,
`docs/runbooks/thinkpad-p16-gen2-bringup.md`) provides a strictly read-only
Stage 4B bring-up oracle for ThinkPad P16 Gen 2 (`21FA002TUS`), probing
`i7-13700HX` hybrid topology, Intel UHD + NVIDIA RTX 2000 Ada Laptop GPUs
(PRIME offload/sync, GSP-RM, CUDA readiness notes), dual NVMe, Wi-Fi 6E AX211,
Thunderbolt 4/USB4, S0ix (`s2idle`), and `2560x1600` 165Hz HiDPI scaling with
honest `skipped:<reason>` verdicts when hardware is absent.

Real-display scanout timing, VRR, and hardware video decode/encode soak tests
on bare-metal Cyrene Radeon 610M silicon remain pending hardware bring-up;
the standalone CUDA/`dma-buf` P2P differential-oracle crate is merged in
`tyler274/elysian-realm#60` (`DAB-548`, `crates/elysian-cuda-p2p-oracle/`,
bare-metal throughput still unmeasured).
