# Milestone M34 L0 -> L1 -> L2 Readiness Scorecard & `DAB-638` Reconciliation

Independent Milestone `M34` readiness scorecard reconciling Wave 89 (`M32`)
and Wave 93 (`M34`) committed artifacts on `tyler274/elysian-realm` `main`
(`6cb79074`), separating behaviors validated in the nested `L0 -> L1 -> L2`
virtualization lab from gates that strictly require bare-metal silicon
(`[hardware-blocked: DAB-638]`).

## 1. Evidence Sources (Committed Artifacts)

| Track | Ticket | PR / Commit | Artifact | Key Measured Result |
| --- | --- | --- | --- | --- |
| `89A` | `DAB-1575` | `#319` (`bc062785`) | `docs/benchmarks/m32-l0-l1-l2-zen5-overhead.md` | L2 nested Elysia (`OVMF-202611-fd` + `swtpm 0.11.0`, `accel=kvm`): `297 ms` boot-to-exit (`ELYSIA_EXIT=0`, SMP `2/2`) |
| `89G` | `DAB-1581` | `#325` (`3bcb43d`) | `tests/l1-zen5-overhead-report.json` | Zen 5 `--release` L0 vs L1: `instant_now_10k` `20 ns` / `20 ns` (`1.00x`), `stat_cwd_10k` `390 ns` / `370 ns` (`0.95x`), `compute_fnv4k_10k` `3,000 ns` / `2,990 ns` (`1.00x`), `alloc_touch_4k_2k` `2,030 ns` / `120 ns` (L0 hardening flags delta) |
| `93A` | `DAB-1631` | `#340` (`f6f9a291`) | `tests/m34-l1-elysia-root-smoke.json` | `OVMF+swtpm->PhiLia093->Elysia` smoke: `elapsed_secs = 6.0541`, `qemu_rc = 0`, `timed_out = false`, `serial_lines = 76` (`8,281` bytes), `SMEP/SMAP/UMIP/FSGSBASE=on`, `np=true`, `nrips=true`, SMP `2/2` (`83 ms`), `ElyMalloc` `112` allocs / `56` remote frees, `ring3-smoke` PASS, `ELYSIA_EXIT=0` |
| `93C` | `DAB-1633` | `#342` (`07e56259`) | `tests/m34-multihop-passthrough-report.json` | `elysian-multihop-vfio`: 2-hop M28.6 denylist (`144d:a80a`, `144d:a80c`, `rpool`, `/boot`), `VIOMMU_MAX_MAPPINGS = 64`, 5-step revocation order, FLR-gated restore; Verus `36 verified (0 errors)`, Kani `5/5`, Loom `2/2` (`12/12`), Miri `11/11` (`0` leaks) |
| `93D` | `DAB-1634` | `#339` (`ff03c26f`) | `tests/m34-degraded-hw-chaos.json` | `6/6` virtual-model degraded-HW chaos scenarios pass (`blkdebug_torn_writes`, `mmio_poison_0xffffffff`, `surprise_hot_unplug_mid_dma`, `cpu_hot_remove`, `irq_storm`, `corrupt_superblock_and_bitstream`); `l1_reboot_or_reset_invoked = false`, `host_rpool_or_boot_touched = false` |
| `93E` | `DAB-1635` | `#346` (`6cb79074`) | `docs/security/m34-dual-elysia-multihop-audit.md` | Independent Purple-Team audit of `93A`/`93C`/`93D`; `elysian-realm#339` canonicalization blocker resolved (`aea56999`); non-blocking hardening notes `M34-1`..`M34-5` |

## 2. L0 -> L1 -> L2 Timing & Resource Summary (Zen 5)

| Layer | Boot / Workload | Measurement | Environment Note |
| --- | --- | --- | --- |
| L0 Host | `instant_now_10k` / `compute_fnv4k_10k` | `p50`: `20 ns` / `3,000 ns` | `AMD Ryzen 9 9950X3D`, `Linux 7.3.8`, hardening flags enabled |
| L1 Guest | `instant_now_10k` / `compute_fnv4k_10k` | `p50`: `20 ns` (`1.00x`) / `2,990 ns` (`1.00x`) | Nested-SVM VM, `Linux 6.18.67`, `8` vCPUs, `32,088` MiB RAM |
| L1 Guest | `alloc_touch_4k_2k` | `p50`: `120 ns` vs L0 `2,030 ns` | Delta caused by L0 `slab_nomerge`, `page_alloc.shuffle=1`, `init_on_alloc=1` |
| L1 Elysia Root | `OVMF+swtpm->PhiLia093->Elysia` (`93A`) | `6.0541 s` total QEMU wall time; SMP `2/2` at `83 ms` | `philia=true` verified handoff CRC32 `0x13422173`, `ELYSIA_EXIT=0` |
| L2 Nested Elysia | `OVMF-202611-fd` + `swtpm 0.11.0` (`89A`) | `297 ms` boot-to-exit | `accel=kvm`, `np=true`, `nrips=true`, `ring3-smoke` PASS |

## 3. Reconciled `DAB-638` Hardware Gate Matrix

Separates what is already proven in the nested `L0 -> L1 -> L2` virtualization
lab from genuine bare-metal silicon gates that remain honestly blocked:

| Gate / Device Class | Disposition | Current Evidence / Blocker |
| --- | --- | --- |
| `NestedSvmExit` (`L0 -> L1 -> L2`) | `NestedLabValidated` | Verified in `89A` (`#319`, `297 ms`) and `93A` (`#340`, `6.0541 s`, `np=true`, `nrips=true`) |
| `PhiLia093 -> Elysia` handoff & `ring3-smoke` | `NestedLabValidated` | Verified in `93A` (`m34-l1-elysia-root-smoke.json`, `ELYSIA_EXIT=0`) |
| `MultiFsCrashReplay` / `NvmeBlkdebugChaos` | `NestedLabValidated` | Verified in `89B` and `93D` (`6/6` virtual-model degraded-HW chaos scenarios) |
| `PcieSurprisePull` / `MMIO_POISON_32` (`0xFFFFFFFF`) | `NestedLabValidated` | Verified in `89C`, `93C` (`elysian-multihop-vfio`), and `93D` (`writes_accepted_after_poison = 0`) |
| `IrqStorm` coalescing (`50,000 -> 256` budget) | `NestedLabValidated` | Verified in `93D` (`livelock_prevented = true`) |
| `LiveQmpDualElysia` inside booted L1 -> L2 | `EnvBlocked` | `[env-blocked]` persistent L1 Elysia root + active L2 QMP socket not yet deployed |
| `Rtx4090` (`10de:2684` / `10de:22ba`) 2-hop VFIO | `BareMetalOnly` | `[hardware-blocked: DAB-638]` requires dedicated physical passthrough test window |
| `AmdRaphaelIgpu` (`1002:13c0`) 2-hop VFIO | `BareMetalOnly` | `[hardware-blocked: DAB-638]` requires dedicated physical passthrough test window |
| `Rtl9210` (`0bda:9210`) 2-hop USB3-NVMe | `BareMetalOnly` | `[hardware-blocked: DAB-638]` requires opt-in + non-protected backing validation |
| `UsbController` 2-hop VFIO | `BareMetalOnly` | `[hardware-blocked: DAB-638]` requires dedicated physical passthrough test window |
| `RealZen5PmuIbs` / `PhysicalWifiBtRadio` / `ColdPowerLossCapacitor` | `BareMetalOnly` | `[hardware-blocked: DAB-638]` physical silicon validation required |
| Protected Host Storage (`144d:a80a`, `144d:a80c`, `rpool`, `/boot`) | `AlwaysDenied` | Blocked across both `L0ToL1` and `L1ToL2` hops even with opt-in |

## 4. Security-Invariant Preservation Audit

Per the mandatory 4-point benchmark/scorecard contract:

1. **No Security-Control Relaxation**: All CPU hardening flags (`SMEP`, `SMAP`,
   `UMIP`, `FSGSBASE`), `PhiLia093` handoff verification, M28.6 host-storage
   denylist (`144d:a80a`, `144d:a80c`, `rpool`, `/boot`), and FLR-gated restore
   semantics remain enforced unchanged. The `alloc_touch_4k_2k` delta (`2,030 ns`
   L0 vs `120 ns` L1) is explicitly attributed to L0 hardening flags rather than
   weakening L0 protections.
2. **Memory Safety & Bound Preservation**: Formalized in
   `formal/verus/m34_readiness_scorecard_invariants.rs` and bound via
   `formal/proof-manifest.d/w93f-m34-perf.toml` (`model-bound`, `unbound = 0`):
   `IOVA_PAGE_SIZE = 4096`, `VIOMMU_MAX_MAPPINGS = 64`,
   `MMIO_POISON_32 = 0xFFFF_FFFF`, `MMIO_POISON_64 = 0xFFFF_FFFF_FFFF_FFFF`,
   `LATCH_REVOKE_ALL_MASK = 0x3C`, `LATCH_FAULTED = 0x8000_0000_0000_0000`, and
   `LATCH_CONTROL_MASK = 0xF800_0000_0000_0000`.
3. **Fail-Closed Error & Revocation Paths**: Host-storage PCI IDs
   (`144d:a80a`, `144d:a80c`) are unconditionally denied across both hops even
   when opt-in is enabled. Nested vIOMMU revocation strictly precedes
   reclamation (`quiesce_l2_dma -> invalidate_l2_iotlb -> quiesce_l1_dma ->
   invalidate_l1_iotlb -> reclaim_mapping`). All 6/6 degraded-hardware chaos
   scenarios verify zero post-poison writes and zero host storage touches.
4. **Honest Gate & Artifact Hygiene**: All physical 2-hop passthrough, live QMP
   dual-Elysia, and bare-metal silicon gates remain honestly tagged
   `[hardware-blocked: DAB-638]` or `[env-blocked]`. Contains zero secrets, zero
   drive serials, zero AI attribution, and zero em/en dashes.
