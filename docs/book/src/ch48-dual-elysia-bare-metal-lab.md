# Chapter 48. Dual-Elysia Bare-Metal Lab and `DAB-638` Reconciliation (`M34`)

Milestone `M34` exercises the full three-layer virtualization stack
(`L0 Host -> L1 Elysia -> L2 Elysia`) inside a bounded lab while enforcing
strict separation from protected host storage (`144d:a80a`, `144d:a80c`,
`rpool`, and `/boot`). Combined with the Zen 5 nested-SVM measurements from
Chapter 46, `M34` distinguishes software invariants already proven in
virtualization from physical silicon checks that must remain deferred to
dedicated bare-metal windows.

## 48.1 `PhiLia093 -> Elysia` L1 Root Boot Chain (`93A`)

Track `93A` (`DAB-1631`, `crates/elysian-l1-selfhost/`) validates the
`OVMF+swtpm -> PhiLia093 -> Elysia` handoff chain (`tests/m34-l1-elysia-root-smoke.json`):

- Total QEMU wall-clock runtime: `6.0541 s` (`qemu_rc = 0`, `timed_out = false`,
  `76` serial lines / `8,281` bytes).
- Verified `PhiLia093` handoff table (`guid = a393b963-0957-4bc2-a214-a0fd4489ebad`,
  `crc32 = 0x13422173`, `philia = true` registered in platform telemetry).
- CPU security features active: `SMEP=on`, `SMAP=on`, `UMIP=on`,
  `FSGSBASE=on`, `np=true`, `nrips=true`.
- SMP `2/2` online at `83 ms`; `ElyMalloc` stress passed (`112` allocs, `56`
  cross-CPU remote frees); `ring3-smoke` passed (`write`, `getpid`,
  `arch_prctl(FSBASE)`, `mmap+CoW fork+wait4`, `EFAULT`, `SIGUSR1+rt_sigreturn`);
  clean exit (`ELYSIA_EXIT=0`).
- Pack-and-latch invariants for the L1 self-host state word are modeled via
  `LATCH_CONTROL_MASK = 0xF800_0000_0000_0000` and
  `LATCH_EPOCH_MASK = 0x07FF_FFFF_FFFF_FFFF`.

## 48.2 Dual-Hop VFIO Policy and Nested AMD-Vi vIOMMU (`93C`)

Track `93C` (`DAB-1633`, `crates/elysian-multihop-vfio/`) enforces identical
safety boundaries on both `L0ToL1` and `L1ToL2` hops:

- **Unconditional denylist**: Samsung host NVMe controllers (`144d:a80a`,
  `144d:a80c`), `rpool`, and `/boot` are denied across both hops even with
  explicit opt-in.
- **Explicit opt-in allowlist**: `10de:2684` (RTX 4090), `10de:22ba` (HDMI
  audio), `1002:13c0` (AMD Raphael iGPU), and `0bda:9210` (RTL9210 bridge).
  USB controllers always require explicit opt-in.
- **Ordered revocation**: `quiesce_l2_dma -> invalidate_l2_iotlb ->
  quiesce_l1_dma -> invalidate_l1_iotlb -> reclaim_mapping`, tracked by
  `LATCH_REVOKE_ALL_MASK = 0x3C` with absorbing `LATCH_FAULTED = 1 << 63` and
  FLR-gated host restore (`host_restore_requires_flr = true`).
- **Bounds**: `IOVA_PAGE_SIZE = 4096`, `VIOMMU_MAX_MAPPINGS = 64`,
  `MMIO_POISON_32 = 0xFFFF_FFFF`, `MMIO_POISON_64 = 0xFFFF_FFFF_FFFF_FFFF`.

## 48.3 Degraded-Hardware Chaos and Purple-Team Audit (`93D`, `93E`)

Track `93D` (`DAB-1634`, `tests/m34-degraded-hw-chaos.json`) executes `6/6`
virtual-model fault scenarios with `l1_reboot_or_reset_invoked = false` and
`host_rpool_or_boot_touched = false`:

1. `blkdebug_torn_writes`: committed tx `10` recovered, torn tx `11` dropped.
2. `mmio_poison_0xffffffff`: poison detected, `0` writes accepted afterward.
3. `surprise_hot_unplug_mid_dma`: `3` devices revoked, `0` dangling mappings.
4. `cpu_hot_remove`: vCPU `2` removed, `3` tasks migrated, `0` stranded.
5. `irq_storm`: `50,000` IRQs coalesced to budget `256`, livelock prevented.
6. `corrupt_superblock_and_bitstream`: both rejected fail-closed.

Track `93E` (`DAB-1635`, `docs/security/m34-dual-elysia-multihop-audit.md`)
independently audited `93A`, `93C`, and `93D`, closing the `93D` path
canonicalization finding (`aea56999`) and tracking five non-blocking
defense-in-depth items (`M34-1`..`M34-5`).

## 48.4 Reconciling `DAB-638` Bare-Metal Silicon Gates

The full scorecard in
[`docs/benchmarks/m34-l0-l1-l2-readiness-scorecard.md`](../../benchmarks/m34-l0-l1-l2-readiness-scorecard.md)
partitions the remaining gates honestly:

- **Lab-validated (`NestedLabValidated`)**: nested-SVM exit/boot (`297 ms` L2,
  `6.0541 s` L1 Elysia root), `PhiLia093` handoff, `ring3-smoke`, multi-FS
  crash replay, surprise unplug + MMIO poison, and IRQ-storm coalescing.
- **Environment-blocked (`EnvBlocked`)**: live QMP dual-Elysia fault injection
  inside a persistent booted `L1 -> L2` guest.
- **Bare-metal silicon (`[hardware-blocked: DAB-638]`)**: physical 2-hop
  passthrough of RTX 4090, AMD Raphael iGPU, RTL9210, and USB controllers, plus
  real Zen 5 PMU/IBS, Wi-Fi/Bluetooth radios, and cold power-loss capacitor
  validation.

## 48.5 Formal Invariants

Standalone Verus model `formal/verus/m34_readiness_scorecard_invariants.rs`
(bound via `formal/proof-manifest.d/w93f-m34-perf.toml`, `unbound = 0`)
proves:

- Host-storage PCI IDs (`144d:a80a`, `144d:a80c`) are never allowlisted and are
  always denied regardless of opt-in.
- `LATCH_FAULTED` is absorbing across bitwise updates, and
  `LATCH_REVOKE_ALL_MASK` is strictly required before host restore.
- `L1` self-host latch control and epoch masks are disjoint and cover all 64
  bits without overlap.
- `VIOMMU_MAX_MAPPINGS` and `IOVA_PAGE_SIZE` preserve page alignment and
  bounded mapping capacity.
