# elysian-multihop-vfio

Pure-safe `#![no_std]` (with `alloc`) model crate enforcing 2-hop
`L0 -> L1 Elysia -> L2 Elysia` VFIO/USB/PCIe passthrough safety policies,
nested AMD-Vi vIOMMU DMA-domain revocation invariants, the hard M28.6
host-storage denylist, and a fail-closed host-restore trap.

## Scope

- **Dual-hop M28.6 denylist (`denylist`)**: unconditionally blocks Samsung
  980 PRO (`144d:a80a`), Samsung 990 PRO (`144d:a80c`), `rpool`, and `/boot`
  at both `Hop::L0ToL1` and `Hop::L1ToL2`, even when explicit opt-in is set.
  Gates opt-in passthrough for RTX 4090 (`10de:2684` paired with HDMI audio
  `10de:22ba`), AMD Raphael iGPU (`1002:13c0`), RTL9210 USB3 bridge
  (`0bda:9210`), and validated non-zero/non-wildcard USB devices.
- **Nested AMD-Vi vIOMMU (`viommu`)**: enforces page-aligned, non-poisoned,
  overflow-checked IOVA mappings and strict L2-then-L1 DMA quiescence plus
  IOTLB invalidation before any mapping may be reclaimed or its IOVA reused.
- **Safe host-restore trap (`restore`)**: tracks host ownership across
  both hops and latches an absorbing `Faulted` state on MMIO poison
  (`0xFFFF_FFFF`), surprise removal, or incomplete revocation so the device
  is never blindly restored to the host.
- **Lock-free latch (`latch`)**: single-word atomic state latch (`core` and
  `loom` dual import) with an absorbing fault bit and strict four-way
  revocation precondition before restoration.

## Verification

- `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, zero external runtime
  dependencies, `MIT OR Apache-2.0`.
- Host unit tests, dual-arch `no_std` builds (`x86_64-unknown-none`,
  `aarch64-unknown-none-softfloat`), Verus standalone model
  (`formal/verus/w93c_multihop_vfio.rs`), Kani harnesses (`kani_proofs`),
  Loom DPOR tests (`loom_tests`), and Miri Tree Borrows checks.

## Limitations

This crate models policy, domain revocation, and restore-trap transitions in
host software. Live physical 2-hop passthrough of `10de:2684`, `1002:13c0`,
`0bda:9210`, and USB controllers through a real nested AMD-Vi vIOMMU remains
hardware-blocked pending dedicated physical passthrough test execution.
