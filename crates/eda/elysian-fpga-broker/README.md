# elysian-fpga-broker

Pure-safe `#![no_std]` (`+ alloc`) discrete FPGA dynamic accelerator core
broker for Elysian Realm (`DAB-1434`, Milestone M24.3).

## Scope

- Capability descriptors and checked LUT/BRAM/DSP resource-budget leasing for
  discrete PCIe, CXL FlexBus, and USB-JTAG FPGA endpoints.
- Strict IOMMU PR/DFX region binding, page-alignment, poison-address rejection,
  overlap checking, and mandatory DMA-quiesce + IOTLB-invalidation ordering.
- PR/DFX slot reservation, priority preemption, watchdog expiry reclamation,
  monotonic anti-rollback epoch enforcement, and fail-closed rollback.
- Lock-free single-word `AtomicBrokerSlotLatch` verified with Loom DPOR.
- Deterministic mock-fabric tests and honest `[hardware-blocked]` silicon gates.

## License

Dual-licensed under `MIT OR Apache-2.0`.
