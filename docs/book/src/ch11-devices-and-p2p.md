# Chapter 11. Device Architecture, NVMe & DMA-BUF P2P

Hardware drivers in Elysia separate protocol logic from register access so
PCIe configuration, NVMe command rings, USB xHCI, and audio/video pipelines
remain testable offline.

## Peer-to-Peer DMA Safety

- **Zero-Copy Storage & Accelerators:** Registered `dma-buf` objects bridge
  `io_uring` submission rings with NVMe controllers and GPU memory without
  bouncing buffers through kernel heap memory.
- **IOMMU Quarantine:** PCIe Access Control Services (ACS) and IOMMU domain
  isolation prevent unauthorized peer-to-peer DMA from escaping device or
  container boundaries.
