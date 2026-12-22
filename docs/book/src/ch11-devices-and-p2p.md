# Chapter 11. Device Architecture, NVMe & DMA-BUF P2P

Hardware drivers are historically the single largest source of memory-safety
defects in monolithic kernels. Elysia eliminates most of that risk by splitting
every driver subsystem into two parts: a `#![no_std]` `#![forbid(unsafe_code)]`
**protocol and state-machine crate** that runs directly on developer hosts, and
a thin **platform adapter** built on `elysia-ostd`'s typed DMA, MMIO, and
register wrappers following the framekernel model {{cite:chen2025asterinas}}
(introduced in [Chapter 2](ch02-kernel-organization.md)).

## 11.1. Driver Crate Ecosystem

| Subsystem | Pure-Safe Crates (`#![forbid(unsafe_code)]`) | Key Protocol Scope |
| --- | --- | --- |
| Storage & Partitioning | `nvme-core` (`gpt`, `hmb`), `nvme`, `dm-crypt`, `partition` | Protective MBR/GPT CRC32 parsing, NVMe Host Memory Buffer (`FID = 0x0D`), submission/completion rings |
| Bus & Isolation | `pci`, `iommu` (`amd_vi`) | PCIe ECAM configuration, ACS capability checks, AMD-Vi IOMMU tables/rings/domain state machines |
| Peripherals & Console | `usb`, `input`, `tty`, `wireless`, `rtl8126` | xHCI/HID/uinput framing, terminal discipline, NIC ring logic |
| Accelerators & Media | `rdma`, `media`, `linuxkpi` | RDMA `uverbs`/`rdma_cm` binary ioctls, ALSA/V4L2 codecs, compatibility shims |

Because `iommu::amd_vi` isolates MMIO, coherent DMA allocation, and PCI
configuration reads behind the `IommuPlatform` trait, the entire controller
command ring and domain-table state machine runs under host unit tests and Miri
Tree Borrows {{cite:villani2025treeborrows}} with zero hardware attached.

## 11.2. NVMe Parsing & Host Memory Buffer Discipline

`nvme-core` isolates two high-exposure untrusted-input boundaries:

- **Protective MBR & GPT (`gpt`):** Strictly validates `0xEE` protective MBR
  records, header/array CRC32 checksums, backup-header failover, and
  overflow-free partition LBA bounds before exposing block slices to VFS or
  `elysia-zfs`.
- **Host Memory Buffer (`hmb`):** Decodes Identify Controller HMB capabilities,
  negotiates bounded sizes, encodes descriptor lists, and builds Admin Set
  Features (`FID = 0x0D`) commands with checked arithmetic.

## 11.3. Zero-Copy DMA-BUF Peer-to-Peer Pipelines

Copying bulk frames through kernel heap memory wastes bandwidth and exposes
data inside shared arenas. Elysia coordinates direct peer-to-peer transfers
between `io_uring`, NVMe controllers, and GPUs via registered **`dma-buf`**
objects:

```text
io_uring SQE  --->  dma-buf lease / pin state machine  --->  NVMe / GPU ring
                           |
                           v
                  IOMMU domain + PCIe ACS
              (device-scoped address translation)
```

Every transfer tracks buffer ownership linearly—unmapped, pinned, in-flight,
fenced, or revoked—so a buffer cannot be freed, re-aliased, or torn down while
a device holds an active DMA reference. Detailed fence and synchronization
semantics appear in companion paper **P7** (`docs/papers/p7-dmabuf-p2p/`).

## 11.4. IOMMU & ACS Quarantine

Hardware peer-to-peer DMA bypasses CPU page tables unless constrained by bus
isolation. Elysia enforces:

- **Per-device/per-tenant IOMMU domains:** Translations map only the exact
  backing frames leased to an authorized driver or container.
- **PCIe Access Control Services (ACS):** Validates upstream forwarding and
  redirect controls before permitting peer-to-peer routing so compromised
  endpoints cannot impersonate sibling devices or read host secrets.

Bare-metal NVMe switch topologies, physical ACS routing, and live Zen 5 GPU/NVMe
P2P throughput measurements remain pending physical Cyrene hardware bring-up.
A companion standalone CUDA/`dma-buf` P2P differential-oracle crate and
Qwen3-TTS WAV harness are merged in `tyler274/elysian-realm#60` (`DAB-548`,
`crates/elysian-cuda-p2p-oracle/`, `nix/packages/cuda-p2p-oracle/`); Wave 32C
(`elysian-realm#67`, `84f6a033`) aligned the oracle constants with upstream
Linux `v7.4` `io_uring.h` (`IORING_RSRC_UPDATE_EXTENDED = 1 << 1`,
`IO_REGBUF_TYPE_DMABUF = 2`, 80-byte `IoUringRegbufDesc`), and Wave 31B
(`Elysia#32`, `c647b029`) wired `io_uring` `dma-buf <-> nvme-pci` dispatch.

## 11.5. Hardware Validation Tiering & Opt-In USB Passthrough

To separate proven logic from unverified silicon, driver evidence is grouped
into three explicit tiers:

| Tier | Environment | Current Coverage |
| --- | --- | --- |
| Tier A | Pure-safe host unit, Miri, Loom, Kani | Protocol/state machines (`nvme-core`, `pci`, `iommu::amd_vi`, `rtl8126`, `dmabuf-nvme`) |
| Tier B | Live CI, KVM, Firecracker, Mesa Lavapipe | Virtual NVMe/ZFS mirror, xHCI/HID, HDA audio, `virtio-gpu`, `elysian-cuda-vk` PTX kernels |
| Tier C | Bare-metal silicon (pending) | Zero bare-metal Elysia kernel boots yet; `rtl8126` not yet BAR-wired; `GB202`/Blackwell not yet run on real GPU |

For staged hardware bring-up inside local KVM guests (`34C`, `DAB-712`), USB
passthrough is strictly opt-in and fail-closed via repeatable `--usb-pass
VID:PID` selectors (for example, Focusrite Scarlett 4i4 USB audio
`1235:821a`), refusing storage/hub/HID classes by default and recording zero
personal bus paths or device serials in repository artifacts.
