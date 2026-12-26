# Chapter 24. Swap-on-ZFS, NVMe-GPU P2P DMA, and Protected Media Playback

> **Status:** `[In Progress]` (policy and media verification crates); physical NVMe-GPU P2P and HDCP remain `[hardware-blocked: DAB-638]`.

This chapter summarizes the architecture and assurance boundaries connecting
three systems tracks across Elysia and Elysian Realm: deadlock-free
Swap-on-ZFS (`DAB-754`, Wave `41M`), NVMe-to-GPU peer-to-peer DMA (`DAB-755`,
Wave `41N`), and hardware-accelerated web video with Widevine CDM and HDCP
(`DAB-756`, Wave `41O`).

## 24.1. Deadlock-Free Swap-on-ZFS (`DAB-754`, Wave `41M`)

Standard OpenZFS swapfiles and zvols can deadlock under extreme memory pressure
because servicing a swap page-out allocates ARC/DMU memory or waits on a TXG
commit that itself needs reclaimed pages. Elysia eliminates that inversion by
separating swap I/O onto a zero-allocation bypass plane:

- **Fixed-extent bypass (`swap_bypass.rs`):** maps `swap_offset` in `O(1)`
  directly to `(vdev_id, physical_lba, len)` with pre-allocated emergency
  `SwapMempool` I/O descriptors (`alloc_count == 0`, `txg_wait_count == 0`,
  `arc_alloc_count == 0`).
- **Pinned extent protection (`SwapPinnedGuard`):** rejects `zfs snapshot`,
  `zfs destroy`, `free_extent`, and CoW relocation while a swap extent is
  active.
- **Unified `zswap` / MGLRU coordinator (`swapfile.rs`):** pairs `PF_MEMALLOC`
  reserve buffers with deterministic `p50`/`p95`/`p99`/`p99.9` latency
  histograms.
- **Formal rank ordering (`SwapDeadlockFreedom.lean`):** proves strict
  acyclicity across `Reclaim (3) -> SwapBypass (2) -> SwapMempool (1) ->
  VdevDirectIo (0)`, disjoint from `{ArcLock, TxgSyncLock, HeapAlloc}`.

## 24.2. NVMe-to-GPU P2P DMA through `elysia-zfs` (`DAB-755`, Wave `41N`)

For large ML weights, textures, and Vulkan compute buffers, staging NVMe reads
through host system RAM doubles PCIe traffic and pollutes CPU caches. The P2P
data path (planned in `41N.1` once `41M.1` merges) exposes verified physical
NVMe extents directly to DMA-BUF/BAR-mapped GPU memory under explicit extent
pinning and IOMMU bounds checks, preserving ZFS checksumming and teardown
safety.

## 24.3. YouTube HW Decode, Widevine L3/L1, and HDCP (`DAB-756`, Wave `41O`)

### Kernel HDCP State Machine (`Elysia` Track `41O.1`)

- Exposes DRM/KMS `Content Protection` (`Undesired = 0`, `Desired = 1`,
  `Enabled = 2`) and `HDCP Content Type` (`Type0 = 0`, `Type1 = 1`).
- Handles HDMI DDC (`0x74`) and DisplayPort AUX DPCD (`0x68000` / `0x69000` +
  `CP_IRQ` + MST stream type), 40-bit `ReceiverID` SRM revocation checks, a
  strict `20 ms` LC RTT deadline, bounded repeater topology (`depth <= 4`,
  `device_count <= 31`), and automatic hotplug/`CP_IRQ` teardown.
- Proved in `HdcpStateMachine.lean` that HDCP `1.4` can never enter `Enabled`
  for `Type 1` content.

### Userspace Media, Widevine & CDM Sandboxing (`elysian-realm` Track `41O.2`)

- **`nix/modules/media-drm-hdcp.nix`** (opt-in, `enable = false` default):
  enables PipeWire A/V sync, Mesa VA-API/Vulkan Video, `nvidia-vaapi-driver`
  (`NVD_BACKEND=direct`), `ffmpeg-full`, GStreamer plugins, and HDCP connector
  diagnostics (`libdrm`, `libva-utils`, `vulkan-tools`). Browser Widevine CDM
  support is strictly gated on `nixpkgs.config.allowUnfree = true`; zero
  proprietary CDM blobs are committed in-tree.
- **`crates/elysian-media-drm/`** (`#![no_std]`, `#![forbid(unsafe_code)]`,
  zero deps): enforces honest EME/CDM negotiation (`ClearKey` + `Widevine`
  with strict `SwCdmL3` vs `HwTeeL1` distinction, never spoofing TEE or
  circumventing DRM), YouTube HW decode across H.264/H.265/VP9/AV1, Disney+
  `Type 1` 4K/HDR gating, and least-privilege CDM sandbox validation
  (read-only CDM dir, blocking `~/.ssh`, `/etc/shadow`, and `/var/lib/sbctl`).
- **`nix/packages/media-drm-hdcp-oracle/`**: probes host `ffmpeg`, `vainfo`,
  `vulkaninfo`, `/sys/class/drm/card*-*/status` + `content_protection`
  properties, and sandbox JSON invariants, reporting `[hardware-blocked]`
  honestly when sysfs or display sinks do not expose HDCP state.
