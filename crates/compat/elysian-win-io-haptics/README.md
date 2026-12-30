# elysian-win-io-haptics

Clean-room `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` crate providing safe capability negotiation, bounds validation, and fallback policy for Windows/GDK I/O, audio haptics, controller input, and desktop pointer/portal surfaces on Elysia (`DAB-1719`).

## Modules

- `directstorage`: `elysia-dmabuf-nvme` NVMe-to-VRAM P2P routing with automatic `io_uring` fallback, 4 KiB-aligned read/batch validation, PCI NVMe host-storage denylist (`144d:a80a`, `144d:a80c`), and `elysia-zfs` case-insensitive prefix validation (blocking `rpool`, `/boot`, `/dev`, and traversal segments).
- `audio_haptics`: WASAPI to `elysian-libpipewire-abi` sub-2ms RT quantum validation (`48/96/192 kHz`), 4-channel DualSense voice-coil/haptic routing checks, and finite/clamped sample sanitization.
- `hid_input`: GameInput/XInput/DualSense bounded `hidraw` report validation (`64` bytes USB, `78` bytes Bluetooth), adaptive trigger mode/position/force policy, rumble duty clamping, and strictly monotonic sequence checks.
- `wayland_portal`: Wayland relative pointer-lock preconditions and XDG Portal file-picker user-gesture, filter-count, and safe-label checks.
- `latch`: lock-free absorbing `AtomicIoHapticsLatch` (`#[cfg(all(test, loom))]`-aware).

Zero GPL-3.0, LGPL, proprietary vendor blobs, C sources, or runtime dependencies are included.

## Hardware Gates

Bare-metal DualSense USB/Bluetooth haptics, live NVMe-to-VRAM P2P DirectStorage DMA, and physical desktop portal/audio round-trip latency remain tagged `[hardware-blocked]` (`DAB-638`).
