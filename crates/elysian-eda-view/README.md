# elysian-eda-view

Clean-room `MIT OR Apache-2.0`, `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]`
waveform, die/floorplan, and ILA viewport render IR crate for Elysian FPGA
Studio (`DAB-1448`, `[M27.4]`).

## Capabilities

- **Zero-copy borrowed waveform cursor (`waveform`)**: Safe borrowed-slice
  `WaveformSlice<'a>` accessor capped at `MAX_WAVEFORM_BYTES = 16 MiB`,
  overflow-checked pan/zoom math, exact pixel mapping bounded to `width_px`,
  and a `120 fps` frame budget (`FRAME_BUDGET_120FPS_NS = 8_333_333`).
- **Die, floorplan, and ILA render IR (`floorplan`)**: Overflow-safe rectangle
  intersection culling and bounded render command batches
  (`MAX_RENDER_COMMANDS = 4096`).
- **Monotonic surface latch (`latch`)**: Single-word `AtomicViewportLatch`
  with absorbing `LostSurface` and `Faulted` states.

## Hardware status

Live Vulkan/Wayland swapchain presentation and OS `mmap` backing are honestly
marked `[hardware-blocked]` (`SurfaceBackendStatus::HardwareBlocked`) while
keeping viewport math, culling, and render-batch generation fully deterministic
in pure-safe `no_std` Rust.

## License

Dual-licensed under `MIT OR Apache-2.0`. Zero GPL Surfer code is copied.
