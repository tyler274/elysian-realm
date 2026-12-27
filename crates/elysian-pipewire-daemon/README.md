# elysian-pipewire-daemon

Clean-room, pure-Rust, `#![cfg_attr(not(any(test, loom)), no_std)]` (`+ alloc`),
`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` PipeWire/WirePlumber
session-manager daemon contracts (`DAB-1841`, Milestone M42.1). Built on
`elysian-rt-audio`, `elysian-pipewire-proto`, and `elysian-pipewire-graph`
with zero LGPL/GPL code and zero external runtime or C dependencies.

## Modules

- `video_dmabuf`: Bounded DMA-BUF video format negotiation, XDG Desktop Portal
  ScreenCast request validation, and consent-gated V4L2 camera node policy.
- `midi_bt`: MIDI 2.0 Universal MIDI Packet (UMP) framing/routing and Bluetooth
  A2DP/LE-Audio profile validation contracts.
- `session`: WirePlumber-style session manager wiring graph compilation,
  `32..=64` sample low-latency quantum scheduling, and lock-free absorbing
  `AtomicDaemonLatch` (`#[cfg(all(test, loom))]`).

## Hardware Status

No physical Bluetooth A2DP/LE-Audio radio or analog audio interface is
attached to CI; live hardware streaming remains `[hardware-blocked: DAB-638]`.
