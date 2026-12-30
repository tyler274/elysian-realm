# elysian-rt-audio

Clean-room, pure-Rust, `#![cfg_attr(not(any(test, loom)), no_std)]` (`+ alloc`),
`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` real-time audio contracts
(`DAB-1676`, Milestone M36.3). Licensed `MIT OR Apache-2.0` with zero external
runtime or C dependencies.

## Modules

- `ring`: Wait-free SPSC audio sample ring buffer (`Acquire`/`Release` atomics,
  power-of-two capacity bounded by `MAX_RING_CAPACITY = 65_536`).
- `scheduler`: Sub-2ms (`MAX_QUANTUM_NS = 2_000_000`) quantum scheduler for
  48 kHz, 96 kHz, and 192 kHz with overflow-safe duration math and deadline checks.
- `shims`: Bounded PipeWire SPA-Pod header validator and ALSA PCM mmap ring
  descriptor validator.
- `latch`: Single-word lock-free `AtomicAudioLatch` tracking xruns with a
  permanent absorbing fault bit (`#[cfg(all(test, loom))]`).

## Hardware Status

No physical USB/PCIe audio DAC/interface is attached to CI; live hardware DMA
playback/capture and physical jitter measurements remain `[hardware-blocked: DAB-638]`.
