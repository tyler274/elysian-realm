# elysian-pipewire-graph

Clean-room, pure-Rust, `#![cfg_attr(not(any(test, loom)), no_std)]` (`+ alloc`),
`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` PipeWire audio processing
graph (`DAB-1686`, Milestone M37.3). Built on `elysian-rt-audio` and
`elysian-pipewire-proto` with zero external runtime or C dependencies.

## Modules

- `graph`: Cycle-rejecting Kahn topological DAG compiler (`MAX_GRAPH_NODES = 128`,
  `MAX_GRAPH_EDGES = 512`), HDA/UAC2/FPGA-DSP node descriptors, lock-free
  double-buffered snapshot swap, and per-node absorbing `AtomicNodeActivation`
  readiness latch (`#[cfg(all(test, loom))]`).
- `dll`: Bounded Q16.16 adaptive Delay-Locked Loop (DLL) clock-drift compensator
  clamped to `+/- 5%`.
- `dsp`: Zero-alloc `F32` / `S24` / `S32` mixer, S24 <-> F32 converters, and
  polyphase / windowed-sinc resampler contract (`44.1/48/96/192 kHz`).

## Hardware Status

No physical HDA, UAC2, or FPGA-DSP audio hardware is attached to CI; live DMA
graph execution remains `[hardware-blocked: DAB-638]`.
