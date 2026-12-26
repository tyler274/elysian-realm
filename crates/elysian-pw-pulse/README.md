# elysian-pw-pulse

Clean-room `#![no_std]` (`alloc`), `#![forbid(unsafe_code)]` Rust core for PulseAudio
native protocol compatibility (`DAB-1695`, Milestone M38.2).

## Scope

- `framing`: 20-byte big-endian PulseAudio native packet descriptor codec with strict length bounds.
- `tagstruct`: bounded tagstruct reader/writer (`STRING`, `STRING_NULL`, `U32`, `BOOLEAN`, `PROPLIST`).
- `protocol`: command dispatcher and bounded stream/sink/source tables for `pactl`, KDE `plasma-pa`, Chromium, Steam, Proton, and Wine clients.
- `latch`: lock-free absorbing `AtomicPulseLatch` tracking monotonic epoch and sticky fault state.

## License

Dual-licensed under `MIT OR Apache-2.0`. Zero GPL/LGPL source code is included.
