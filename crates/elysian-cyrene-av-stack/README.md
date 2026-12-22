# elysian-cyrene-av-stack

Standalone `#![no_std]`, `#![forbid(unsafe_code)]` crate modeling the Cyrene
audio/video subsystem (`DAB-228`):

- **UAC2 (`src/uac2.rs`)**: Focusrite Scarlett 4i4 Gen 4 (`1235:8219`) and
  Realtek ALC408x (`0bda:4082`) clock-domain validation and lock-free SPSC
  isochronous frame ring.
- **PCIe HDA (`src/hda.rs`)**: CORB/RIRB verb-command and response ring state
  machine with wrap-safe `WP`/`RP` indices and DMA size validation.
- **UVC (`src/uvc.rs`)**: zero-copy UVC payload header validator and
  bounded-DMA frame accumulator.
- **`v4l2loopback` (`src/v4l2loopback.rs`)**: zero-leak atomic slot-ownership
  producer/consumer frame queue (`Free -> Writing -> Ready -> Reading -> Free`).

Physical USB/Scarlett passthrough remains `[hardware-blocked]` under `DAB-638`.

## Verification

Unbounded SMT proofs live at `verus/cyrene_av_stack_invariants.rs`.

## License

Dual-licensed under `MIT OR Apache-2.0`.
