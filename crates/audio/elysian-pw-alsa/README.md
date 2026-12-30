# elysian-pw-alsa

Clean-room `#![no_std]` (`alloc`), `#![forbid(unsafe_code)]` Rust core for ALSA
PipeWire PCM (`libasound_module_pcm_pipewire`) and CTL
(`libasound_module_ctl_pipewire`) plugin modules (`DAB-1695`, Milestone M38.2).

## Scope

- `pcm`: validates hw params through `elysian_rt_audio::validate_alsa_mmap_desc`, drives the ALSA PCM state machine (`Open`, `Setup`, `Prepared`, `Running`, `Xrun`, `Draining`, `Paused`, `Closed`), enforces bounded ring pointer arithmetic, and tracks state/xrun via lock-free `AtomicAlsaLatch`.
- `ctl`: bounded pure-safe mixer control element table (`ALSA_MAX_CTL_ELEMS = 64`) for volume and mute state.

## License

Dual-licensed under `MIT OR Apache-2.0`. Zero GPL/LGPL source code is included.
