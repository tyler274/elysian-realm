# elysian-audio-session

Clean-room `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` WirePlumber-class audio session manager (`DAB-1687`).

Provides bounded hot-plug endpoint routing (USB DAC, HDMI, HDA), profile switching, stream ducking/corking (`0..=10000` bps gain attenuation), low-latency DAW/Voicebox quantum pinning, and an absorbing Loom-verified `AtomicSessionLatch`. Zero external or C dependencies.
