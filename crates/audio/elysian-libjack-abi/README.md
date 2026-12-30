# elysian-libjack-abi

Clean-room `libjack.so.0` C-ABI facade (`cdylib` + `rlib`) wrapping `elysian-jack-shim` with integer handle IDs, null checks, `catch_unwind` isolation, and zero `unsafe { ... }` blocks.

## Modules

- `core`: safe runtime wrapper over `elysian_jack_shim::JackGraph`, port flags, MIDI cycle buffer accounting, transport state transitions, and lock-free single-word absorbing `AtomicJackAbiLatch`.
- `ffi`: isolated `extern "C"` exports (`jack_client_open`, `jack_client_close`, `jack_port_register`, `jack_port_name`, `jack_port_flags`, `jack_connect`, `jack_disconnect`, `jack_set_process_callback`, `jack_activate`, `jack_deactivate`, `jack_midi_get_event_count`, `jack_midi_clear_buffer`, `jack_transport_start`, `jack_transport_stop`, `jack_transport_query`). Uses `#[allow(unsafe_code)]` solely for `#[unsafe(no_mangle)]` with zero `unsafe { ... }` blocks.

## Safety and Verification

- Zero external runtime or C/C++ dependencies; `MIT OR Apache-2.0`.
- Formal proofs live in `formal/verus/w97c_libjack_cli.rs` (`formal/proof-manifest.d/w97c-libjack-cli.toml`), `src/kani_proofs.rs`, and `src/loom_tests.rs`.
- Live JACK client dynamic loading (`SONAME = libjack.so.0`) against DAW hosts is deferred to integration tracks.
