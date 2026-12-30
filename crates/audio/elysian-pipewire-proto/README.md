# elysian-pipewire-proto

Clean-room `#![no_std]` + `alloc` PipeWire `protocol-native` framing, bounded recursive SPA-Pod serializer/deserializer, `SCM_RIGHTS` FD-slot accounting, proxy ID table, and lock-free absorbing `AtomicProtoLatch`.

## Modules

- `header`: 16-byte `protocol-native` message header codec (`MAX_MSG_BYTES = 1 MiB`, `MAX_FDS_PER_MSG = 16`) and `FdSlotTable` accounting for `memfd`/`dmabuf`/`eventfd` descriptors.
- `pod`: bounded 8-byte-aligned SPA-Pod serializer and deserializer (`MAX_POD_DEPTH = 16`, zero panics on malformed/truncated input).
- `proxy`: Core/Registry/Node/Port/Link/Client/Metadata proxy ID table (`MAX_PROXIES = 256`) and lock-free single-word absorbing `AtomicProtoLatch`.

## Safety and Verification

- `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]` with zero external runtime or C/C++ dependencies.
- Formal proofs live in `formal/verus/w96b_pipewire_proto.rs` (`formal/proof-manifest.d/w96b-pipewire-proto.toml`), `src/kani_proofs.rs`, and `src/loom_tests.rs`.
- Live audio daemon socket integration against PipeWire/JACK clients is deferred to downstream compositor/audio tracks.
