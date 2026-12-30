# `elysian-media-verify`

Pure-safe A/V ring buffer, DMA-BUF handle pool, PipeWire graph state machine, CC0 synthesizer, and formal leak-freedom proofs

## Metadata

- **Repository:** [`tyler274/elysian-realm`](https://github.com/tyler274/elysian-realm)
- **Path:** `crates/elysian-media-verify`
- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Properties:** `#![forbid(unsafe_code)]`, Kani harnesses, Library crate

## Modules

- `src/dmabuf.rs`
- `src/graph.rs`
- `src/kani_proofs.rs`
- `src/ring.rs`
- `src/synth.rs`

## Build & Test

```sh
cargo test -p elysian-media-verify
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
