# elysian-ai-copilot

Pure-safe offline AI LiveUSB co-pilot core for Elysian Realm (`DAB-721`).

Part of the **Elysian Systems Stack**: [PhiLia093](https://github.com/tyler274/PhiLia093) | [Elysia](https://github.com/tyler274/Elysia) | [ElyLD](https://github.com/tyler274/ElyLD) | [ElyMalloc](https://github.com/tyler274/ElyMalloc) | [elysian-realm](https://github.com/tyler274/elysian-realm).

## Modules

- `inference`: Qwen4 local inference backend abstraction (portable CPU and `elysian-cuda-vk` Vulkan).
- `tts`: Qwen3-TTS local speech synthesis adapter and PipeWire streaming PCM sink interface.
- `accessibility`: Wayland Layer-Shell and AT-SPI2 accessibility bridge with bounded event ring and keyboard-first command palette filtering.
- `policy`: fail-closed local tool-execution policy and confirmation-gate state machine guarding `mcp-nixos` (read-only), `elysian-rebuild` (mutating), and `elysian-zfs-rollback` (destructive).

## Usage

```sh
cargo test --locked --target x86_64-unknown-linux-gnu -p elysian-ai-copilot
```

## Safety and Verification

- `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, zero external crate dependencies.
- Mutating and destructive tools cannot execute without explicit review, matching request ID, matching plan digest, and matching confirmation phrase.
- Verified with host tests, Miri Tree Borrows, and Kani/CBMC proofs (`kani_proofs` under `#[cfg(kani)]`).

## Links and License

- Repository: https://github.com/tyler274/elysian-realm
- Documentation: `docs/book/src/ch18-ai-copilot.md`
- License: MIT OR Apache-2.0.
