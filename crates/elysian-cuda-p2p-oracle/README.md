# elysian-cuda-p2p-oracle

Pure-safe CUDA SDK conformance, `io_uring` `IORING_RSRC_UPDATE_EXTENDED` / `IO_REGBUF_TYPE_DMABUF` zero-copy NVMe-to-GPU P2P, differential Linux 7.4 latency/throughput, and Qwen4/Qwen3-TTS PCM16 WAV validation oracle.

Part of the **Elysian Systems Stack**: [PhiLia093](https://github.com/tyler274/PhiLia093) | [Elysia](https://github.com/tyler274/Elysia) | [ElyLD](https://github.com/tyler274/ElyLD) | [ElyMalloc](https://github.com/tyler274/ElyMalloc) | [elysian-realm](https://github.com/tyler274/elysian-realm).

> Note: This internal oracle crate currently sets `publish = false`.

## Capabilities

- `cuda_conformance`: `sm_120` / `sm_89` envelopes, checked launch bounds, allocation conservation, and monotonic stream state checks.
- `p2p_dmabuf`: page-aligned DMA-BUF range checks, PCIe BDF domain isolation, and `DMA_BUF_SYNC_{READ,WRITE}` validation aligned with Linux 7.4 `io_uring.h` / `dma-buf.h`.
- `diff_oracle`: pure-integer latency/throughput comparisons between Linux 7.4 and Elysia.
- `tts_audio`: strict 44-byte PCM-16LE RIFF/WAVE header and signal sanity validation.

## Safety and Verification

- `#![no_std]` and `#![forbid(unsafe_code)]` with zero external runtime dependencies.
- Verified with host unit tests, strict-provenance Miri Tree Borrows, and zero-`kani::assume` Kani/CBMC harnesses.

## Links and License

- Repository: https://github.com/tyler274/elysian-realm
- Companion harness: `nix/packages/cuda-p2p-oracle/`
- License: MIT OR Apache-2.0.
