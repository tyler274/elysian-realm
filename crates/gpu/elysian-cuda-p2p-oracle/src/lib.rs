//! Pure-safe `#![no_std]` oracle crate for Wave 27 Track `27D` (`DAB-548` / `DAB-549`).
//!
//! Provides four zero-dependency, deterministic verification surfaces with zero
//! `unsafe` code and zero `kani::assume` calls:
//! - [`cuda_conformance`]: CUDA SDK launch bounds, device memory conservation,
//!   and stream/event ordering model for RTX 5090 (`sm_120`) and Ada (`sm_89`).
//! - [`p2p_dmabuf`]: `io_uring` `IORING_RSRC_UPDATE_EXTENDED` /
//!   `IO_REGBUF_TYPE_DMABUF` zero-copy NVMe<->GPU P2P descriptor, alignment,
//!   and bounce-buffer prohibition model.
//! - [`diff_oracle`]: differential Linux 7.4 vs Elysia integer-arithmetic
//!   latency/throughput histogram and regression verdict oracle.
//! - [`tts_audio`]: strict RIFF/WAVE PCM-16LE parser, Qwen3-TTS audio cue
//!   signal validator, and deterministic Qwen4 prompt->cue metadata check.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cuda_conformance;
pub mod diff_oracle;
pub mod p2p_dmabuf;
pub mod tts_audio;

#[cfg(kani)]
mod kani_proofs;
