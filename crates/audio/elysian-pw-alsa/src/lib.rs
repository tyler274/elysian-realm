//! Clean-room ALSA PipeWire PCM and CTL module core (`DAB-1695`, Milestone M38.2).
//!
//! Matches [`elysian_rt_audio::AlsaPcmMmapDesc`] without `unsafe` code.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod ctl;
pub mod pcm;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use ctl::{
    ALSA_CTL_MAX_VOLUME, ALSA_CTL_MIN_VOLUME, ALSA_MAX_CTL_ELEMS, AlsaCtlElem, AlsaCtlTable,
};
pub use pcm::{
    ALSA_MAX_FRAMES_PER_CALL, ALSA_XRUN_BIT, AlsaPcmCore, AlsaPcmDirection, AlsaPcmState,
    AlsaPluginError, AtomicAlsaLatch,
};
