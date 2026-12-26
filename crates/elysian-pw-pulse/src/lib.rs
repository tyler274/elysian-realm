//! Clean-room PulseAudio native protocol core (`DAB-1695`, Milestone M38.2).
//!
//! Implements bounded native packet framing, a tagstruct codec, command
//! dispatch for `pactl`, KDE `plasma-pa`, Chromium, Steam, Proton, and Wine
//! clients, and a lock-free absorbing state latch without `unsafe` code.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod framing;
pub mod latch;
pub mod protocol;
pub mod tagstruct;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use framing::{
    FrameHeader, PA_DEFAULT_CHANNEL, PA_MAX_FRAME_BYTES, PA_NATIVE_DESCRIPTOR_BYTES, PulseError,
    decode_frame_header, encode_frame_header,
};
pub use latch::{
    AtomicPulseLatch, PULSE_EPOCH_SHIFT, PULSE_FAULT_BIT, PULSE_MAX_EPOCH, pack_pulse_latch,
    unpack_pulse_latch,
};
pub use protocol::{
    PA_MAX_SINKS, PA_MAX_SOURCES, PA_MAX_STREAMS, PA_MAX_VOLUME, PulseCommand, PulseDeviceInfo,
    PulseReply, PulseServerState, PulseStream, PulseStreamKind,
};
pub use tagstruct::{
    PA_MAX_TAGSTRUCT_BYTES, PA_TAG_BOOLEAN_FALSE, PA_TAG_BOOLEAN_TRUE, PA_TAG_INVALID,
    PA_TAG_PROPLIST, PA_TAG_STRING, PA_TAG_STRING_NULL, PA_TAG_U32, TagReader, TagValue, TagWriter,
};
