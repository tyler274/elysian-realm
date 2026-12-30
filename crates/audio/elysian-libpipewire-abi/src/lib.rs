//! Clean-room pure-Rust `libpipewire-0.3.so.0` C-ABI facade and `libspa-0.2`
//! layout contracts (`DAB-1694`, Milestone M38.1).

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod core;
pub mod ffi;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use crate::core::{
    ABI_EPOCH_STEP, ABI_FAULT_BIT, ABI_INIT_BIT, ABI_PROP_MAX_BYTES, ABI_PROP_MAX_ENTRIES,
    AtomicAbiLatch, HandleKind, LIBPIPEWIRE_SONAME, LIBSPA_ABI_VERSION, MAX_ABI_HANDLES,
    MAX_SAMPLE_RATE_HZ, MAX_STREAM_BUFFERS, MAX_STREAM_LISTENERS, MAX_STREAM_PARAMS,
    MAX_THREAD_LOCK_DEPTH, NegotiatedFormat, PW_DIRECTION_INPUT, PW_DIRECTION_OUTPUT,
    PW_MAX_MMAP_BYTES, PW_MIN_MMAP_BYTES, PW_STREAM_FLAG_AUTOCONNECT, PwAbiError, PwAbiRuntime,
    PwBuffer, PwProperties, PwStreamState, RingSlotState, SPA_FORMAT_AUDIO_CHANNELS,
    SPA_FORMAT_AUDIO_RATE, SPA_FORMAT_MEDIA_TYPE, SPA_MEDIA_TYPE_AUDIO, SPA_MEDIA_TYPE_VIDEO,
    SPA_PARAM_ENUM_FORMAT, SPA_PARAM_FORMAT, SPA_TYPE_OBJECT_FORMAT, SpaBuffer, SpaChunk, SpaData,
    SpaFraction, SpaHook, SpaInterface, SpaPodHeader, SpaRectangle, validate_format_pod,
    validate_ring_spec, validate_spa_data_span,
};
