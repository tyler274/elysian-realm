// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` bridge for
//! DirectStorage P2P/fallback routing, WASAPI/PipeWire RT audio & 4-channel
//! DualSense haptics, bounded `hidraw` adaptive triggers/rumble, and Wayland
//! relative pointer lock / XDG Portal file-picker validation (`DAB-1719`).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod audio_haptics;
pub mod directstorage;
pub mod hid_input;
pub mod latch;
pub mod wayland_portal;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

/// Unified error type returned by all fail-closed validation checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoHapticsError {
    /// Target NVMe PCI ID is unconditionally denylisted host storage.
    HostStorageDenied,
    /// Neither NVMe-to-VRAM P2P nor `io_uring` fallback is available.
    NoStorageBackend,
    /// DirectStorage read offset, length, alignment, or destination is invalid.
    InvalidDirectStorageRead,
    /// DirectStorage batch size is zero or exceeds `MAX_DS_BATCH_REQUESTS`.
    InvalidBatchSize,
    /// Wine/GDK prefix path is malformed, protected, or lacks case-insensitivity.
    InvalidPrefixPath,
    /// Sample rate, channel count, or quantum exceeds sub-2ms RT audio bounds.
    InvalidAudioConfig,
    /// PipeWire ABI backend is not ready for zero-copy RT audio routing.
    AudioBackendUnavailable,
    /// DualSense haptic frame channel count, gain, or sample finiteness is invalid.
    InvalidHapticFrame,
    /// `hidraw` report length is zero or exceeds the transport packet bound.
    InvalidHidReportLength,
    /// Adaptive trigger mode or start/end position range is invalid.
    InvalidTriggerEffect,
    /// Rumble report sequence number did not strictly advance.
    NonMonotonicSequence,
    /// Wayland relative pointer lock preconditions are not satisfied.
    PointerLockDenied,
    /// XDG Portal file picker request failed user-gesture or safety checks.
    PortalRequestDenied,
}
