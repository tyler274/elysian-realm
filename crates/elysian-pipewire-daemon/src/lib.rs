//! Clean-room PipeWire/WirePlumber live daemon and session-manager contracts
//! (`DAB-1841`, Milestone M42.1).
//!
//! Zero LGPL/GPL PipeWire or WirePlumber source is included.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod midi_bt;
pub mod session;
pub mod transport;
pub mod video_dmabuf;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use midi_bt::{
    BT_MAX_BITRATE_KBPS, BT_MAX_MTU_BYTES, BT_MIN_MTU_BYTES, BtAudioConfig, BtAudioProfile,
    MAX_MIDI_GROUPS, MAX_MIDI_ROUTES, MIDI2_MAX_UMP_WORDS, ump_word_count,
    validate_bt_audio_config, validate_ump_packet,
};
pub use session::{
    AtomicDaemonLatch, DAEMON_ACTIVE_BIT, DAEMON_FAULT_BIT, DAEMON_XRUN_MASK,
    DEFAULT_LOW_LATENCY_RATE_HZ, DaemonSession, LOW_LATENCY_MAX_FRAMES, LOW_LATENCY_MIN_FRAMES,
    WirePlumberRule, pack_daemon_latch, unpack_daemon_latch, validate_low_latency_quantum,
};
pub use transport::{
    ClientId, ClientState, ClientStats, DEFAULT_RUNTIME_DIR, MAX_CLIENT_RING_CAPACITY,
    MAX_DAEMON_CLIENTS, MAX_SOCKET_PATH_BYTES, PW_MANAGER_SOCKET_NAME, PW_SOCKET_NAME,
    PipeWireTransport, is_valid_socket_name, validate_control_frame, validate_socket_path,
};
pub use video_dmabuf::{
    DmaBufFormat, DmaBufVideoDesc, MAX_DMABUF_BYTES, MAX_DMABUF_HEIGHT, MAX_DMABUF_PLANES,
    MAX_DMABUF_WIDTH, MAX_V4L2_FPS, ScreenCastRequest, V4l2CameraPolicy, validate_dmabuf_video,
    validate_screencast_request, validate_v4l2_camera_policy,
};

/// Errors produced by live PipeWire/WirePlumber daemon validation paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaemonError {
    /// DMA-BUF dimensions, planes, stride, or byte size failed bounds checks.
    InvalidDmaBuf,
    /// ScreenCast portal request lacked explicit user consent or valid flags.
    ScreenCastDenied,
    /// V4L2 camera node policy lacked consent or exceeded bounds.
    CameraDenied,
    /// MIDI 2.0 UMP packet header or length was malformed.
    InvalidUmpPacket,
    /// Bluetooth A2DP/LE-Audio profile configuration was invalid or out of bounds.
    InvalidBtConfig,
    /// Audio quantum fell outside the strict `32..=64` sample low-latency band.
    InvalidQuantum,
    /// Graph compilation or session-manager registration failed.
    GraphError,
    /// Socket runtime directory or basename failed security/length validation.
    InvalidSocketPath,
    /// Simultaneous client limit reached.
    ClientLimitReached,
    /// Referenced client ID was not found or already disconnected.
    UnknownClient,
    /// Operation rejected because client already disconnected.
    ClientDisconnected,
    /// Arithmetic overflow while computing buffer byte sizes.
    Overflow,
}
