//! MIDI 2.0 Universal MIDI Packet (UMP) routing and Bluetooth A2DP / LE-Audio
//! profile validation contracts.

use elysian_rt_audio::is_supported_sample_rate;

use crate::DaemonError;

/// Maximum words in a single MIDI 2.0 Universal MIDI Packet (`128` bits).
pub const MIDI2_MAX_UMP_WORDS: usize = 4;
/// Maximum MIDI 2.0 UMP group count (`0..=15`).
pub const MAX_MIDI_GROUPS: u8 = 16;
/// Maximum simultaneous MIDI routing entries in the session manager.
pub const MAX_MIDI_ROUTES: usize = 64;

/// Minimum Bluetooth audio transport MTU (bytes).
pub const BT_MIN_MTU_BYTES: u16 = 64;
/// Maximum Bluetooth audio transport MTU (bytes).
pub const BT_MAX_MTU_BYTES: u16 = 1_024;
/// Maximum Bluetooth audio codec bitrate (kbps).
pub const BT_MAX_BITRATE_KBPS: u32 = 990;

/// Returns the required 32-bit word count for a MIDI 2.0 UMP message type (`0..=15`).
#[must_use]
pub const fn ump_word_count(msg_type: u8) -> Option<usize> {
    match msg_type {
        0x0..=0x2 => Some(1),
        0x3 | 0x4 => Some(2),
        0x5 => Some(4),
        0xD => Some(4),
        0xF => Some(4),
        _ => None,
    }
}

/// Validates a MIDI 2.0 UMP packet slice fail-closed and returns `(msg_type, group)`.
pub const fn validate_ump_packet(words: &[u32]) -> Result<(u8, u8), DaemonError> {
    if words.is_empty() || words.len() > MIDI2_MAX_UMP_WORDS {
        return Err(DaemonError::InvalidUmpPacket);
    }
    let msg_type = ((words[0] >> 28) & 0x0F) as u8;
    let group = ((words[0] >> 24) & 0x0F) as u8;
    let Some(expected_len) = ump_word_count(msg_type) else {
        return Err(DaemonError::InvalidUmpPacket);
    };
    if words.len() != expected_len || group >= MAX_MIDI_GROUPS {
        return Err(DaemonError::InvalidUmpPacket);
    }
    Ok((msg_type, group))
}

/// Supported Bluetooth audio transport codec profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtAudioProfile {
    /// A2DP mandatory SBC codec.
    A2dpSbc,
    /// A2DP AAC codec.
    A2dpAac,
    /// A2DP LDAC high-bitrate codec.
    A2dpLdac,
    /// Bluetooth LE Audio LC3 codec.
    LeAudioLc3,
}

/// Validated Bluetooth audio profile hook descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtAudioConfig {
    /// Selected A2DP or LE-Audio profile.
    pub profile: BtAudioProfile,
    /// Sample rate in Hz (`48_000`, `96_000`, or `192_000`).
    pub sample_rate_hz: u32,
    /// Target bitrate in kbps (`1..=BT_MAX_BITRATE_KBPS`).
    pub bitrate_kbps: u32,
    /// Transport L2CAP/ISO MTU in bytes (`64..=1024`).
    pub mtu_bytes: u16,
}

/// Validates a [`BtAudioConfig`] fail-closed.
pub const fn validate_bt_audio_config(cfg: &BtAudioConfig) -> Result<(), DaemonError> {
    if !is_supported_sample_rate(cfg.sample_rate_hz) {
        return Err(DaemonError::InvalidBtConfig);
    }
    if cfg.bitrate_kbps == 0 || cfg.bitrate_kbps > BT_MAX_BITRATE_KBPS {
        return Err(DaemonError::InvalidBtConfig);
    }
    if cfg.mtu_bytes < BT_MIN_MTU_BYTES || cfg.mtu_bytes > BT_MAX_MTU_BYTES {
        return Err(DaemonError::InvalidBtConfig);
    }
    if matches!(
        cfg.profile,
        BtAudioProfile::A2dpSbc | BtAudioProfile::A2dpAac
    ) && cfg.sample_rate_hz != 48_000
    {
        return Err(DaemonError::InvalidBtConfig);
    }
    Ok(())
}
