// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! GameInput / XInput / DualSense adaptive trigger and rumble policy over
//! Elysia's bounded RT `hidraw` report interface.

use crate::IoHapticsError;

/// Maximum HID output report payload over USB (bytes).
pub const HID_REPORT_USB_MAX_BYTES: usize = 64;
/// Maximum HID output report payload over Bluetooth (bytes).
pub const HID_REPORT_BT_MAX_BYTES: usize = 78;
/// Maximum allowed rumble motor duty value.
pub const HID_MAX_RUMBLE_DUTY: u8 = 255;
/// Maximum allowed adaptive trigger force value.
pub const HID_MAX_TRIGGER_FORCE: u8 = 255;
/// Trigger mode: disabled / off.
pub const HID_TRIGGER_MODE_OFF: u8 = 0;
/// Trigger mode: continuous resistance from `start_pos`.
pub const HID_TRIGGER_MODE_CONTINUOUS: u8 = 1;
/// Trigger mode: sectional resistance across `start_pos..=end_pos`.
pub const HID_TRIGGER_MODE_SECTION: u8 = 2;
/// Trigger mode: pulsed vibration resistance.
pub const HID_TRIGGER_MODE_VIBRATION: u8 = 3;
/// Maximum valid trigger effect mode tag.
pub const MAX_TRIGGER_MODE: u8 = 3;

/// Physical transport carrying bounded `hidraw` controller reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HidTransport {
    /// USB wired connection (`<= 64` bytes per report).
    Usb,
    /// Bluetooth wireless connection (`<= 78` bytes per report).
    Bluetooth,
}

/// Adaptive trigger effect parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TriggerEffect {
    /// Effect mode (`0..=MAX_TRIGGER_MODE`).
    pub mode: u8,
    /// Normalized start travel position (`0..=255`).
    pub start_pos: u8,
    /// Normalized end travel position (`0..=255`, must be `>= start_pos` for section).
    pub end_pos: u8,
    /// Resistance force (`0..=HID_MAX_TRIGGER_FORCE`).
    pub force: u8,
    /// Pulsation frequency in Hz (used when `mode == HID_TRIGGER_MODE_VIBRATION`).
    pub frequency_hz: u8,
}

/// Bounded dual-motor rumble command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RumbleReport {
    /// Heavy low-frequency motor duty (`0..=255`).
    pub left_motor: u8,
    /// Light high-frequency motor duty (`0..=255`).
    pub right_motor: u8,
    /// Strictly monotonic sequence number.
    pub seq: u32,
}

/// Validate that a `hidraw` report length fits the active transport ceiling.
pub const fn validate_hid_report_len(
    transport: HidTransport,
    len: usize,
) -> Result<(), IoHapticsError> {
    let max_len = match transport {
        HidTransport::Usb => HID_REPORT_USB_MAX_BYTES,
        HidTransport::Bluetooth => HID_REPORT_BT_MAX_BYTES,
    };
    if len == 0 || len > max_len {
        Err(IoHapticsError::InvalidHidReportLength)
    } else {
        Ok(())
    }
}

/// Validate an adaptive trigger effect descriptor.
pub const fn validate_trigger_effect(effect: TriggerEffect) -> Result<(), IoHapticsError> {
    if effect.mode > MAX_TRIGGER_MODE {
        return Err(IoHapticsError::InvalidTriggerEffect);
    }
    if effect.mode == HID_TRIGGER_MODE_SECTION && effect.start_pos > effect.end_pos {
        return Err(IoHapticsError::InvalidTriggerEffect);
    }
    if effect.mode == HID_TRIGGER_MODE_VIBRATION && effect.frequency_hz == 0 {
        return Err(IoHapticsError::InvalidTriggerEffect);
    }
    Ok(())
}

/// Clamp a rumble motor duty value to `cap`.
#[must_use]
pub const fn clamp_rumble_duty(raw: u8, cap: u8) -> u8 {
    if raw > cap { cap } else { raw }
}

/// Enforce strictly monotonic rumble report ordering against stale replays.
pub const fn validate_rumble_seq(prev_seq: u32, next_seq: u32) -> Result<(), IoHapticsError> {
    if next_seq > prev_seq {
        Ok(())
    } else {
        Err(IoHapticsError::NonMonotonicSequence)
    }
}
