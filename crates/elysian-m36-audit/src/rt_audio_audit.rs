// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wait-free SPSC RT-Audio ring buffer and sub-2ms quantum boundary checks.

/// Maximum allowed RT-Audio scheduling quantum in microseconds (`2000` us).
pub const MAX_QUANTUM_MICROS: u64 = 2_000;

/// Checks power-of-2 ring capacity and head/tail index bounds for wait-free SPSC.
#[inline]
#[must_use]
pub const fn is_spsc_ring_safe(capacity: usize, head: usize, tail: usize) -> bool {
    capacity >= 2 && capacity.is_power_of_two() && head.wrapping_sub(tail) <= capacity
}

/// Validates sub-2ms scheduling quantum across supported sample rates (`48`/`96`/`192` kHz).
#[inline]
#[must_use]
pub const fn is_audio_quantum_sub2ms(sample_rate_hz: u32, frames: u32) -> bool {
    if !matches!(sample_rate_hz, 48_000 | 96_000 | 192_000) || frames == 0 {
        return false;
    }
    let micros = (frames as u64).saturating_mul(1_000_000) / (sample_rate_hz as u64);
    micros <= MAX_QUANTUM_MICROS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rt_audio_ring_and_quantum_checks() {
        assert!(is_spsc_ring_safe(256, 100, 64));
        assert!(!is_spsc_ring_safe(100, 0, 0));
        assert!(!is_spsc_ring_safe(64, 100, 0));
        assert!(is_audio_quantum_sub2ms(48_000, 64)); // 1333 us
        assert!(is_audio_quantum_sub2ms(96_000, 128)); // 1333 us
        assert!(is_audio_quantum_sub2ms(192_000, 256)); // 1333 us
        assert!(!is_audio_quantum_sub2ms(48_000, 256)); // 5333 us
        assert!(!is_audio_quantum_sub2ms(44_100, 64));
    }
}
