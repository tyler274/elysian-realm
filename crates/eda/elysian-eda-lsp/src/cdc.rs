//! Bounded Clock Domain Crossing (CDC) static checker.

use alloc::string::String;
use alloc::vec::Vec;

/// Minimum flip-flop synchronizer stages required for single-bit CDC paths.
pub const MIN_CDC_SYNC_STAGES: u8 = 2;

/// Severity level for a CDC diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CdcSeverity {
    /// Crossing is clean and properly synchronized.
    Clean,
    /// Crossing violates CDC safety rules.
    Error,
}

/// Specific CDC finding emitted by [`check_cdc_crossing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CdcFinding {
    /// Same clock domain or properly synchronized crossing.
    Safe,
    /// Source or destination clock domain is empty/unknown.
    UnknownDomain,
    /// Single-bit signal crosses domains with fewer than [`MIN_CDC_SYNC_STAGES`].
    InsufficientSyncStages,
    /// Multi-bit bus crosses domains without gray-coding or handshake protocol.
    UnsyncMultiBitBus,
}

/// Describes one signal crossing between clock domains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdcCrossing {
    /// Signal identifier.
    pub signal: String,
    /// Source clock domain name.
    pub src_domain: String,
    /// Destination clock domain name.
    pub dst_domain: String,
    /// Bit width (`>= 1`).
    pub width_bits: u16,
    /// Detected flip-flop synchronizer stage count.
    pub sync_stages: u8,
    /// Whether the crossing uses gray-coding or a ready/valid handshake.
    pub has_handshake_or_gray: bool,
}

/// Evaluates one CDC crossing against safe synchronizer rules.
#[must_use]
pub fn check_cdc_crossing(c: &CdcCrossing) -> (CdcSeverity, CdcFinding) {
    if c.src_domain.is_empty() || c.dst_domain.is_empty() {
        return (CdcSeverity::Error, CdcFinding::UnknownDomain);
    }
    if c.src_domain == c.dst_domain {
        return (CdcSeverity::Clean, CdcFinding::Safe);
    }
    if c.width_bits > 1 {
        if !c.has_handshake_or_gray || c.sync_stages < MIN_CDC_SYNC_STAGES {
            return (CdcSeverity::Error, CdcFinding::UnsyncMultiBitBus);
        }
        return (CdcSeverity::Clean, CdcFinding::Safe);
    }
    if c.sync_stages < MIN_CDC_SYNC_STAGES {
        return (CdcSeverity::Error, CdcFinding::InsufficientSyncStages);
    }
    (CdcSeverity::Clean, CdcFinding::Safe)
}

/// Checks all crossings in a module and returns only failing diagnostics.
#[must_use]
pub fn check_module_cdc(crossings: &[CdcCrossing]) -> Vec<(usize, CdcFinding)> {
    let mut errors = Vec::new();
    for (idx, c) in crossings.iter().enumerate() {
        let (sev, finding) = check_cdc_crossing(c);
        if sev == CdcSeverity::Error {
            errors.push((idx, finding));
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_unsync_single_and_multibit_crossings() {
        let bad_1b = CdcCrossing {
            signal: String::from("req"),
            src_domain: String::from("clk_a"),
            dst_domain: String::from("clk_b"),
            width_bits: 1,
            sync_stages: 1,
            has_handshake_or_gray: false,
        };
        assert_eq!(
            check_cdc_crossing(&bad_1b),
            (CdcSeverity::Error, CdcFinding::InsufficientSyncStages)
        );
        let bad_bus = CdcCrossing {
            signal: String::from("bus"),
            src_domain: String::from("clk_a"),
            dst_domain: String::from("clk_b"),
            width_bits: 8,
            sync_stages: 2,
            has_handshake_or_gray: false,
        };
        assert_eq!(
            check_cdc_crossing(&bad_bus),
            (CdcSeverity::Error, CdcFinding::UnsyncMultiBitBus)
        );
        let ok_bus = CdcCrossing {
            has_handshake_or_gray: true,
            ..bad_bus
        };
        assert_eq!(
            check_cdc_crossing(&ok_bus),
            (CdcSeverity::Clean, CdcFinding::Safe)
        );
    }
}
