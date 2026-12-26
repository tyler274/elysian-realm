//! Pure fail-closed security audit policies for FPGA fabric isolation,
//! PR/DFX decouplers, bitstream anti-rollback, watchdog rollback, and
//! adversarial SV/VHDL/AIG EDA parser DoS bounds (`DAB-1436`, `M24.5`,
//! `DAB-1213`).

/// Page alignment required for FPGA AXI/PCIe DMA regions (4 KiB).
pub const FPGA_PAGE_SIZE: u64 = 4096;
/// 32-bit PCIe/AXI all-ones MMIO poison value.
pub const FPGA_POISON_32: u64 = 0xFFFF_FFFF;
/// 64-bit PCIe/AXI all-ones MMIO poison value.
pub const FPGA_POISON_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// Maximum valid TPM2 PCR index (`0..=23`).
pub const FPGA_MAX_PCR_INDEX: u32 = 23;
/// Maximum AST nesting depth accepted by pure-Rust SV/VHDL/AIG frontends.
pub const MAX_EDA_AST_DEPTH: u32 = 128;
/// Maximum AST / AIG nodes accepted per compilation unit.
pub const MAX_EDA_NODES: u32 = 100_000;
/// Maximum bitvector width accepted in typed RTLIR.
pub const MAX_EDA_BITVECTOR_WIDTH: u32 = 4096;
/// Maximum source/netlist input size in bytes (16 MiB).
pub const MAX_EDA_INPUT_BYTES: u32 = 16 * 1024 * 1024;

/// Denial reasons returned by FPGA fabric and EDA frontend security audits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FpgaEdaAuditDeny {
    /// Zero IOMMU domain ID cannot isolate FPGA DMA.
    ZeroIommuDomain,
    /// DMA range is zero, unaligned, poisoned, or overflows `u64`.
    InvalidDmaRange,
    /// FPGA DMA window overlaps protected host RAM or MMIO.
    DmaEscapesIntoHost,
    /// PR bridge decoupler is not open (static logic exposed).
    BridgeNotDecoupled,
    /// DMA not quiesced prior to partial reconfiguration.
    DmaNotQuiesced,
    /// IOMMU IOTLB not invalidated prior to partial reconfiguration.
    IotlbNotInvalidated,
    /// Decoupler glitch detected during PR transition.
    DecouplerGlitchDetected,
    /// Bitstream magic mismatch or malformed header.
    MalformedBitstream,
    /// SHA-384 bitstream digest verification failed.
    DigestFailed,
    /// Ed25519 bitstream signature verification failed.
    SignatureFailed,
    /// Bitstream anti-rollback epoch is strictly below the floor.
    RollbackDowngrade,
    /// TPM2 PCR index exceeds `0..=23`.
    InvalidPcrIndex,
    /// Watchdog expired or image unhealthy; golden rollback is mandatory.
    WatchdogRollbackRequired,
    /// EDA AST nesting depth exceeded `MAX_EDA_AST_DEPTH`.
    EdaDepthLimitExceeded,
    /// EDA node count exceeded `MAX_EDA_NODES`.
    EdaNodeLimitExceeded,
    /// EDA bitvector width exceeded `MAX_EDA_BITVECTOR_WIDTH` or was zero.
    EdaBitwidthInvalid,
    /// EDA input size exceeded `MAX_EDA_INPUT_BYTES`.
    EdaInputTooLarge,
    /// EDA input contains NUL or forbidden ASCII control bytes.
    EdaControlByteInjected,
}

#[inline]
const fn ranges_overlap(a_base: u64, a_size: u64, b_base: u64, b_size: u64) -> bool {
    let Some(a_end) = a_base.checked_add(a_size) else {
        return true;
    };
    let Some(b_end) = b_base.checked_add(b_size) else {
        return true;
    };
    a_base < b_end && b_base < a_end
}

/// Rejects rogue AXI/PCIe DMA windows that lack IOMMU isolation, are poisoned,
/// unaligned, overflow, or overlap protected host RAM.
#[inline]
pub const fn audit_fpga_dma_window(
    domain_id: u32,
    base: u64,
    size: u64,
    host_base: u64,
    host_size: u64,
) -> Result<(), FpgaEdaAuditDeny> {
    if domain_id == 0 {
        return Err(FpgaEdaAuditDeny::ZeroIommuDomain);
    }
    if base == 0 || size == 0 || base == FPGA_POISON_32 || base == FPGA_POISON_64 {
        return Err(FpgaEdaAuditDeny::InvalidDmaRange);
    }
    if !base.is_multiple_of(FPGA_PAGE_SIZE) || !size.is_multiple_of(FPGA_PAGE_SIZE) {
        return Err(FpgaEdaAuditDeny::InvalidDmaRange);
    }
    if base.checked_add(size).is_none() {
        return Err(FpgaEdaAuditDeny::InvalidDmaRange);
    }
    if ranges_overlap(base, size, host_base, host_size) {
        return Err(FpgaEdaAuditDeny::DmaEscapesIntoHost);
    }
    Ok(())
}

/// Blocks partial reconfiguration unless bridges are decoupled, DMA is quiesced,
/// IOTLB is invalidated, and zero decoupler glitches were observed.
#[inline]
pub const fn audit_pr_decoupler_gate(
    bridge_decoupled: bool,
    dma_quiesced: bool,
    iotlb_invalidated: bool,
    glitch_detected: bool,
) -> Result<(), FpgaEdaAuditDeny> {
    if glitch_detected {
        return Err(FpgaEdaAuditDeny::DecouplerGlitchDetected);
    }
    if !bridge_decoupled {
        return Err(FpgaEdaAuditDeny::BridgeNotDecoupled);
    }
    if !dma_quiesced {
        return Err(FpgaEdaAuditDeny::DmaNotQuiesced);
    }
    if !iotlb_invalidated {
        return Err(FpgaEdaAuditDeny::IotlbNotInvalidated);
    }
    Ok(())
}

/// Validates signed bitstream admission against magic, SHA-384 digest,
/// Ed25519 signature, TPM2 PCR index (`0..=23`), and monotonic anti-rollback.
#[inline]
pub const fn audit_bitstream_trust(
    magic_ok: bool,
    digest_ok: bool,
    sig_ok: bool,
    candidate_epoch: u64,
    floor_epoch: u64,
    pcr_index: u32,
) -> Result<(), FpgaEdaAuditDeny> {
    if !magic_ok {
        return Err(FpgaEdaAuditDeny::MalformedBitstream);
    }
    if pcr_index > FPGA_MAX_PCR_INDEX {
        return Err(FpgaEdaAuditDeny::InvalidPcrIndex);
    }
    if candidate_epoch < floor_epoch {
        return Err(FpgaEdaAuditDeny::RollbackDowngrade);
    }
    if !digest_ok {
        return Err(FpgaEdaAuditDeny::DigestFailed);
    }
    if !sig_ok {
        return Err(FpgaEdaAuditDeny::SignatureFailed);
    }
    Ok(())
}

/// Enforces mandatory rollback to the golden image when the watchdog expires
/// or the newly loaded image fails health checks.
#[inline]
pub const fn audit_watchdog_rollback(
    watchdog_expired: bool,
    new_image_healthy: bool,
    golden_rollback_engaged: bool,
) -> Result<(), FpgaEdaAuditDeny> {
    if (watchdog_expired || !new_image_healthy) && !golden_rollback_engaged {
        return Err(FpgaEdaAuditDeny::WatchdogRollbackRequired);
    }
    Ok(())
}

/// Enforces bounded AST depth, node count, bitvector width, and input byte
/// limits across SV/VHDL/AIG EDA frontends to prevent DoS/OOM/stack overflow.
#[inline]
pub const fn audit_eda_parse_limits(
    depth: u32,
    nodes: u32,
    bitwidth: u32,
    input_bytes: u32,
) -> Result<(), FpgaEdaAuditDeny> {
    if input_bytes > MAX_EDA_INPUT_BYTES {
        return Err(FpgaEdaAuditDeny::EdaInputTooLarge);
    }
    if depth > MAX_EDA_AST_DEPTH {
        return Err(FpgaEdaAuditDeny::EdaDepthLimitExceeded);
    }
    if nodes > MAX_EDA_NODES {
        return Err(FpgaEdaAuditDeny::EdaNodeLimitExceeded);
    }
    if bitwidth == 0 || bitwidth > MAX_EDA_BITVECTOR_WIDTH {
        return Err(FpgaEdaAuditDeny::EdaBitwidthInvalid);
    }
    Ok(())
}

/// Scans an adversarial SV/VHDL/AIG payload for NUL/control bytes, input size
/// exhaustion, and deeply nested delimiter bombs (`(`/`{`/`[`).
pub fn audit_adversarial_eda_payload(
    input: &[u8],
    max_depth: u32,
) -> Result<u32, FpgaEdaAuditDeny> {
    if input.len() > MAX_EDA_INPUT_BYTES as usize {
        return Err(FpgaEdaAuditDeny::EdaInputTooLarge);
    }
    let cap = if max_depth == 0 || max_depth > MAX_EDA_AST_DEPTH {
        MAX_EDA_AST_DEPTH
    } else {
        max_depth
    };
    let mut depth = 0u32;
    let mut peak = 0u32;
    for &b in input {
        if b == 0 || (b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t')) || b == 0x7f {
            return Err(FpgaEdaAuditDeny::EdaControlByteInjected);
        }
        match b {
            b'(' | b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > cap {
                    return Err(FpgaEdaAuditDeny::EdaDepthLimitExceeded);
                }
                if depth > peak {
                    peak = depth;
                }
            }
            b')' | b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(peak)
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn dma_pr_bitstream_watchdog_and_eda_audits_fail_closed() {
        // Rogue DMA escape checks.
        assert_eq!(
            audit_fpga_dma_window(0, 0x2000_0000, 0x1000, 0x1000_0000, 0x1000_0000),
            Err(FpgaEdaAuditDeny::ZeroIommuDomain)
        );
        assert_eq!(
            audit_fpga_dma_window(1, FPGA_POISON_32, 0x1000, 0x1000_0000, 0x1000_0000),
            Err(FpgaEdaAuditDeny::InvalidDmaRange)
        );
        assert_eq!(
            audit_fpga_dma_window(1, u64::MAX - 0xFFF, 0x2000, 0x1000_0000, 0x1000_0000),
            Err(FpgaEdaAuditDeny::InvalidDmaRange)
        );
        assert_eq!(
            audit_fpga_dma_window(1, 0x1000_1000, 0x2000, 0x1000_0000, 0x1000_0000),
            Err(FpgaEdaAuditDeny::DmaEscapesIntoHost)
        );
        assert_eq!(
            audit_fpga_dma_window(1, 0x2000_0000, 0x2000, 0x1000_0000, 0x1000_0000),
            Ok(())
        );

        // PR decoupler glitch checks.
        assert_eq!(
            audit_pr_decoupler_gate(true, true, true, true),
            Err(FpgaEdaAuditDeny::DecouplerGlitchDetected)
        );
        assert_eq!(
            audit_pr_decoupler_gate(false, true, true, false),
            Err(FpgaEdaAuditDeny::BridgeNotDecoupled)
        );
        assert_eq!(
            audit_pr_decoupler_gate(true, false, true, false),
            Err(FpgaEdaAuditDeny::DmaNotQuiesced)
        );
        assert_eq!(
            audit_pr_decoupler_gate(true, true, false, false),
            Err(FpgaEdaAuditDeny::IotlbNotInvalidated)
        );
        assert_eq!(audit_pr_decoupler_gate(true, true, true, false), Ok(()));

        // Bitstream poisoning & anti-rollback downgrade checks.
        assert_eq!(
            audit_bitstream_trust(false, true, true, 5, 5, 16),
            Err(FpgaEdaAuditDeny::MalformedBitstream)
        );
        assert_eq!(
            audit_bitstream_trust(true, true, true, 5, 5, 24),
            Err(FpgaEdaAuditDeny::InvalidPcrIndex)
        );
        assert_eq!(
            audit_bitstream_trust(true, true, true, 4, 5, 16),
            Err(FpgaEdaAuditDeny::RollbackDowngrade)
        );
        assert_eq!(
            audit_bitstream_trust(true, false, true, 5, 5, 16),
            Err(FpgaEdaAuditDeny::DigestFailed)
        );
        assert_eq!(
            audit_bitstream_trust(true, true, false, 5, 5, 16),
            Err(FpgaEdaAuditDeny::SignatureFailed)
        );
        assert_eq!(audit_bitstream_trust(true, true, true, 5, 5, 16), Ok(()));

        // Watchdog rollback checks.
        assert_eq!(
            audit_watchdog_rollback(true, true, false),
            Err(FpgaEdaAuditDeny::WatchdogRollbackRequired)
        );
        assert_eq!(
            audit_watchdog_rollback(false, false, false),
            Err(FpgaEdaAuditDeny::WatchdogRollbackRequired)
        );
        assert_eq!(audit_watchdog_rollback(true, false, true), Ok(()));
        assert_eq!(audit_watchdog_rollback(false, true, false), Ok(()));

        // EDA parser DoS bounds checks.
        assert_eq!(
            audit_eda_parse_limits(MAX_EDA_AST_DEPTH + 1, 10, 8, 64),
            Err(FpgaEdaAuditDeny::EdaDepthLimitExceeded)
        );
        assert_eq!(
            audit_eda_parse_limits(4, MAX_EDA_NODES + 1, 8, 64),
            Err(FpgaEdaAuditDeny::EdaNodeLimitExceeded)
        );
        assert_eq!(
            audit_eda_parse_limits(4, 10, 0, 64),
            Err(FpgaEdaAuditDeny::EdaBitwidthInvalid)
        );
        assert_eq!(
            audit_eda_parse_limits(4, 10, MAX_EDA_BITVECTOR_WIDTH + 1, 64),
            Err(FpgaEdaAuditDeny::EdaBitwidthInvalid)
        );
        assert_eq!(
            audit_eda_parse_limits(4, 10, 8, MAX_EDA_INPUT_BYTES + 1),
            Err(FpgaEdaAuditDeny::EdaInputTooLarge)
        );
        assert_eq!(audit_eda_parse_limits(4, 10, 8, 64), Ok(()));

        // Adversarial delimiter-bomb & NUL-injection payload checks.
        let bomb = vec![b'('; (MAX_EDA_AST_DEPTH + 1) as usize];
        assert_eq!(
            audit_adversarial_eda_payload(&bomb, MAX_EDA_AST_DEPTH),
            Err(FpgaEdaAuditDeny::EdaDepthLimitExceeded)
        );
        assert_eq!(
            audit_adversarial_eda_payload(b"module m;\0endmodule", MAX_EDA_AST_DEPTH),
            Err(FpgaEdaAuditDeny::EdaControlByteInjected)
        );
        assert_eq!(
            audit_adversarial_eda_payload(b"module m (input a); endmodule\n", MAX_EDA_AST_DEPTH),
            Ok(1)
        );
    }
}
