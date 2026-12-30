//! Deterministic mock debug probe and [`DebugProbe`] trait boundary.

use alloc::vec;
use alloc::vec::Vec;

use crate::drivers::{MAX_SHIFT_BITS, ProbeError, ProbeKind};
use crate::tap::{TapState, tap_step};

/// Fault injection mode for [`MockDebugProbe`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MockProbeFault {
    /// Normal deterministic operation.
    None,
    /// Report physical probe disconnected.
    Disconnected,
    /// Inject a parity/ACK error on shifts.
    ParityOrAckFault,
    /// Inject a timeout error.
    Timeout,
}

/// Simulated JTAG TAP device inside a daisy chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MockTapDevice {
    /// IEEE 1149.1 32-bit IDCODE (`bit 0` must be `1`).
    pub idcode: u32,
    /// Instruction register length in bits (typically `4..=16`).
    pub ir_len: u8,
}

/// Abstract JTAG/SWD hardware debug probe interface.
pub trait DebugProbe {
    /// Returns the probe protocol family.
    fn kind(&self) -> ProbeKind;

    /// Returns the tracked IEEE 1149.1 TAP state.
    fn tap_state(&self) -> TapState;

    /// Resets the target TAP chain into [`TapState::TestLogicReset`].
    fn reset_tap(&mut self) -> Result<(), ProbeError>;

    /// Shifts `num_bits` through the TAP chain using `tms` and `tdi` vectors
    /// (LSB-first), returning captured `tdo` bytes.
    fn shift_jtag(&mut self, num_bits: u32, tms: &[u8], tdi: &[u8]) -> Result<Vec<u8>, ProbeError>;

    /// Shifts `ir_bits` into IR and returns to `RunTestIdle`.
    fn shift_ir(&mut self, num_bits: u32, ir_data: &[u8]) -> Result<Vec<u8>, ProbeError>;

    /// Shifts `dr_bits` into DR and returns captured TDO bytes.
    fn shift_dr(&mut self, num_bits: u32, dr_data: &[u8]) -> Result<Vec<u8>, ProbeError>;
}

/// Deterministic in-memory multi-TAP JTAG probe for testing and verification.
#[derive(Clone, Debug)]
pub struct MockDebugProbe {
    state: TapState,
    chain: Vec<MockTapDevice>,
    ir_active: u32,
    fault: MockProbeFault,
    shift_count: u64,
}

impl MockDebugProbe {
    /// Creates a new mock probe wired to `chain`.
    #[must_use]
    pub fn new(chain: Vec<MockTapDevice>) -> Self {
        Self {
            state: TapState::TestLogicReset,
            chain,
            ir_active: 0,
            fault: MockProbeFault::None,
            shift_count: 0,
        }
    }

    /// Configures fault injection mode.
    pub fn set_fault(&mut self, fault: MockProbeFault) {
        self.fault = fault;
    }

    /// Returns the number of shifts executed.
    #[must_use]
    pub const fn shift_count(&self) -> u64 {
        self.shift_count
    }

    /// Reads the configured TAP daisy chain.
    #[must_use]
    pub fn chain(&self) -> &[MockTapDevice] {
        &self.chain
    }

    fn check_fault(&self) -> Result<(), ProbeError> {
        match self.fault {
            MockProbeFault::None => Ok(()),
            MockProbeFault::Disconnected => Err(ProbeError::Disconnected),
            MockProbeFault::ParityOrAckFault => Err(ProbeError::ParityOrAckFault),
            MockProbeFault::Timeout => Err(ProbeError::Timeout),
        }
    }

    fn build_idcode_vector(&self, byte_len: usize) -> Vec<u8> {
        let mut out = vec![0u8; byte_len];
        for (idx, dev) in self.chain.iter().enumerate() {
            let start = idx * 4;
            if start + 4 <= out.len() {
                out[start..start + 4].copy_from_slice(&dev.idcode.to_le_bytes());
            }
        }
        out
    }
}

impl DebugProbe for MockDebugProbe {
    fn kind(&self) -> ProbeKind {
        ProbeKind::MockProbe
    }

    fn tap_state(&self) -> TapState {
        self.state
    }

    fn reset_tap(&mut self) -> Result<(), ProbeError> {
        self.check_fault()?;
        self.state = self.state.reset_sequence();
        self.ir_active = 0;
        Ok(())
    }

    fn shift_jtag(&mut self, num_bits: u32, tms: &[u8], tdi: &[u8]) -> Result<Vec<u8>, ProbeError> {
        self.check_fault()?;
        if num_bits == 0 || num_bits > MAX_SHIFT_BITS {
            return Err(ProbeError::InvalidShiftLength);
        }
        let byte_len = num_bits.div_ceil(8) as usize;
        if tms.len() < byte_len || tdi.len() < byte_len {
            return Err(ProbeError::MalformedFrame);
        }
        for i in 0..num_bits {
            let b = (i / 8) as usize;
            let bit = (tms[b] >> (i % 8)) & 1;
            self.state = tap_step(self.state, bit != 0);
        }
        self.shift_count = self.shift_count.saturating_add(1);
        Ok(self.build_idcode_vector(byte_len))
    }

    fn shift_ir(&mut self, num_bits: u32, ir_data: &[u8]) -> Result<Vec<u8>, ProbeError> {
        self.check_fault()?;
        if num_bits == 0 || num_bits > MAX_SHIFT_BITS {
            return Err(ProbeError::InvalidShiftLength);
        }
        let byte_len = num_bits.div_ceil(8) as usize;
        if ir_data.len() < byte_len {
            return Err(ProbeError::MalformedFrame);
        }
        self.ir_active = if byte_len >= 4 {
            u32::from_le_bytes([ir_data[0], ir_data[1], ir_data[2], ir_data[3]])
        } else {
            let mut tmp = [0u8; 4];
            tmp[..byte_len].copy_from_slice(&ir_data[..byte_len]);
            u32::from_le_bytes(tmp)
        };
        self.state = TapState::RunTestIdle;
        self.shift_count = self.shift_count.saturating_add(1);
        let mut out = vec![0u8; byte_len];
        if !out.is_empty() {
            // IEEE 1149.1 Capture-IR LSB pattern `0b01`.
            out[0] = 0x01;
        }
        Ok(out)
    }

    fn shift_dr(&mut self, num_bits: u32, dr_data: &[u8]) -> Result<Vec<u8>, ProbeError> {
        self.check_fault()?;
        if num_bits == 0 || num_bits > MAX_SHIFT_BITS {
            return Err(ProbeError::InvalidShiftLength);
        }
        let byte_len = num_bits.div_ceil(8) as usize;
        if dr_data.len() < byte_len {
            return Err(ProbeError::MalformedFrame);
        }
        self.state = TapState::RunTestIdle;
        self.shift_count = self.shift_count.saturating_add(1);
        if self.ir_active == 0 {
            Ok(self.build_idcode_vector(byte_len))
        } else {
            Ok(dr_data[..byte_len].to_vec())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drivers::{
        PROBE_CATALOG, ProbeHwStatus, decode_xvc_shift_header, encode_cmsis_dap_swd_info,
        encode_mpsse_tms_cmd, encode_usb_blaster_byte_cmd, encode_xvc_shift_header,
    };
    use crate::tap::{CjtagEscape, SwdAck, SwdPort, SwdRequest};

    #[test]
    fn tap_reset_and_transitions_match_ieee_1149_1() {
        assert_eq!(TapState::ShiftDr.reset_sequence(), TapState::TestLogicReset);
        let s = TapState::TestLogicReset
            .step(false)
            .step(true)
            .step(false)
            .step(false);
        assert_eq!(s, TapState::ShiftDr);
        let s_ir = TapState::RunTestIdle
            .step(true)
            .step(true)
            .step(false)
            .step(false);
        assert_eq!(s_ir, TapState::ShiftIr);
    }

    #[test]
    fn swd_request_round_trip_and_ack_decode() {
        let req = SwdRequest {
            port: SwdPort::DebugPort,
            is_read: true,
            addr: 0x04,
        };
        let hdr = req.encode_header().unwrap();
        assert_eq!(SwdRequest::decode_header(hdr), Some(req));
        // Corrupted parity bit must fail closed.
        assert_eq!(SwdRequest::decode_header(hdr ^ (1 << 5)), None);
        assert_eq!(SwdAck::decode(0b001), SwdAck::Ok);
        assert_eq!(SwdAck::decode(0b010), SwdAck::Wait);
        assert_eq!(SwdAck::decode(0b100), SwdAck::Fault);
        assert_eq!(CjtagEscape::Reset.edge_count(), 10);
    }

    #[test]
    fn wire_codecs_and_catalog_gates() {
        let hdr = encode_xvc_shift_header(32).unwrap();
        assert_eq!(decode_xvc_shift_header(&hdr), Ok((32, 4)));
        assert_eq!(encode_xvc_shift_header(0), None);
        assert_eq!(encode_xvc_shift_header(MAX_SHIFT_BITS + 1), None);
        assert_eq!(encode_mpsse_tms_cmd(5, 0x1F, false), Some([0x4B, 4, 0x1F]));
        assert_eq!(encode_mpsse_tms_cmd(8, 0, false), None);
        assert_eq!(encode_usb_blaster_byte_cmd(4), Some(0xC4));
        assert_eq!(encode_usb_blaster_byte_cmd(64), None);
        assert_eq!(encode_cmsis_dap_swd_info(0x01), [0x00, 0x01]);
        assert!(
            PROBE_CATALOG
                .iter()
                .filter(|p| p.kind != ProbeKind::MockProbe)
                .all(|p| p.hw_status == ProbeHwStatus::HardwareBlocked)
        );
    }

    #[test]
    fn mock_probe_shifts_idcodes_and_injects_faults() {
        let mut probe = MockDebugProbe::new(alloc::vec![MockTapDevice {
            idcode: 0x1471_0093,
            ir_len: 12,
        }]);
        probe.reset_tap().unwrap();
        let dr = probe.shift_dr(32, &[0; 4]).unwrap();
        assert_eq!(
            u32::from_le_bytes([dr[0], dr[1], dr[2], dr[3]]),
            0x1471_0093
        );
        probe.set_fault(MockProbeFault::Disconnected);
        assert_eq!(probe.shift_dr(32, &[0; 4]), Err(ProbeError::Disconnected));
    }

    #[cfg(not(loom))]
    #[test]
    fn session_latch_lifecycle() {
        let latch = crate::latch::AtomicProbeSessionLatch::new();
        let e1 = latch.acquire(3).unwrap();
        assert_eq!(e1, 1);
        assert!(latch.acquire(4).is_err());
        latch.release(3, e1).unwrap();
        let _ = latch.latch_fault();
        assert_eq!(latch.recover().unwrap(), 2);
    }
}
