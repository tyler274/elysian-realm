//! IEEE 1149.1 JTAG 16-state TAP machine, SWD packet framing, and cJTAG
//! IEEE 1149.7 escape primitives.

/// IEEE 1149.1 JTAG Test Access Port (TAP) 16-state FSM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TapState {
    /// Test-Logic-Reset (reached from any state after 5 cycles with `TMS=1`).
    TestLogicReset = 0,
    /// Run-Test/Idle.
    RunTestIdle = 1,
    /// Select-DR-Scan.
    SelectDrScan = 2,
    /// Capture-DR.
    CaptureDr = 3,
    /// Shift-DR.
    ShiftDr = 4,
    /// Exit1-DR.
    Exit1Dr = 5,
    /// Pause-DR.
    PauseDr = 6,
    /// Exit2-DR.
    Exit2Dr = 7,
    /// Update-DR.
    UpdateDr = 8,
    /// Select-IR-Scan.
    SelectIrScan = 9,
    /// Capture-IR.
    CaptureIr = 10,
    /// Shift-IR.
    ShiftIr = 11,
    /// Exit1-IR.
    Exit1Ir = 12,
    /// Pause-IR.
    PauseIr = 13,
    /// Exit2-IR.
    Exit2Ir = 14,
    /// Update-IR.
    UpdateIr = 15,
}

/// Computes the next IEEE 1149.1 TAP state given `state` and `tms`.
#[must_use]
pub const fn tap_step(state: TapState, tms: bool) -> TapState {
    match (state, tms) {
        (TapState::TestLogicReset, false) => TapState::RunTestIdle,
        (TapState::TestLogicReset, true) => TapState::TestLogicReset,
        (TapState::RunTestIdle, false) => TapState::RunTestIdle,
        (TapState::RunTestIdle, true) => TapState::SelectDrScan,
        (TapState::SelectDrScan, false) => TapState::CaptureDr,
        (TapState::SelectDrScan, true) => TapState::SelectIrScan,
        (TapState::CaptureDr, false) => TapState::ShiftDr,
        (TapState::CaptureDr, true) => TapState::Exit1Dr,
        (TapState::ShiftDr, false) => TapState::ShiftDr,
        (TapState::ShiftDr, true) => TapState::Exit1Dr,
        (TapState::Exit1Dr, false) => TapState::PauseDr,
        (TapState::Exit1Dr, true) => TapState::UpdateDr,
        (TapState::PauseDr, false) => TapState::PauseDr,
        (TapState::PauseDr, true) => TapState::Exit2Dr,
        (TapState::Exit2Dr, false) => TapState::ShiftDr,
        (TapState::Exit2Dr, true) => TapState::UpdateDr,
        (TapState::UpdateDr, false) => TapState::RunTestIdle,
        (TapState::UpdateDr, true) => TapState::SelectDrScan,
        (TapState::SelectIrScan, false) => TapState::CaptureIr,
        (TapState::SelectIrScan, true) => TapState::TestLogicReset,
        (TapState::CaptureIr, false) => TapState::ShiftIr,
        (TapState::CaptureIr, true) => TapState::Exit1Ir,
        (TapState::ShiftIr, false) => TapState::ShiftIr,
        (TapState::ShiftIr, true) => TapState::Exit1Ir,
        (TapState::Exit1Ir, false) => TapState::PauseIr,
        (TapState::Exit1Ir, true) => TapState::UpdateIr,
        (TapState::PauseIr, false) => TapState::PauseIr,
        (TapState::PauseIr, true) => TapState::Exit2Ir,
        (TapState::Exit2Ir, false) => TapState::ShiftIr,
        (TapState::Exit2Ir, true) => TapState::UpdateIr,
        (TapState::UpdateIr, false) => TapState::RunTestIdle,
        (TapState::UpdateIr, true) => TapState::SelectDrScan,
    }
}

impl TapState {
    /// Steps this TAP state by one TCK edge with `tms`.
    #[must_use]
    pub const fn step(self, tms: bool) -> Self {
        tap_step(self, tms)
    }

    /// Steps through five `TMS=1` edges, guaranteed to land in [`Self::TestLogicReset`].
    #[must_use]
    pub const fn reset_sequence(self) -> Self {
        let mut s = self;
        let mut i = 0;
        while i < 5 {
            s = tap_step(s, true);
            i += 1;
        }
        s
    }
}

/// ARM Serial Wire Debug (SWD) target port selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SwdPort {
    /// Debug Port (`APnDP = 0`).
    DebugPort = 0,
    /// Access Port (`APnDP = 1`).
    AccessPort = 1,
}

/// SWD 3-bit ACK response decoded from target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwdAck {
    /// `0b001`: transaction accepted.
    Ok,
    /// `0b010`: target busy, retry later.
    Wait,
    /// `0b100`: sticky fault latched on target.
    Fault,
    /// Protocol error or floating line (`0b000`, `0b111`, etc.).
    ProtocolError(u8),
}

impl SwdAck {
    /// Decodes a 3-bit wire ACK value (LSB first).
    #[must_use]
    pub const fn decode(raw: u8) -> Self {
        match raw & 0x7 {
            0b001 => Self::Ok,
            0b010 => Self::Wait,
            0b100 => Self::Fault,
            other => Self::ProtocolError(other),
        }
    }
}

/// Computes even parity bit over the 4 SWD request header control bits
/// `(ap_ndp, r_nw, a2, a3)` as required by the SWD wire protocol.
#[must_use]
pub const fn swd_parity(ap_ndp: bool, r_nw: bool, addr: u8) -> bool {
    let a2 = (addr & 0x04) != 0;
    let a3 = (addr & 0x08) != 0;
    let count = (ap_ndp as u8) + (r_nw as u8) + (a2 as u8) + (a3 as u8);
    (count & 1) != 0
}

/// Validated SWD 8-bit request header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwdRequest {
    /// Target port (`DP` or `AP`).
    pub port: SwdPort,
    /// `true` for read (`RnW = 1`), `false` for write (`RnW = 0`).
    pub is_read: bool,
    /// Word-aligned register address in `0..=0x0C` (low 2 bits must be zero).
    pub addr: u8,
}

impl SwdRequest {
    /// Validates and encodes this SWD request into one wire byte
    /// (`Start=1, APnDP, RnW, A[2:3], Parity, Stop=0, Park=1`).
    #[must_use]
    pub const fn encode_header(self) -> Option<u8> {
        if self.addr > 0x0C || (self.addr & 0x03) != 0 {
            return None;
        }
        let ap_ndp = matches!(self.port, SwdPort::AccessPort);
        let a2 = (self.addr >> 2) & 1;
        let a3 = (self.addr >> 3) & 1;
        let parity = swd_parity(ap_ndp, self.is_read, self.addr) as u8;
        let byte = 1u8
            | ((ap_ndp as u8) << 1)
            | ((self.is_read as u8) << 2)
            | (a2 << 3)
            | (a3 << 4)
            | (parity << 5)
            | (1u8 << 7);
        Some(byte)
    }

    /// Decodes and validates an 8-bit SWD request header byte.
    #[must_use]
    pub const fn decode_header(byte: u8) -> Option<Self> {
        if (byte & 0x01) == 0 || (byte & 0x40) != 0 || (byte & 0x80) == 0 {
            return None;
        }
        let ap_ndp = (byte & 0x02) != 0;
        let is_read = (byte & 0x04) != 0;
        let addr = ((byte >> 3) & 0x03) << 2;
        let got_parity = ((byte >> 5) & 1) != 0;
        if got_parity != swd_parity(ap_ndp, is_read, addr) {
            return None;
        }
        let port = if ap_ndp {
            SwdPort::AccessPort
        } else {
            SwdPort::DebugPort
        };
        Some(Self {
            port,
            is_read,
            addr,
        })
    }
}

/// IEEE 1149.7 (cJTAG) escape sequence selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CjtagEscape {
    /// Deselect escape sequence (`6` TMSC edges while TCKC high).
    Deselect = 6,
    /// Selection escape sequence (`8` TMSC edges while TCKC high).
    Select = 8,
    /// Reset escape sequence (`10` TMSC edges while TCKC high).
    Reset = 10,
}

impl CjtagEscape {
    /// Returns the required TMSC toggle count while TCKC is held high.
    #[must_use]
    pub const fn edge_count(self) -> u8 {
        self as u8
    }
}
