//! Clean-room probe driver catalog and wire-frame codecs for FTDI MPSSE,
//! Xilinx XVC, Altera/Intel USB-Blaster, CMSIS-DAP, Digilent, Gowin, and
//! Lattice probes (`DAB-1451`).

/// Maximum permitted JTAG/SWD shift bit length per transaction (64 Kbit).
pub const MAX_SHIFT_BITS: u32 = 65_536;

/// Hardware validation status for a probe driver backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeHwStatus {
    /// Verified deterministically under host mock probe, Kani, Loom, and Miri.
    MockVerified,
    /// Blocked on absent physical USB/Ethernet debug probe hardware in CI/lab.
    HardwareBlocked,
}

/// Supported hardware debug probe protocol families.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ProbeKind {
    /// Deterministic in-memory mock probe for tests and verification.
    MockProbe = 0,
    /// FTDI MPSSE USB-to-JTAG/SWD engine (FT2232H/FT232H/FT4232H).
    FtdiMpsse = 1,
    /// Xilinx Virtual Cable (`xvcServer_v1.0`) TCP protocol.
    XilinxXvc = 2,
    /// Intel/Altera USB-Blaster bit-bang/byte-shift protocol.
    AlteraUsbBlaster = 3,
    /// ARM CMSIS-DAP v1/v2 HID/bulk debug protocol.
    CmsisDap = 4,
    /// Digilent JTAG-HS/On-Board USB-JTAG adapter.
    Digilent = 5,
    /// Gowin USB-JTAG programming/debug cable.
    Gowin = 6,
    /// Lattice FTDI/HW-USBN programming/debug cable.
    Lattice = 7,
}

/// Static descriptor for one probe driver family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeDriverSpec {
    /// Probe protocol family.
    pub kind: ProbeKind,
    /// Human-readable driver name.
    pub name: &'static str,
    /// Default USB vendor ID (`0` for network/mock transports).
    pub default_vid: u16,
    /// Default USB product ID (`0` for network/mock transports).
    pub default_pid: u16,
    /// Maximum supported TCK/SWCLK frequency in Hz.
    pub max_clock_hz: u32,
    /// `true` if the driver supports ARM SWD natively.
    pub supports_swd: bool,
    /// `true` if the driver supports cJTAG (IEEE 1149.7).
    pub supports_cjtag: bool,
    /// Current hardware verification status.
    pub hw_status: ProbeHwStatus,
}

/// Clean-room catalog of all supported probe drivers (`DAB-1451`).
pub const PROBE_CATALOG: &[ProbeDriverSpec] = &[
    ProbeDriverSpec {
        kind: ProbeKind::MockProbe,
        name: "mock-probe",
        default_vid: 0,
        default_pid: 0,
        max_clock_hz: 100_000_000,
        supports_swd: true,
        supports_cjtag: true,
        hw_status: ProbeHwStatus::MockVerified,
    },
    ProbeDriverSpec {
        kind: ProbeKind::FtdiMpsse,
        name: "ftdi-mpsse",
        default_vid: 0x0403,
        default_pid: 0x6010,
        max_clock_hz: 30_000_000,
        supports_swd: true,
        supports_cjtag: true,
        hw_status: ProbeHwStatus::HardwareBlocked,
    },
    ProbeDriverSpec {
        kind: ProbeKind::XilinxXvc,
        name: "xilinx-xvc",
        default_vid: 0,
        default_pid: 0,
        max_clock_hz: 30_000_000,
        supports_swd: false,
        supports_cjtag: false,
        hw_status: ProbeHwStatus::HardwareBlocked,
    },
    ProbeDriverSpec {
        kind: ProbeKind::AlteraUsbBlaster,
        name: "altera-usb-blaster",
        default_vid: 0x09FB,
        default_pid: 0x6001,
        max_clock_hz: 12_000_000,
        supports_swd: false,
        supports_cjtag: false,
        hw_status: ProbeHwStatus::HardwareBlocked,
    },
    ProbeDriverSpec {
        kind: ProbeKind::CmsisDap,
        name: "cmsis-dap",
        default_vid: 0x0D28,
        default_pid: 0x0204,
        max_clock_hz: 20_000_000,
        supports_swd: true,
        supports_cjtag: true,
        hw_status: ProbeHwStatus::HardwareBlocked,
    },
    ProbeDriverSpec {
        kind: ProbeKind::Digilent,
        name: "digilent-jtag",
        default_vid: 0x0403,
        default_pid: 0x6014,
        max_clock_hz: 30_000_000,
        supports_swd: false,
        supports_cjtag: false,
        hw_status: ProbeHwStatus::HardwareBlocked,
    },
    ProbeDriverSpec {
        kind: ProbeKind::Gowin,
        name: "gowin-jtag",
        default_vid: 0x0403,
        default_pid: 0x6010,
        max_clock_hz: 15_000_000,
        supports_swd: false,
        supports_cjtag: false,
        hw_status: ProbeHwStatus::HardwareBlocked,
    },
    ProbeDriverSpec {
        kind: ProbeKind::Lattice,
        name: "lattice-jtag",
        default_vid: 0x0403,
        default_pid: 0x6010,
        max_clock_hz: 15_000_000,
        supports_swd: false,
        supports_cjtag: false,
        hw_status: ProbeHwStatus::HardwareBlocked,
    },
];

/// Errors returned by probe wire-frame codecs or debug probe operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeError {
    /// Requested shift length is zero or exceeds [`MAX_SHIFT_BITS`].
    InvalidShiftLength,
    /// Wire command frame is malformed or truncated.
    MalformedFrame,
    /// Physical probe is disconnected or absent (`[hardware-blocked]`).
    Disconnected,
    /// SWD parity or ACK fault detected.
    ParityOrAckFault,
    /// Operation timed out waiting for target response.
    Timeout,
    /// Session latch is busy or faulted.
    SessionBusy,
}

/// Encodes an FTDI MPSSE clock-data-to-TMS command (`0x4B` LSB-first, read TDO).
///
/// `num_bits` must be in `1..=7`. `tms_bits` holds the TMS bits in LSB order;
/// bit 7 carries the TDI state held during the TMS shift.
#[must_use]
pub const fn encode_mpsse_tms_cmd(num_bits: u8, tms_bits: u8, tdi_level: bool) -> Option<[u8; 3]> {
    if num_bits == 0 || num_bits > 7 {
        return None;
    }
    let payload = (tms_bits & 0x7F) | ((tdi_level as u8) << 7);
    Some([0x4B, num_bits - 1, payload])
}

/// Encodes a Xilinx Virtual Cable (`shift:`) 10-byte command header
/// (`b"shift:"` + little-endian `u32` bit count).
#[must_use]
pub const fn encode_xvc_shift_header(num_bits: u32) -> Option<[u8; 10]> {
    if num_bits == 0 || num_bits > MAX_SHIFT_BITS {
        return None;
    }
    let le = num_bits.to_le_bytes();
    Some([
        b's', b'h', b'i', b'f', b't', b':', le[0], le[1], le[2], le[3],
    ])
}

/// Decodes and validates a Xilinx Virtual Cable (`shift:`) command header,
/// returning `(num_bits, byte_len_per_vector)`.
pub const fn decode_xvc_shift_header(header: &[u8]) -> Result<(u32, usize), ProbeError> {
    if header.len() < 10 {
        return Err(ProbeError::MalformedFrame);
    }
    if header[0] != b's'
        || header[1] != b'h'
        || header[2] != b'i'
        || header[3] != b'f'
        || header[4] != b't'
        || header[5] != b':'
    {
        return Err(ProbeError::MalformedFrame);
    }
    let num_bits = u32::from_le_bytes([header[6], header[7], header[8], header[9]]);
    if num_bits == 0 || num_bits > MAX_SHIFT_BITS {
        return Err(ProbeError::InvalidShiftLength);
    }
    let byte_len = num_bits.div_ceil(8) as usize;
    Ok((num_bits, byte_len))
}

/// Encodes an Intel/Altera USB-Blaster byte-shift header (`0xC0 | count` with TDO read).
#[must_use]
pub const fn encode_usb_blaster_byte_cmd(num_bytes: u8) -> Option<u8> {
    if num_bytes == 0 || num_bytes > 63 {
        return None;
    }
    Some(0xC0 | num_bytes)
}

/// Encodes a 2-byte ARM CMSIS-DAP `DAP_Info` command for `info_id`.
#[must_use]
pub const fn encode_cmsis_dap_swd_info(info_id: u8) -> [u8; 2] {
    [0x00, info_id]
}
