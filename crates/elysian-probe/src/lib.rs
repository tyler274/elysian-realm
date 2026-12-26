//! Clean-room pure-safe `#![no_std]` (`+ alloc`) JTAG/SWD/cJTAG state machine,
//! probe wire-frame codecs, lock-free session latch, and deterministic mock
//! probe (`DAB-1451`, Milestone M27.7).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod drivers;
pub mod latch;
pub mod mock;
pub mod tap;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use drivers::{
    MAX_SHIFT_BITS, PROBE_CATALOG, ProbeDriverSpec, ProbeError, ProbeHwStatus, ProbeKind,
    decode_xvc_shift_header, encode_cmsis_dap_swd_info, encode_mpsse_tms_cmd,
    encode_usb_blaster_byte_cmd, encode_xvc_shift_header,
};
pub use latch::{
    AtomicProbeSessionLatch, MAX_PROBE_EPOCH, MAX_PROBE_OWNER, PROBE_EPOCH_SHIFT, PROBE_OWNER_MASK,
    PROBE_OWNER_SHIFT, PROBE_STATE_MASK, ProbeLatchError, ProbeLatchState, pack_probe_word,
    unpack_probe_word,
};
pub use mock::{DebugProbe, MockDebugProbe, MockProbeFault, MockTapDevice};
pub use tap::{CjtagEscape, SwdAck, SwdPort, SwdRequest, TapState, swd_parity, tap_step};
