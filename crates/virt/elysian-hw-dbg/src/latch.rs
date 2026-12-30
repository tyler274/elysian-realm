//! Lock-free single-word hardware debug run-control latch (`DAB-1451`).
//!
//! Packs `(state: 3 bits, epoch: 61 bits)` into one `AtomicU64` so concurrent
//! Zed DAP requests, CoreSight cross-triggers, and clock-step paths never tear.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Debug target run-control state stored inside [`AtomicDebugRunLatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DebugRunState {
    /// Target clock cleanly halted and accepting single-step or register reads.
    Halted = 0,
    /// Target clock running freely.
    Running = 1,
    /// Single glitch-free clock step in progress.
    Stepping = 2,
    /// Hardware ILA/CoreSight trigger latched; target halting.
    Triggered = 3,
    /// Absorbing fault state pending explicit reset recovery.
    Faulted = 4,
}

impl DebugRunState {
    const fn from_bits(bits: u8) -> Self {
        match bits & 0x7 {
            1 => Self::Running,
            2 => Self::Stepping,
            3 => Self::Triggered,
            4 => Self::Faulted,
            _ => Self::Halted,
        }
    }
}

/// Errors produced by [`AtomicDebugRunLatch`] transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DebugLatchError {
    /// Operation disallowed in the current run state.
    InvalidState,
    /// Monotonic epoch reached [`MAX_DBG_EPOCH`].
    EpochExhausted,
}

/// Bitmask for the 3-bit [`DebugRunState`] field.
pub const DBG_STATE_MASK: u64 = 0x7;
/// Bit shift for the 61-bit monotonic epoch.
pub const DBG_EPOCH_SHIFT: u32 = 3;
/// Maximum representable 61-bit monotonic epoch.
pub const MAX_DBG_EPOCH: u64 = 0x1FFF_FFFF_FFFF_FFFF;

/// Packs `(state, epoch)` into one atomic word.
#[inline]
#[must_use]
pub const fn pack_debug_word(state: DebugRunState, epoch: u64) -> u64 {
    ((epoch & MAX_DBG_EPOCH) << DBG_EPOCH_SHIFT) | (state as u64)
}

/// Unpacks one atomic word into `(state, epoch)`.
#[inline]
#[must_use]
pub const fn unpack_debug_word(word: u64) -> (DebugRunState, u64) {
    (
        DebugRunState::from_bits((word & DBG_STATE_MASK) as u8),
        word >> DBG_EPOCH_SHIFT,
    )
}

/// Single-word lock-free run-control latch for hardware debugging.
pub struct AtomicDebugRunLatch {
    word: AtomicU64,
}

impl Default for AtomicDebugRunLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicDebugRunLatch {
    /// Creates a `Halted` latch at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates a `Halted` latch at epoch `0` under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Returns a coherent `(state, epoch)` snapshot.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (DebugRunState, u64) {
        unpack_debug_word(self.word.load(Ordering::Acquire))
    }

    /// Transitions `Halted -> Stepping` atomically for one glitch-free step.
    pub fn try_begin_step(&self) -> Result<u64, DebugLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, epoch) = unpack_debug_word(cur);
            if state != DebugRunState::Halted {
                return Err(DebugLatchError::InvalidState);
            }
            let next = pack_debug_word(DebugRunState::Stepping, epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(epoch),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Transitions `Halted -> Running` atomically.
    pub fn try_resume(&self) -> Result<u64, DebugLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, epoch) = unpack_debug_word(cur);
            if state != DebugRunState::Halted {
                return Err(DebugLatchError::InvalidState);
            }
            if epoch >= MAX_DBG_EPOCH {
                return Err(DebugLatchError::EpochExhausted);
            }
            let next_epoch = epoch + 1;
            let next = pack_debug_word(DebugRunState::Running, next_epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_epoch),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Transitions `Running | Stepping | Triggered -> Halted`.
    pub fn halt(&self) -> Result<u64, DebugLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, epoch) = unpack_debug_word(cur);
            if state == DebugRunState::Faulted {
                return Err(DebugLatchError::InvalidState);
            }
            let next = pack_debug_word(DebugRunState::Halted, epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(epoch),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Absorbing fault latch: forces `Faulted` until explicit recovery.
    pub fn latch_fault(&self) -> u64 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (_, epoch) = unpack_debug_word(cur);
            let next = pack_debug_word(DebugRunState::Faulted, epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return epoch,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Recovers `Faulted -> Halted`, advancing epoch monotonically.
    pub fn recover_halted(&self) -> Result<u64, DebugLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, epoch) = unpack_debug_word(cur);
            if state != DebugRunState::Faulted {
                return Err(DebugLatchError::InvalidState);
            }
            if epoch >= MAX_DBG_EPOCH {
                return Err(DebugLatchError::EpochExhausted);
            }
            let next_epoch = epoch + 1;
            let next = pack_debug_word(DebugRunState::Halted, next_epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_epoch),
                Err(actual) => cur = actual,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(loom))]
    use super::*;
    use crate::cross_trigger::{CrossTriggerMatrix, CrossTriggerRoute, TriggerEndpoint};
    use crate::dap::{DapCommand, DapError, encode_dap_frame, parse_dap_frame, parse_dap_request};
    use crate::discovery::{
        BsdlCell, BsdlDirection, FrameReadbackRequest, discover_tap_chain, validate_bsdl_cells,
        validate_frame_readback,
    };
    use crate::ila_vio::{
        ClockStepController, DebugBusKind, IlaConfig, IlaCore, VioCore, emit_ila_rtl_stub,
    };
    use elysian_probe::mock::{MockDebugProbe, MockTapDevice};

    #[test]
    fn discovers_multi_tap_chain_and_validates_bsdl_and_readback() {
        let mut probe = MockDebugProbe::new(alloc::vec![
            MockTapDevice {
                idcode: 0x1471_0093,
                ir_len: 12
            },
            MockTapDevice {
                idcode: 0x5BA0_0477,
                ir_len: 4
            },
        ]);
        let taps = discover_tap_chain(&mut probe, 2).unwrap();
        assert_eq!(taps.len(), 2);
        assert_eq!(taps[0].idcode, 0x1471_0093);
        assert_eq!(taps[1].idcode, 0x5BA0_0477);

        let cells = [
            BsdlCell {
                cell_index: 0,
                direction: BsdlDirection::Input,
                safe_value: 0,
            },
            BsdlCell {
                cell_index: 1,
                direction: BsdlDirection::Output,
                safe_value: 1,
            },
        ];
        assert!(validate_bsdl_cells(&cells).is_ok());
        assert!(validate_frame_readback(&FrameReadbackRequest {
            frame_addr: 0x100,
            byte_len: 4096,
            read_only: true,
            non_destructive: true,
        }));
        assert!(!validate_frame_readback(&FrameReadbackRequest {
            frame_addr: 0x100,
            byte_len: 4096,
            read_only: false,
            non_destructive: true,
        }));
    }

    #[test]
    fn ila_vio_clock_step_and_rtl_stub() {
        let cfg = IlaConfig {
            bus: DebugBusKind::Axi4Lite,
            depth: 16,
            probe_width: 32,
            trigger_value: 0xDEAD,
            trigger_mask: 0xFFFF,
        };
        let mut ila = IlaCore::new(cfg).unwrap();
        ila.arm();
        assert!(!ila.sample(0x0001));
        assert!(ila.sample(0xDEAD));
        assert!(ila.is_triggered());
        assert_eq!(ila.dump_chronological(), alloc::vec![0x0001, 0xDEAD]);

        let mut vio = VioCore::new(2, 2).unwrap();
        assert!(vio.set_input(0, 0x42));
        assert_eq!(vio.get_input(0), Some(0x42));
        assert!(vio.write_output(1, 0x99));
        assert_eq!(vio.read_output(1), Some(0x99));

        let mut clk = ClockStepController::new();
        assert_eq!(clk.single_step(), Some(1));
        clk.set_breakpoint(Some(3));
        clk.resume();
        assert!(!clk.tick());
        assert!(clk.tick());
        assert!(clk.is_halted());

        let rtl = emit_ila_rtl_stub("elysian_ila_top", &cfg).unwrap();
        assert!(rtl.contains("module elysian_ila_top"));
        assert!(emit_ila_rtl_stub("bad;inject", &cfg).is_none());
    }

    #[test]
    fn cross_trigger_prevents_feedback_loop() {
        let mut matrix = CrossTriggerMatrix::new();
        assert!(matrix.configure_route(CrossTriggerRoute {
            channel: 0,
            source: TriggerEndpoint::PlIla,
            dest: TriggerEndpoint::ArmCoreSight,
            enabled: true,
        }));
        assert!(!matrix.configure_route(CrossTriggerRoute {
            channel: 1,
            source: TriggerEndpoint::PlIla,
            dest: TriggerEndpoint::PlIla,
            enabled: true,
        }));
        assert_eq!(
            matrix.fire(0, TriggerEndpoint::PlIla),
            Some(TriggerEndpoint::ArmCoreSight)
        );
        // Second fire blocked until acknowledged.
        assert_eq!(matrix.fire(0, TriggerEndpoint::PlIla), None);
        assert!(matrix.acknowledge(0));
        assert_eq!(
            matrix.fire(0, TriggerEndpoint::PlIla),
            Some(TriggerEndpoint::ArmCoreSight)
        );
    }

    #[test]
    fn dap_frame_codec_and_request_parser() {
        let json = r#"{"seq":7,"type":"request","command":"next"}"#;
        let frame = encode_dap_frame(json).unwrap();
        let (body, consumed) = parse_dap_frame(frame.as_bytes()).unwrap();
        assert_eq!(consumed, frame.len());
        let req = parse_dap_request(body).unwrap();
        assert_eq!(req.seq, 7);
        assert_eq!(req.command, DapCommand::Next);

        assert_eq!(
            parse_dap_frame(b"Content-Length: 999999\r\n\r\n{}"),
            Err(DapError::FrameTooLarge)
        );
        assert_eq!(
            parse_dap_request(r#"{"seq":1,"command":"exec"}"#),
            Err(DapError::UnsupportedCommand)
        );
    }

    #[cfg(not(loom))]
    #[test]
    fn debug_run_latch_lifecycle() {
        let latch = AtomicDebugRunLatch::new();
        assert_eq!(latch.try_begin_step().unwrap(), 0);
        assert!(latch.try_resume().is_err());
        latch.halt().unwrap();
        let e = latch.try_resume().unwrap();
        assert_eq!(e, 1);
        assert_eq!(latch.latch_fault(), 1);
        assert_eq!(latch.recover_halted().unwrap(), 2);
    }
}
