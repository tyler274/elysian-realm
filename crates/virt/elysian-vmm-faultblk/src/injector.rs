//! Deterministic block fault injector (`EIO`, lost-flush, torn-sector partial
//! writes, and mid-write power-cut snapshot rollback) composing with
//! [`elysian_fault_lab`].

use alloc::vec;
use alloc::vec::Vec;

use elysian_fault_lab::{
    BlkdebugOp, BlkdebugRule, FaultLabError, MAX_BLKDEBUG_RULES, PowerCutPoint,
    should_inject_fault, validate_blkdebug_rule, validate_power_cut_replay,
};

use crate::state::{AtomicFaultBlkState, FaultBlkPhase};

/// Canonical 512-byte virtual block sector size.
pub const SECTOR_SIZE: usize = 512;

/// Maximum number of active injector rules per [`FaultBlkDevice`].
pub const MAX_INJECTOR_RULES: usize = MAX_BLKDEBUG_RULES;

/// Maximum torn-sector partial write prefix (`511` bytes).
pub const MAX_TORN_PREFIX_BYTES: usize = SECTOR_SIZE - 1;

/// Default Linux `EIO` errno value.
const DEFAULT_EIO: u16 = 5;

/// Fault behavior applied when a validated [`BlkdebugRule`] triggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultMode {
    /// Fail the I/O with the rule's configured `errno` (for example `EIO = 5`).
    IoError,
    /// Silently drop uncommitted dirty state on flush while returning `Ok(())`,
    /// exposing missing durability on a subsequent power-cut rollback.
    LostFlush,
    /// Write only `prefix_bytes` (`1..=511`) of the first targeted sector, then
    /// return [`FaultBlkError::TornWrite`].
    TornSector {
        /// Number of bytes written before power/device failure (`1..=511`).
        prefix_bytes: u16,
    },
    /// Roll back working storage immediately to the last durable snapshot and
    /// enter [`FaultBlkPhase::Cut`].
    PowerCut,
}

/// Validated fault-injection rule combining [`BlkdebugRule`] and [`FaultMode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultBlkRule {
    /// Base `elysian-fault-lab` rule (operation, errno, bps probability, LBA range).
    pub base: BlkdebugRule,
    /// Concrete block fault semantics injected on trigger.
    pub mode: FaultMode,
}

/// Errors returned by virtual block operations and fault injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultBlkError {
    /// Requested buffer length was not a multiple of [`SECTOR_SIZE`].
    UnalignedLength,
    /// Sector offset plus sector count overflowed or exceeded disk capacity.
    OutOfBounds,
    /// Torn-sector prefix was `0` or exceeded [`MAX_TORN_PREFIX_BYTES`].
    InvalidTornPrefix,
    /// Injector rule list reached [`MAX_INJECTOR_RULES`].
    TooManyRules,
    /// Device is in [`FaultBlkPhase::Cut`] or [`FaultBlkPhase::Aborted`].
    DeviceUnavailable,
    /// Deterministic `EIO` (or configured errno) was injected.
    InjectedIoError {
        /// Positive errno reported to the guest/driver.
        errno: u16,
    },
    /// Deterministic torn-sector write persisted only a partial prefix.
    TornWrite {
        /// Exact byte prefix committed to the working image before failure.
        bytes_written: usize,
        /// Positive errno reported to the caller.
        errno: u16,
    },
    /// Simulated hard power-cut rolled back working state to durable snapshot.
    PowerCutTriggered,
    /// Underlying `elysian-fault-lab` validator or state machine rejected the call.
    Lab(FaultLabError),
}

impl From<FaultLabError> for FaultBlkError {
    fn from(err: FaultLabError) -> Self {
        Self::Lab(err)
    }
}

/// Validates a torn-sector partial write prefix (`1..=511` bytes).
#[inline]
pub const fn validate_torn_prefix(prefix_bytes: u16) -> Result<(), FaultBlkError> {
    if prefix_bytes == 0 || (prefix_bytes as usize) > MAX_TORN_PREFIX_BYTES {
        return Err(FaultBlkError::InvalidTornPrefix);
    }
    Ok(())
}

/// Validates a [`FaultBlkRule`] against `elysian-fault-lab` bounds and torn
/// prefix constraints.
pub const fn validate_fault_rule(rule: &FaultBlkRule) -> Result<(), FaultBlkError> {
    if let Err(err) = validate_blkdebug_rule(&rule.base) {
        return Err(FaultBlkError::Lab(err));
    }
    match rule.mode {
        FaultMode::TornSector { prefix_bytes } => {
            if !matches!(rule.base.op, BlkdebugOp::Write) {
                return Err(FaultBlkError::InvalidTornPrefix);
            }
            validate_torn_prefix(prefix_bytes)
        }
        FaultMode::LostFlush => {
            if !matches!(rule.base.op, BlkdebugOp::Flush) {
                return Err(FaultBlkError::Lab(FaultLabError::InvalidTransition));
            }
            Ok(())
        }
        FaultMode::IoError | FaultMode::PowerCut => Ok(()),
    }
}

/// Checks whether `[lba, lba + sector_count)` lies completely inside `capacity`.
#[inline]
pub const fn sector_range_in_bounds(lba: u64, sector_count: u64, capacity: u64) -> bool {
    match lba.checked_add(sector_count) {
        Some(end) => end <= capacity,
        None => false,
    }
}

/// Checks whether two non-empty half-open sector ranges overlap.
#[inline]
const fn ranges_overlap(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> bool {
    let Some(a_end) = a_start.checked_add(a_len) else {
        return false;
    };
    let Some(b_end) = b_start.checked_add(b_len) else {
        return false;
    };
    a_start < b_end && b_start < a_end
}

/// Minimal synchronous block-device contract shared by fault injectors and VMM
/// storage models.
pub trait BlockDevice {
    /// Total addressable capacity in 512-byte sectors.
    fn capacity_sectors(&self) -> u64;

    /// Reads `buf.len() / 512` contiguous sectors starting at `lba`.
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), FaultBlkError>;

    /// Writes `buf.len() / 512` contiguous sectors starting at `lba`.
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), FaultBlkError>;

    /// Commits volatile writes to durable backing storage.
    fn flush(&mut self) -> Result<(), FaultBlkError>;
}

/// Snapshot-backed in-memory block disk supporting atomic flush commits and
/// power-cut rollback to the last durable checkpoint.
#[derive(Debug, Clone)]
pub struct MemBlockDisk {
    working: Vec<u8>,
    durable: Vec<u8>,
    sectors: u64,
    seq_id: u64,
    checkpoint_seq: u64,
    dirty_sectors: u64,
}

impl MemBlockDisk {
    /// Allocates a zero-initialized disk with `sectors` 512-byte sectors.
    pub fn new(sectors: u64) -> Result<Self, FaultBlkError> {
        let len_u64 = sectors
            .checked_mul(SECTOR_SIZE as u64)
            .ok_or(FaultBlkError::OutOfBounds)?;
        let len = usize::try_from(len_u64).map_err(|_| FaultBlkError::OutOfBounds)?;
        Ok(Self {
            working: vec![0u8; len],
            durable: vec![0u8; len],
            sectors,
            seq_id: 0,
            checkpoint_seq: 0,
            dirty_sectors: 0,
        })
    }

    /// Returns the durable snapshot bytes.
    #[must_use]
    pub fn durable_bytes(&self) -> &[u8] {
        &self.durable
    }

    /// Returns the working (possibly uncommitted) bytes.
    #[must_use]
    pub fn working_bytes(&self) -> &[u8] {
        &self.working
    }

    /// Captures the current [`PowerCutPoint`] for replay verification.
    #[must_use]
    pub const fn power_cut_point(&self) -> PowerCutPoint {
        PowerCutPoint {
            seq_id: self.seq_id,
            checkpoint_seq: self.checkpoint_seq,
            dirty_sectors: self.dirty_sectors,
        }
    }

    /// Discards uncommitted working writes by restoring the durable snapshot.
    pub fn rollback_to_durable(&mut self) {
        self.working.copy_from_slice(&self.durable);
        self.dirty_sectors = 0;
    }

    /// Applies a deterministic torn write of `prefix_bytes` at `lba`.
    fn write_torn_prefix(&mut self, lba: u64, data: &[u8], prefix_bytes: usize) {
        let start = (lba as usize) * SECTOR_SIZE;
        let end = start + prefix_bytes;
        self.working[start..end].copy_from_slice(&data[..prefix_bytes]);
        self.seq_id = self.seq_id.saturating_add(1);
        self.dirty_sectors = self.dirty_sectors.saturating_add(1);
    }

    fn byte_span(&self, lba: u64, byte_len: usize) -> Result<(usize, usize, u64), FaultBlkError> {
        if !byte_len.is_multiple_of(SECTOR_SIZE) {
            return Err(FaultBlkError::UnalignedLength);
        }
        let sector_count = (byte_len / SECTOR_SIZE) as u64;
        if !sector_range_in_bounds(lba, sector_count, self.sectors) {
            return Err(FaultBlkError::OutOfBounds);
        }
        let start = (lba as usize)
            .checked_mul(SECTOR_SIZE)
            .ok_or(FaultBlkError::OutOfBounds)?;
        let end = start
            .checked_add(byte_len)
            .ok_or(FaultBlkError::OutOfBounds)?;
        Ok((start, end, sector_count))
    }
}

impl BlockDevice for MemBlockDisk {
    fn capacity_sectors(&self) -> u64 {
        self.sectors
    }

    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), FaultBlkError> {
        let (start, end, _) = self.byte_span(lba, buf.len())?;
        buf.copy_from_slice(&self.working[start..end]);
        Ok(())
    }

    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), FaultBlkError> {
        let (start, end, count) = self.byte_span(lba, buf.len())?;
        self.working[start..end].copy_from_slice(buf);
        self.seq_id = self.seq_id.saturating_add(1);
        self.dirty_sectors = self.dirty_sectors.saturating_add(count);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), FaultBlkError> {
        self.durable.copy_from_slice(&self.working);
        self.checkpoint_seq = self.seq_id;
        self.dirty_sectors = 0;
        Ok(())
    }
}

/// Deterministic fault-injecting virtual block device with rollback snapshots
/// and lock-free budget/abort state.
pub struct FaultBlkDevice {
    disk: MemBlockDisk,
    rules: Vec<FaultBlkRule>,
    retired: Vec<bool>,
    state: AtomicFaultBlkState,
    rng_state: u64,
    active_epoch: u32,
}

impl FaultBlkDevice {
    /// Creates a new fault injector wrapping `disk` with a deterministic PRNG
    /// `seed` and fault budget clamped to `1..=MAX_FAULT_BUDGET`.
    #[must_use]
    pub fn new(disk: MemBlockDisk, seed: u64, budget: u32) -> Self {
        let non_zero_seed = if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        };
        Self {
            disk,
            rules: Vec::new(),
            retired: Vec::new(),
            state: AtomicFaultBlkState::new(budget),
            rng_state: non_zero_seed,
            active_epoch: 0,
        }
    }

    /// Registers a validated [`FaultBlkRule`].
    pub fn add_rule(&mut self, rule: FaultBlkRule) -> Result<(), FaultBlkError> {
        validate_fault_rule(&rule)?;
        if self.rules.len() >= MAX_INJECTOR_RULES {
            return Err(FaultBlkError::TooManyRules);
        }
        self.rules.push(rule);
        self.retired.push(false);
        Ok(())
    }

    /// Returns a reference to the backing [`MemBlockDisk`].
    #[must_use]
    pub const fn disk(&self) -> &MemBlockDisk {
        &self.disk
    }

    /// Returns the atomic lifecycle state snapshot `(phase, epoch, injected)`.
    #[must_use]
    pub fn state_snapshot(&self) -> (FaultBlkPhase, u32, u32) {
        self.state.snapshot()
    }

    /// Returns the current [`PowerCutPoint`].
    #[must_use]
    pub const fn power_cut_point(&self) -> PowerCutPoint {
        self.disk.power_cut_point()
    }

    /// Validates post-power-cut replay monotonicity via [`elysian_fault_lab`].
    pub const fn verify_replay(&self, replayed_seq: u64) -> Result<(), FaultBlkError> {
        match validate_power_cut_replay(self.disk.power_cut_point(), replayed_seq) {
            Ok(()) => Ok(()),
            Err(err) => Err(FaultBlkError::Lab(err)),
        }
    }

    /// Simulates an immediate hard power-cut, rolling working storage back to
    /// the last durable snapshot and entering [`FaultBlkPhase::Cut`].
    pub fn inject_power_cut(&mut self) -> Result<(), FaultBlkError> {
        self.state.trigger_power_cut(self.active_epoch)?;
        self.disk.rollback_to_durable();
        Ok(())
    }

    /// Resumes I/O after a simulated power-cut on a fresh monotonic epoch.
    pub fn reboot_after_cut(&mut self) -> Result<u32, FaultBlkError> {
        let next_epoch = self.state.resume_after_cut()?;
        self.active_epoch = next_epoch;
        Ok(next_epoch)
    }

    /// Transitions the device into the absorbing [`FaultBlkPhase::Aborted`] state.
    pub fn abort(&self) {
        let _ = self.state.abort();
    }

    /// Generates a deterministic basis-point roll in `0..10_000`.
    fn next_roll_bps(&mut self) -> u16 {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x;
        (x % 10_000) as u16
    }

    fn ensure_active(&self) -> Result<(), FaultBlkError> {
        let (phase, epoch, _) = self.state.snapshot();
        if phase != FaultBlkPhase::Active || epoch != self.active_epoch {
            return Err(FaultBlkError::DeviceUnavailable);
        }
        Ok(())
    }

    fn match_rule(&mut self, op: BlkdebugOp, lba: u64, sectors: u64) -> Option<FaultBlkRule> {
        for idx in 0..self.rules.len() {
            if self.retired[idx] {
                continue;
            }
            let rule = self.rules[idx];
            if rule.base.op != op {
                continue;
            }
            if op != BlkdebugOp::Flush
                && !ranges_overlap(lba, sectors, rule.base.sector_start, rule.base.sector_len)
            {
                continue;
            }
            let roll = self.next_roll_bps();
            if !should_inject_fault(&rule.base, roll) {
                continue;
            }
            if self.state.try_consume_fault(self.active_epoch).is_err() {
                return None;
            }
            if rule.base.once {
                self.retired[idx] = true;
            }
            return Some(rule);
        }
        None
    }
}

impl BlockDevice for FaultBlkDevice {
    fn capacity_sectors(&self) -> u64 {
        self.disk.capacity_sectors()
    }

    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), FaultBlkError> {
        self.ensure_active()?;
        let (_, _, count) = self.disk.byte_span(lba, buf.len())?;
        if let Some(rule) = self.match_rule(BlkdebugOp::Read, lba, count) {
            return match rule.mode {
                FaultMode::PowerCut => {
                    self.inject_power_cut()?;
                    Err(FaultBlkError::PowerCutTriggered)
                }
                _ => Err(FaultBlkError::InjectedIoError {
                    errno: rule.base.errno,
                }),
            };
        }
        self.disk.read_sectors(lba, buf)
    }

    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), FaultBlkError> {
        self.ensure_active()?;
        let (_, _, count) = self.disk.byte_span(lba, buf.len())?;
        if count > 0
            && let Some(rule) = self.match_rule(BlkdebugOp::Write, lba, count)
        {
            return match rule.mode {
                FaultMode::IoError => Err(FaultBlkError::InjectedIoError {
                    errno: rule.base.errno,
                }),
                FaultMode::TornSector { prefix_bytes } => {
                    let prefix = prefix_bytes as usize;
                    self.disk.write_torn_prefix(lba, buf, prefix);
                    Err(FaultBlkError::TornWrite {
                        bytes_written: prefix,
                        errno: rule.base.errno,
                    })
                }
                FaultMode::PowerCut => {
                    self.inject_power_cut()?;
                    Err(FaultBlkError::PowerCutTriggered)
                }
                FaultMode::LostFlush => Err(FaultBlkError::InjectedIoError { errno: DEFAULT_EIO }),
            };
        }
        self.disk.write_sectors(lba, buf)
    }

    fn flush(&mut self) -> Result<(), FaultBlkError> {
        self.ensure_active()?;
        if let Some(rule) = self.match_rule(BlkdebugOp::Flush, 0, 1) {
            return match rule.mode {
                FaultMode::LostFlush => Ok(()),
                FaultMode::PowerCut => {
                    self.inject_power_cut()?;
                    Err(FaultBlkError::PowerCutTriggered)
                }
                _ => Err(FaultBlkError::InjectedIoError {
                    errno: rule.base.errno,
                }),
            };
        }
        self.disk.flush()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn rule(op: BlkdebugOp, start: u64, len: u64, mode: FaultMode, once: bool) -> FaultBlkRule {
        FaultBlkRule {
            base: BlkdebugRule {
                op,
                errno: 5,
                probability_bps: 10_000,
                sector_start: start,
                sector_len: len,
                once,
                immediately: true,
            },
            mode,
        }
    }

    #[test]
    fn write_eio_leaves_sector_unchanged() {
        let disk = MemBlockDisk::new(8).expect("disk");
        let mut dev = FaultBlkDevice::new(disk, 42, 8);
        dev.add_rule(rule(BlkdebugOp::Write, 2, 1, FaultMode::IoError, true))
            .expect("rule");
        let payload = [0xABu8; SECTOR_SIZE];
        assert_eq!(
            dev.write_sectors(2, &payload),
            Err(FaultBlkError::InjectedIoError { errno: 5 })
        );
        let mut out = [0u8; SECTOR_SIZE];
        dev.read_sectors(2, &mut out).expect("read");
        assert_eq!(out, [0u8; SECTOR_SIZE]);
        // Auto-retired after once=true.
        dev.write_sectors(2, &payload).expect("retry");
        dev.read_sectors(2, &mut out).expect("read2");
        assert_eq!(out, payload);
    }

    #[test]
    fn torn_sector_writes_exact_prefix() {
        let disk = MemBlockDisk::new(8).expect("disk");
        let mut dev = FaultBlkDevice::new(disk, 99, 8);
        dev.add_rule(rule(
            BlkdebugOp::Write,
            1,
            1,
            FaultMode::TornSector { prefix_bytes: 137 },
            true,
        ))
        .expect("rule");
        let payload = [0xCDu8; SECTOR_SIZE];
        assert_eq!(
            dev.write_sectors(1, &payload),
            Err(FaultBlkError::TornWrite {
                bytes_written: 137,
                errno: 5
            })
        );
        let mut out = [0u8; SECTOR_SIZE];
        dev.read_sectors(1, &mut out).expect("read");
        assert_eq!(&out[..137], &[0xCDu8; 137]);
        assert_eq!(&out[137..], &[0u8; SECTOR_SIZE - 137]);
    }

    #[test]
    fn lost_flush_and_power_cut_rollback_to_durable() {
        let disk = MemBlockDisk::new(8).expect("disk");
        let mut dev = FaultBlkDevice::new(disk, 7, 8);
        let durable_data = [0x11u8; SECTOR_SIZE];
        dev.write_sectors(0, &durable_data).expect("w0");
        dev.flush().expect("flush0");

        dev.add_rule(rule(BlkdebugOp::Flush, 0, 1, FaultMode::LostFlush, true))
            .expect("rule");
        let volatile_data = [0x99u8; SECTOR_SIZE];
        dev.write_sectors(0, &volatile_data).expect("w1");
        // Returns Ok(()) without persisting to durable snapshot.
        dev.flush().expect("lost flush");
        assert_eq!(dev.power_cut_point().dirty_sectors, 1);

        dev.inject_power_cut().expect("cut");
        assert_eq!(dev.state_snapshot().0, FaultBlkPhase::Cut);
        let new_epoch = dev.reboot_after_cut().expect("reboot");
        assert_eq!(new_epoch, 1);

        let mut out = [0u8; SECTOR_SIZE];
        dev.read_sectors(0, &mut out).expect("read after cut");
        assert_eq!(out, durable_data);
        dev.verify_replay(dev.power_cut_point().checkpoint_seq)
            .expect("replay ok");
    }

    #[test]
    fn mid_write_power_cut_rule_rolls_back_and_rejects_further_io() {
        let disk = MemBlockDisk::new(8).expect("disk");
        let mut dev = FaultBlkDevice::new(disk, 123, 4);
        dev.write_sectors(3, &[0x22u8; SECTOR_SIZE]).expect("w");
        dev.flush().expect("f");
        dev.write_sectors(3, &[0x44u8; SECTOR_SIZE]).expect("dirty");
        dev.add_rule(rule(BlkdebugOp::Write, 3, 1, FaultMode::PowerCut, true))
            .expect("rule");
        assert_eq!(
            dev.write_sectors(3, &[0x55u8; SECTOR_SIZE]),
            Err(FaultBlkError::PowerCutTriggered)
        );
        let mut out = [0u8; SECTOR_SIZE];
        assert_eq!(
            dev.read_sectors(3, &mut out),
            Err(FaultBlkError::DeviceUnavailable)
        );
        dev.reboot_after_cut().expect("reboot");
        dev.read_sectors(3, &mut out).expect("read");
        assert_eq!(out, [0x22u8; SECTOR_SIZE]);
    }
}
