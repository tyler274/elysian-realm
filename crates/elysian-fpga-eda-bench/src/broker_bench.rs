//! FPGA PR broker slot transition framing and accelerator descriptor vs
//! pure-CPU fallback micro-benchmarks (`DAB-1434`, `DAB-1435`).

use core::hint::black_box;
use std::time::Instant;

use crate::stats::{LatencySummary, summarize_samples_ns};

/// All-ones 32-bit MMIO poison value indicating surprise-removal or bus abort.
pub const POISON_U32: u32 = 0xFFFF_FFFF;

/// All-ones 64-bit address/MMIO poison value.
pub const POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Maximum transfer size permitted for a single benchmarked offload descriptor.
pub const MAX_ACCEL_DESC_LEN: u32 = 16 * 1024 * 1024;

/// Partial-reconfiguration (PR) slot lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PrSlotState {
    /// Slot is unallocated and safe to lease.
    Idle = 0,
    /// Slot is exclusively reserved by a broker client.
    Reserved = 1,
    /// Bridges are decoupled and DMA traffic is quiesced.
    Decoupled = 2,
    /// Bitstream programming is in progress.
    Programming = 3,
    /// Reconfigured accelerator region is active.
    Operating = 4,
    /// Absorbing fault state (requires explicit reset outside this FSM).
    Faulted = 5,
}

/// Returns `true` when transitioning `from -> to` preserves PR isolation.
/// [`PrSlotState::Faulted`] is strictly absorbing.
#[must_use]
pub const fn is_valid_pr_transition(from: PrSlotState, to: PrSlotState) -> bool {
    match (from, to) {
        (PrSlotState::Faulted, _) => false,
        (_, PrSlotState::Faulted) => true,
        (PrSlotState::Idle, PrSlotState::Reserved)
        | (PrSlotState::Reserved, PrSlotState::Decoupled)
        | (PrSlotState::Reserved, PrSlotState::Idle)
        | (PrSlotState::Decoupled, PrSlotState::Programming)
        | (PrSlotState::Programming, PrSlotState::Operating)
        | (PrSlotState::Operating, PrSlotState::Reserved)
        | (PrSlotState::Operating, PrSlotState::Idle) => true,
        _ => false,
    }
}

/// Returns `true` if `val` is an all-ones 32-bit MMIO poison value.
#[must_use]
pub const fn is_poison_u32(val: u32) -> bool {
    val == POISON_U32
}

/// Fixed 32-byte accelerator offload descriptor used to measure control-plane
/// framing cost independent of physical FPGA DMA hardware.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccelDesc {
    /// Accelerator operation opcode.
    pub opcode: u16,
    /// Operation flags.
    pub flags: u16,
    /// Descriptor sequence/epoch counter.
    pub epoch: u32,
    /// Page-aligned IOVA for payload buffer.
    pub iova: u64,
    /// Payload length in bytes (`1..=MAX_ACCEL_DESC_LEN`).
    pub byte_len: u32,
    /// Reserved pad (must be `0`).
    pub reserved: u32,
}

/// Encodes an [`AccelDesc`] into a little-endian 32-byte wire frame.
#[must_use]
pub const fn encode_accel_desc_le(desc: AccelDesc) -> [u8; 32] {
    let mut out = [0u8; 32];
    let op = desc.opcode.to_le_bytes();
    let fl = desc.flags.to_le_bytes();
    let ep = desc.epoch.to_le_bytes();
    let io = desc.iova.to_le_bytes();
    let ln = desc.byte_len.to_le_bytes();
    let rs = desc.reserved.to_le_bytes();
    out[0] = op[0];
    out[1] = op[1];
    out[2] = fl[0];
    out[3] = fl[1];
    out[4] = ep[0];
    out[5] = ep[1];
    out[6] = ep[2];
    out[7] = ep[3];
    out[8] = io[0];
    out[9] = io[1];
    out[10] = io[2];
    out[11] = io[3];
    out[12] = io[4];
    out[13] = io[5];
    out[14] = io[6];
    out[15] = io[7];
    out[16] = ln[0];
    out[17] = ln[1];
    out[18] = ln[2];
    out[19] = ln[3];
    out[20] = rs[0];
    out[21] = rs[1];
    out[22] = rs[2];
    out[23] = rs[3];
    // Bytes 24..32 are XOR tag / checksum over bytes 0..24 (zeroed for header v1)
    let mut i = 0;
    while i < 8 {
        out[24 + i] = out[i] ^ out[8 + i] ^ out[16 + i];
        i += 1;
    }
    out
}

/// Decodes and validates a 32-byte little-endian [`AccelDesc`] frame.
/// Rejects poison values, zero/oversized lengths, unaligned IOVAs, non-zero
/// reserved words, and integrity-tag mismatches.
#[must_use]
pub const fn decode_accel_desc_le(buf: &[u8; 32]) -> Option<AccelDesc> {
    let mut i = 0;
    while i < 8 {
        if buf[24 + i] != (buf[i] ^ buf[8 + i] ^ buf[16 + i]) {
            return None;
        }
        i += 1;
    }
    let opcode = u16::from_le_bytes([buf[0], buf[1]]);
    let flags = u16::from_le_bytes([buf[2], buf[3]]);
    let epoch = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let iova = u64::from_le_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    let byte_len = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
    let reserved = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);

    if is_poison_u32(epoch)
        || is_poison_u32(byte_len)
        || iova == 0
        || iova == POISON_U64
        || (iova & 0xFFF) != 0
        || byte_len == 0
        || byte_len > MAX_ACCEL_DESC_LEN
        || reserved != 0
    {
        return None;
    }
    Some(AccelDesc {
        opcode,
        flags,
        epoch,
        iova,
        byte_len,
        reserved,
    })
}

/// Benchmarks one full PR lease -> decouple -> program -> operate -> release cycle.
#[must_use]
pub fn run_broker_lease_cycle_bench(iters: usize, warmup: usize) -> LatencySummary {
    let cycle = [
        PrSlotState::Reserved,
        PrSlotState::Decoupled,
        PrSlotState::Programming,
        PrSlotState::Operating,
        PrSlotState::Idle,
    ];
    let step = || {
        let mut st = PrSlotState::Idle;
        for next in cycle {
            let ok = is_valid_pr_transition(black_box(st), black_box(next));
            debug_assert!(ok);
            st = next;
        }
        black_box(st)
    };
    for _ in 0..warmup {
        let _ = step();
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let _ = step();
        samples.push(t0.elapsed().as_nanos() as u64);
    }
    summarize_samples_ns(&samples).expect("iters > 0")
}

/// Pure-CPU fallback digest over a 256-byte frame (deterministic FNV-1a).
fn cpu_fallback_digest_256(frame: &[u8; 256]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in frame {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Benchmarks 32-byte accelerator descriptor encode+decode framing alongside
/// a pure-CPU 256-byte fallback digest baseline.
#[must_use]
pub fn run_accel_desc_fallback_bench(
    iters: usize,
    warmup: usize,
) -> (LatencySummary, LatencySummary) {
    let mut frame = [0u8; 256];
    for (idx, b) in frame.iter_mut().enumerate() {
        *b = (idx as u8).wrapping_mul(31).wrapping_add(7);
    }

    let desc_step = |epoch: u32| {
        let d = AccelDesc {
            opcode: 0x0042,
            flags: 0x0001,
            epoch,
            iova: 0x1000_0000,
            byte_len: 256,
            reserved: 0,
        };
        let wire = encode_accel_desc_le(black_box(d));
        let dec = decode_accel_desc_le(black_box(&wire)).expect("valid desc");
        black_box(dec.epoch)
    };

    for i in 0..warmup {
        let _ = desc_step(i as u32);
        let _ = black_box(cpu_fallback_digest_256(black_box(&frame)));
    }

    let mut desc_samples = Vec::with_capacity(iters);
    let mut cpu_samples = Vec::with_capacity(iters);
    for i in 0..iters {
        let t0 = Instant::now();
        let _ = desc_step(i as u32);
        desc_samples.push(t0.elapsed().as_nanos() as u64);

        let t1 = Instant::now();
        let _ = black_box(cpu_fallback_digest_256(black_box(&frame)));
        cpu_samples.push(t1.elapsed().as_nanos() as u64);
    }
    (
        summarize_samples_ns(&desc_samples).expect("iters > 0"),
        summarize_samples_ns(&cpu_samples).expect("iters > 0"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pr_fault_and_desc_validation() {
        assert!(!is_valid_pr_transition(
            PrSlotState::Faulted,
            PrSlotState::Idle
        ));
        assert!(is_valid_pr_transition(
            PrSlotState::Programming,
            PrSlotState::Faulted
        ));

        let valid = AccelDesc {
            opcode: 7,
            flags: 3,
            epoch: 9,
            iova: 0x20_000,
            byte_len: 4096,
            reserved: 0,
        };
        let wire = encode_accel_desc_le(valid);
        assert_eq!(decode_accel_desc_le(&wire), Some(valid));

        let mut bad = wire;
        bad[31] ^= 1;
        assert!(decode_accel_desc_le(&bad).is_none());

        let poison = AccelDesc {
            iova: POISON_U64,
            ..valid
        };
        assert!(decode_accel_desc_le(&encode_accel_desc_le(poison)).is_none());
    }
}
