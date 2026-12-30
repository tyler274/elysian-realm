//! NVMe 2.0 `BAR0` register offsets, bitmasks, and pure validation helpers.

/// `BAR0` size covering controller registers and up to 16 queue-pair doorbells.
pub const BAR0_SIZE: u64 = 0x4000;
/// Base architectural memory page size (4 KiB, `MPSMIN = 0`).
pub const PAGE_SIZE: u64 = 4096;
/// Logical sector size (512 bytes).
pub const SECTOR_SIZE: u32 = 512;
/// NVMe specification version register value (`2.0.0`).
pub const NVME_VS_2_0: u32 = 0x0002_0000;
/// `NSSR` magic value (`"NVMe"` in ASCII) that requests a subsystem reset.
pub const NSSR_MAGIC: u32 = 0x4E56_4D65;

/// Controller Capabilities (`CAP`, 64-bit, read-only).
pub const REG_CAP: u64 = 0x00;
/// Version (`VS`, 32-bit, read-only).
pub const REG_VS: u64 = 0x08;
/// Interrupt Mask Set (`INTMS`, 32-bit, write-1-to-set).
pub const REG_INTMS: u64 = 0x0C;
/// Interrupt Mask Clear (`INTMC`, 32-bit, write-1-to-clear).
pub const REG_INTMC: u64 = 0x10;
/// Controller Configuration (`CC`, 32-bit).
pub const REG_CC: u64 = 0x14;
/// Controller Status (`CSTS`, 32-bit).
pub const REG_CSTS: u64 = 0x1C;
/// NVM Subsystem Reset (`NSSR`, 32-bit).
pub const REG_NSSR: u64 = 0x20;
/// Admin Queue Attributes (`AQA`, 32-bit).
pub const REG_AQA: u64 = 0x24;
/// Admin Submission Queue Base Address (`ASQ`, 64-bit).
pub const REG_ASQ: u64 = 0x28;
/// Admin Completion Queue Base Address (`ACQ`, 64-bit).
pub const REG_ACQ: u64 = 0x30;
/// Base offset of Submission/Completion Queue Doorbell array.
pub const DOORBELL_BASE: u64 = 0x1000;
/// Doorbell stride exponent (`DSTRD = 0` -> 4-byte stride).
pub const DOORBELL_STRIDE: u64 = 4;

/// `CC.EN` enable bit.
pub const CC_EN: u32 = 1 << 0;
/// `CC.SHN` shutdown notification mask (bits 15:14).
pub const CC_SHN_MASK: u32 = 0x3 << 14;
/// `CC.IOSQES` shift (bits 19:16; expected value `6` -> 64 bytes).
pub const CC_IOSQES_SHIFT: u32 = 16;
/// `CC.IOCQES` shift (bits 23:20; expected value `4` -> 16 bytes).
pub const CC_IOCQES_SHIFT: u32 = 20;
/// `CC.MPS` shift (bits 10:7; 4 KiB pages require `MPS = 0`).
pub const CC_MPS_SHIFT: u32 = 7;

/// `CSTS.RDY` ready bit.
pub const CSTS_RDY: u32 = 1 << 0;
/// `CSTS.CFS` controller fatal status bit.
pub const CSTS_CFS: u32 = 1 << 1;
/// `CSTS.SHST` shutdown status mask (bits 3:2).
pub const CSTS_SHST_MASK: u32 = 0x3 << 2;
/// `CSTS.SHST` shutdown processing complete (`0b10 << 2`).
pub const CSTS_SHST_COMPLETE: u32 = 0x2 << 2;

/// 32-bit MMIO bus-fault / hot-unplug poison pattern.
pub const MMIO_POISON_32: u32 = 0xFFFF_FFFF;
/// 64-bit MMIO bus-fault / hot-unplug poison pattern.
pub const MMIO_POISON_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Maximum supported I/O queue pairs (excluding Admin queue 0).
pub const MAX_IO_QUEUES: u16 = 16;
/// Maximum supported queue depth (entries) for Admin and I/O queues.
pub const MAX_QUEUE_DEPTH: u16 = 1024;
/// Minimum valid queue depth (entries) per NVMe 2.0 specification.
pub const MIN_QUEUE_DEPTH: u16 = 2;
/// Submission Queue Entry size in bytes (`2^6 = 64`).
pub const SQE_SIZE: usize = 64;
/// Completion Queue Entry size in bytes (`2^4 = 16`).
pub const CQE_SIZE: usize = 16;
/// Maximum PRP entries expanded for a single command (2 MiB / 4 KiB + 1 for unaligned PRP1).
pub const MAX_PRPS_PER_CMD: usize = 513;
/// Maximum chained PRP-list pages followed per command.
pub const MAX_PRP_LIST_HOPS: usize = 8;
/// Maximum SGL descriptors processed per command.
pub const MAX_SGL_DESCS: usize = 64;
/// Maximum transfer size per single I/O command (2 MiB).
pub const MAX_TRANSFER_BYTES: usize = 2 * 1024 * 1024;
/// Maximum DSM ranges processed per command.
pub const MAX_DSM_RANGES: usize = 256;

/// Returns the NVMe 2.0 `CAP` register value advertising NVM command set,
/// 4 KiB pages (`MPSMIN = 0`, `MPSMAX = 0`), `DSTRD = 0`, and `MQES = MAX_QUEUE_DEPTH - 1`.
#[must_use]
pub const fn cap_value() -> u64 {
    let mqes: u64 = (MAX_QUEUE_DEPTH - 1) as u64;
    let cqr: u64 = 1 << 16;
    let to: u64 = 20 << 24;
    let css_nvm: u64 = 1 << 37;
    mqes | cqr | to | css_nvm
}

/// Validates and decodes `AQA` into `(admin_sq_depth, admin_cq_depth)` (1-based entry counts).
///
/// Rejects reserved bits and depths outside `[MIN_QUEUE_DEPTH, MAX_QUEUE_DEPTH]`.
pub const fn validate_aqa(aqa: u32) -> Option<(u16, u16)> {
    let asqs_reserved = (aqa >> 12) & 0xF;
    let acqs_reserved = (aqa >> 28) & 0xF;
    if asqs_reserved != 0 || acqs_reserved != 0 {
        return None;
    }
    let asqs = ((aqa & 0x0FFF) as u16).saturating_add(1);
    let acqs = (((aqa >> 16) & 0x0FFF) as u16).saturating_add(1);
    if asqs < MIN_QUEUE_DEPTH
        || asqs > MAX_QUEUE_DEPTH
        || acqs < MIN_QUEUE_DEPTH
        || acqs > MAX_QUEUE_DEPTH
    {
        return None;
    }
    Some((asqs, acqs))
}

/// Validates a queue base physical address (page-aligned, non-zero, and fitting inside guest RAM).
pub const fn validate_queue_base(addr: u64, depth: u16, entry_size: usize, guest_len: u64) -> bool {
    if addr == 0 || (addr & (PAGE_SIZE - 1)) != 0 {
        return false;
    }
    if depth < MIN_QUEUE_DEPTH || depth > MAX_QUEUE_DEPTH {
        return false;
    }
    let Some(bytes) = (depth as u64).checked_mul(entry_size as u64) else {
        return false;
    };
    let Some(end) = addr.checked_add(bytes) else {
        return false;
    };
    end <= guest_len
}

/// Returns `true` when `CC.EN` is set.
#[must_use]
pub const fn cc_enabled(cc: u32) -> bool {
    (cc & CC_EN) != 0
}

/// Returns `true` when `CC.SHN` requests a normal (`1`) or abrupt (`2`) shutdown.
#[must_use]
pub const fn cc_shutdown_requested(cc: u32) -> bool {
    let shn = (cc & CC_SHN_MASK) >> 14;
    shn == 1 || shn == 2
}

/// Returns `true` if `val` equals the 32-bit MMIO poison value.
#[must_use]
pub const fn is_mmio_poison_32(val: u32) -> bool {
    val == MMIO_POISON_32
}

/// Returns `true` if `val` equals the 64-bit MMIO poison value.
#[must_use]
pub const fn is_mmio_poison_64(val: u64) -> bool {
    val == MMIO_POISON_64
}

/// Computes the `BAR0` offset of a queue doorbell register (`is_cq = false` for SQ tail, `true` for CQ head).
pub const fn doorbell_offset(qid: u16, is_cq: bool) -> Option<u64> {
    if qid > MAX_IO_QUEUES {
        return None;
    }
    let slot = (qid as u64) * 2 + if is_cq { 1 } else { 0 };
    let offset = DOORBELL_BASE + slot * DOORBELL_STRIDE;
    if offset + DOORBELL_STRIDE <= BAR0_SIZE {
        Some(offset)
    } else {
        None
    }
}

/// Parses a `BAR0` doorbell offset into `(qid, is_cq)`.
pub const fn parse_doorbell_offset(offset: u64) -> Option<(u16, bool)> {
    if offset < DOORBELL_BASE || offset >= BAR0_SIZE {
        return None;
    }
    let rel = offset - DOORBELL_BASE;
    if !rel.is_multiple_of(DOORBELL_STRIDE) {
        return None;
    }
    let slot = rel / DOORBELL_STRIDE;
    let qid = slot / 2;
    if qid > MAX_IO_QUEUES as u64 {
        return None;
    }
    let is_cq = (slot % 2) == 1;
    Some((qid as u16, is_cq))
}
