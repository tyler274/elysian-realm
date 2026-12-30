//! Virtual NVMe 2.0 PCIe controller state machine and queue execution engine.

use alloc::vec;
use alloc::vec::Vec;

use crate::block::{BlockBackend, BlockError};
use crate::cmd::{
    ADMIN_CREATE_IO_CQ, ADMIN_CREATE_IO_SQ, ADMIN_DELETE_IO_CQ, ADMIN_DELETE_IO_SQ,
    ADMIN_GET_FEATURES, ADMIN_IDENTIFY, ADMIN_SET_FEATURES, CNS_ACTIVE_NS_LIST, CNS_CONTROLLER,
    CNS_NAMESPACE, Cqe, DSM_ATTR_DEALLOCATE, DSM_RANGE_BYTES, DsmRange, FEAT_NUMBER_OF_QUEUES,
    IO_DSM, IO_FLUSH, IO_READ, IO_WRITE, PSDT_PRP, PSDT_SGL_DATA, SC_ABORTED_POWER_LOSS,
    SC_DATA_TRANSFER_ERROR, SC_INTERNAL_ERROR, SC_INVALID_FIELD, SC_INVALID_OPCODE,
    SC_INVALID_QUEUE_ID, SC_INVALID_QUEUE_SIZE, SC_LBA_OUT_OF_RANGE, SC_SGL_INVALID_LENGTH,
    SC_SUCCESS, SCT_CMD_SPECIFIC, SCT_GENERIC, Sqe, validate_dsm_range_count,
};
use crate::dma::{DmaRegion, GuestMemory, SglDescriptor, resolve_prp_regions, resolve_sgl_regions};
use crate::lifecycle::{AtomicNvmeLifecycle, LifecycleState};
use crate::regs::{
    BAR0_SIZE, CC_EN, CQE_SIZE, CSTS_CFS, CSTS_RDY, CSTS_SHST_COMPLETE, MAX_IO_QUEUES,
    MAX_QUEUE_DEPTH, MIN_QUEUE_DEPTH, MMIO_POISON_32, MMIO_POISON_64, NSSR_MAGIC, NVME_VS_2_0,
    PAGE_SIZE, REG_ACQ, REG_AQA, REG_ASQ, REG_CAP, REG_CC, REG_CSTS, REG_INTMC, REG_INTMS,
    REG_NSSR, REG_VS, SQE_SIZE, cap_value, cc_enabled, cc_shutdown_requested,
    parse_doorbell_offset, validate_aqa, validate_queue_base,
};

/// Errors produced by [`NvmeController`] and [`AtomicNvmeLifecycle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NvmeError {
    /// Controller is permanently detached after surprise removal.
    Detached,
    /// MMIO poison mode is active.
    Poisoned,
    /// Operation not permitted in the current lifecycle state.
    InvalidState,
    /// Cannot disable controller while DMA operations remain in flight.
    DmaInFlight,
    /// In-flight DMA or descriptor count exceeded its bounded cap.
    DmaLimitExceeded,
    /// DMA length is zero, mismatched, or exceeds `MAX_TRANSFER_BYTES`.
    InvalidDmaLength,
    /// Invalid PRP pointer, alignment, or cycle.
    InvalidPrp,
    /// Invalid SGL descriptor, alignment, subtype, or cycle.
    InvalidSgl,
    /// Guest physical address range overflows `u64` or `usize`.
    DmaOverflow,
    /// Guest physical address range exceeds guest memory size.
    DmaOutOfBounds,
    /// Invalid register field or command parameter.
    InvalidField,
    /// Unknown or unsupported queue identifier.
    InvalidQueueId,
    /// Queue depth out of `[MIN_QUEUE_DEPTH, MAX_QUEUE_DEPTH]`.
    InvalidQueueSize,
    /// Block backend returned an error.
    Backend(BlockError),
}

#[derive(Debug, Clone)]
struct SubmissionQueue {
    id: u16,
    cq_id: u16,
    base: u64,
    depth: u16,
    head: u16,
    tail: u16,
}

#[derive(Debug, Clone)]
struct CompletionQueue {
    base: u64,
    depth: u16,
    head: u16,
    tail: u16,
    phase: bool,
    irq_enabled: bool,
}

/// Virtual NVMe 2.0 PCIe controller backed by a pluggable [`BlockBackend`].
pub struct NvmeController<B: BlockBackend> {
    backend: B,
    lifecycle: AtomicNvmeLifecycle,
    int_mask: u32,
    cc: u32,
    aqa: u32,
    asq_base: u64,
    acq_base: u64,
    sq_queues: Vec<Option<SubmissionQueue>>,
    cq_queues: Vec<Option<CompletionQueue>>,
    num_io_queues_req: u16,
    irq_pending: bool,
    aborted_dma_writes: u64,
}

impl<B: BlockBackend> NvmeController<B> {
    /// Constructs a new virtual NVMe 2.0 controller in [`LifecycleState::Reset`].
    #[must_use]
    pub fn new(backend: B) -> Self {
        let slots = (MAX_IO_QUEUES as usize) + 1;
        Self {
            backend,
            lifecycle: AtomicNvmeLifecycle::new(),
            int_mask: 0,
            cc: 0,
            aqa: 0,
            asq_base: 0,
            acq_base: 0,
            sq_queues: vec![None; slots],
            cq_queues: vec![None; slots],
            num_io_queues_req: MAX_IO_QUEUES,
            irq_pending: false,
            aborted_dma_writes: 0,
        }
    }

    /// Returns a reference to the underlying [`BlockBackend`].
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Returns a mutable reference to the underlying [`BlockBackend`].
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Returns a reference to the controller's [`AtomicNvmeLifecycle`].
    #[must_use]
    pub const fn lifecycle(&self) -> &AtomicNvmeLifecycle {
        &self.lifecycle
    }

    /// Returns `true` if an interrupt is currently asserted and unmasked.
    #[must_use]
    pub const fn irq_asserted(&self) -> bool {
        self.irq_pending && self.int_mask == 0
    }

    /// Returns the number of guest-memory DMA writes aborted due to poison or detach.
    #[must_use]
    pub const fn aborted_dma_writes(&self) -> u64 {
        self.aborted_dma_writes
    }

    /// Injects `0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF` MMIO poison reads.
    pub fn inject_mmio_poison(&self) {
        self.lifecycle.inject_poison();
    }

    /// Clears MMIO poison reads if the controller has not been permanently detached.
    pub fn clear_mmio_poison(&self) -> Result<(), NvmeError> {
        self.lifecycle.clear_poison()
    }

    /// Simulates PCIe surprise removal: permanently detaches, poisons MMIO, clears IRQ,
    /// and returns the in-flight DMA count observed at the linearization point.
    pub fn surprise_pull(&mut self) -> u64 {
        self.irq_pending = false;
        self.lifecycle.surprise_pull()
    }

    /// Reads the synthesized `CSTS` register reflecting the current lifecycle state.
    #[must_use]
    pub fn csts(&self) -> u32 {
        let snap = self.lifecycle.snapshot();
        match snap.state {
            LifecycleState::Ready => CSTS_RDY,
            LifecycleState::Shutdown => CSTS_SHST_COMPLETE,
            LifecycleState::Fault => CSTS_CFS,
            LifecycleState::Reset | LifecycleState::Detached => 0,
        }
    }

    /// Performs a 32-bit `BAR0` MMIO read. Returns [`MMIO_POISON_32`] when poisoned or detached.
    #[must_use]
    pub fn read_mmio32(&self, offset: u64) -> u32 {
        if self.lifecycle.is_poisoned() || offset >= BAR0_SIZE {
            return MMIO_POISON_32;
        }
        match offset {
            REG_CAP => cap_value() as u32,
            0x04 => (cap_value() >> 32) as u32,
            REG_VS => NVME_VS_2_0,
            REG_INTMS | REG_INTMC => self.int_mask,
            REG_CC => self.cc,
            REG_CSTS => self.csts(),
            REG_NSSR => 0,
            REG_AQA => self.aqa,
            REG_ASQ => self.asq_base as u32,
            0x2C => (self.asq_base >> 32) as u32,
            REG_ACQ => self.acq_base as u32,
            0x34 => (self.acq_base >> 32) as u32,
            _ => 0,
        }
    }

    /// Performs a 64-bit `BAR0` MMIO read. Returns [`MMIO_POISON_64`] when poisoned or detached.
    #[must_use]
    pub fn read_mmio64(&self, offset: u64) -> u64 {
        if self.lifecycle.is_poisoned() || offset >= BAR0_SIZE {
            return MMIO_POISON_64;
        }
        match offset {
            REG_CAP => cap_value(),
            REG_ASQ => self.asq_base,
            REG_ACQ => self.acq_base,
            _ => {
                let lo = self.read_mmio32(offset) as u64;
                let hi = self.read_mmio32(offset.saturating_add(4)) as u64;
                lo | (hi << 32)
            }
        }
    }

    /// Performs a 32-bit `BAR0` MMIO write. Returns `Err(Detached)` or `Err(Poisoned)` when unavailable.
    pub fn write_mmio32<M: GuestMemory>(
        &mut self,
        offset: u64,
        val: u32,
        mem: &mut M,
    ) -> Result<(), NvmeError> {
        if self.lifecycle.is_detached() {
            return Err(NvmeError::Detached);
        }
        if self.lifecycle.is_poisoned() {
            return Err(NvmeError::Poisoned);
        }
        if offset >= BAR0_SIZE {
            return Err(NvmeError::InvalidField);
        }

        if let Some((qid, is_cq)) = parse_doorbell_offset(offset) {
            return self.write_doorbell(qid, is_cq, val, mem);
        }

        match offset {
            REG_INTMS => self.int_mask |= val,
            REG_INTMC => self.int_mask &= !val,
            REG_CC => self.handle_cc_write(val, mem.len())?,
            REG_NSSR => {
                if val == NSSR_MAGIC {
                    self.subsystem_reset()?;
                }
            }
            REG_AQA => {
                if self.lifecycle.snapshot().state != LifecycleState::Reset {
                    return Err(NvmeError::InvalidState);
                }
                self.aqa = val;
            }
            REG_ASQ => self.set_queue_base_lo(true, val)?,
            0x2C => self.set_queue_base_hi(true, val)?,
            REG_ACQ => self.set_queue_base_lo(false, val)?,
            0x34 => self.set_queue_base_hi(false, val)?,
            _ => {}
        }
        Ok(())
    }

    /// Performs a 64-bit `BAR0` MMIO write. Returns `Err(Detached)` or `Err(Poisoned)` when unavailable.
    pub fn write_mmio64<M: GuestMemory>(
        &mut self,
        offset: u64,
        val: u64,
        mem: &mut M,
    ) -> Result<(), NvmeError> {
        if self.lifecycle.is_detached() {
            return Err(NvmeError::Detached);
        }
        if self.lifecycle.is_poisoned() {
            return Err(NvmeError::Poisoned);
        }
        if offset >= BAR0_SIZE {
            return Err(NvmeError::InvalidField);
        }
        if self.lifecycle.snapshot().state != LifecycleState::Reset
            && (offset == REG_ASQ || offset == REG_ACQ)
        {
            return Err(NvmeError::InvalidState);
        }
        match offset {
            REG_ASQ => {
                self.asq_base = val;
                Ok(())
            }
            REG_ACQ => {
                self.acq_base = val;
                Ok(())
            }
            _ => {
                self.write_mmio32(offset, val as u32, mem)?;
                Ok(())
            }
        }
    }

    fn set_queue_base_lo(&mut self, is_asq: bool, lo: u32) -> Result<(), NvmeError> {
        if self.lifecycle.snapshot().state != LifecycleState::Reset {
            return Err(NvmeError::InvalidState);
        }
        let cur = if is_asq { self.asq_base } else { self.acq_base };
        let next = (cur & 0xFFFF_FFFF_0000_0000) | (lo as u64);
        if is_asq {
            self.asq_base = next;
        } else {
            self.acq_base = next;
        }
        Ok(())
    }

    fn set_queue_base_hi(&mut self, is_asq: bool, hi: u32) -> Result<(), NvmeError> {
        if self.lifecycle.snapshot().state != LifecycleState::Reset {
            return Err(NvmeError::InvalidState);
        }
        let cur = if is_asq { self.asq_base } else { self.acq_base };
        let next = (cur & 0x0000_0000_FFFF_FFFF) | ((hi as u64) << 32);
        if is_asq {
            self.asq_base = next;
        } else {
            self.acq_base = next;
        }
        Ok(())
    }

    fn handle_cc_write(&mut self, val: u32, guest_len: u64) -> Result<(), NvmeError> {
        let was_enabled = cc_enabled(self.cc);
        let now_enabled = cc_enabled(val);

        if cc_shutdown_requested(val) && self.lifecycle.snapshot().state == LifecycleState::Ready {
            self.lifecycle.shutdown()?;
            self.cc = val;
            self.irq_pending = false;
            return Ok(());
        }

        if !was_enabled && now_enabled {
            let (asqs, acqs) = validate_aqa(self.aqa).ok_or(NvmeError::InvalidQueueSize)?;
            if !validate_queue_base(self.asq_base, asqs, SQE_SIZE, guest_len)
                || !validate_queue_base(self.acq_base, acqs, CQE_SIZE, guest_len)
            {
                return Err(NvmeError::InvalidField);
            }
            self.lifecycle.enable()?;
            self.cc = val;
            self.sq_queues[0] = Some(SubmissionQueue {
                id: 0,
                cq_id: 0,
                base: self.asq_base,
                depth: asqs,
                head: 0,
                tail: 0,
            });
            self.cq_queues[0] = Some(CompletionQueue {
                base: self.acq_base,
                depth: acqs,
                head: 0,
                tail: 0,
                phase: true,
                irq_enabled: true,
            });
        } else if was_enabled && !now_enabled {
            self.lifecycle.disable()?;
            self.cc = val;
            self.reset_queues();
        } else {
            self.cc = val;
        }
        Ok(())
    }

    fn subsystem_reset(&mut self) -> Result<(), NvmeError> {
        self.lifecycle.disable()?;
        self.cc &= !CC_EN;
        self.reset_queues();
        Ok(())
    }

    fn reset_queues(&mut self) {
        self.sq_queues.fill(None);
        self.cq_queues.fill(None);
        self.irq_pending = false;
    }

    fn write_doorbell<M: GuestMemory>(
        &mut self,
        qid: u16,
        is_cq: bool,
        val: u32,
        mem: &mut M,
    ) -> Result<(), NvmeError> {
        if self.lifecycle.snapshot().state != LifecycleState::Ready {
            return Err(NvmeError::InvalidState);
        }
        let idx = qid as usize;
        if is_cq {
            let cq = self.cq_queues[idx]
                .as_mut()
                .ok_or(NvmeError::InvalidQueueId)?;
            let new_head = (val & 0xFFFF) as u16;
            if new_head >= cq.depth {
                return Err(NvmeError::InvalidField);
            }
            cq.head = new_head;
            if cq.head == cq.tail {
                self.irq_pending = false;
            }
            return Ok(());
        }

        let sq_depth = self.sq_queues[idx]
            .as_ref()
            .ok_or(NvmeError::InvalidQueueId)?
            .depth;
        let new_tail = (val & 0xFFFF) as u16;
        if new_tail >= sq_depth {
            return Err(NvmeError::InvalidField);
        }
        if let Some(sq) = self.sq_queues[idx].as_mut() {
            sq.tail = new_tail;
        }
        if qid == 0 {
            self.process_admin_queue(mem)?;
        } else {
            self.process_io_queue(qid, mem)?;
        }
        Ok(())
    }

    /// Processes pending Admin queue commands (bounded by Admin SQ depth).
    pub fn process_admin_queue<M: GuestMemory>(&mut self, mem: &mut M) -> Result<usize, NvmeError> {
        self.process_queue_inner(0, mem)
    }

    /// Processes pending commands on I/O Submission Queue `qid` (bounded by queue depth).
    pub fn process_io_queue<M: GuestMemory>(
        &mut self,
        qid: u16,
        mem: &mut M,
    ) -> Result<usize, NvmeError> {
        if qid == 0 || qid > MAX_IO_QUEUES {
            return Err(NvmeError::InvalidQueueId);
        }
        self.process_queue_inner(qid, mem)
    }

    fn process_queue_inner<M: GuestMemory>(
        &mut self,
        qid: u16,
        mem: &mut M,
    ) -> Result<usize, NvmeError> {
        let idx = qid as usize;
        let max_steps = self.sq_queues[idx]
            .as_ref()
            .ok_or(NvmeError::InvalidQueueId)?
            .depth as usize;
        let mut processed = 0usize;

        while processed < max_steps {
            let guard = self.lifecycle.begin_dma()?;
            let (base, depth, head, tail, cq_id) = match self.sq_queues[idx].as_ref() {
                Some(sq) if sq.head != sq.tail => (sq.base, sq.depth, sq.head, sq.tail, sq.cq_id),
                _ => {
                    self.lifecycle.end_dma(guard);
                    break;
                }
            };
            let _ = tail;

            let sqe_addr = base
                .checked_add((head as u64) * (SQE_SIZE as u64))
                .ok_or_else(|| {
                    self.lifecycle.end_dma(guard);
                    NvmeError::DmaOverflow
                })?;
            let mut raw = [0u8; SQE_SIZE];
            if let Err(err) = mem.read(sqe_addr, &mut raw) {
                self.lifecycle.end_dma(guard);
                return Err(err);
            }
            let sqe = Sqe::decode(&raw);
            let next_head = (head + 1) % depth;
            if let Some(sq) = self.sq_queues[idx].as_mut() {
                sq.head = next_head;
            }

            let (dw0, sct, sc) = if qid == 0 {
                self.exec_admin(&sqe, mem, &guard)
            } else {
                self.exec_io(&sqe, mem, &guard)
            };

            let cqe = Cqe {
                dw0,
                sq_head: next_head,
                sq_id: qid,
                cid: sqe.cid,
                sct,
                sc,
                phase: false,
            };
            let post_res = self.post_cqe(cq_id, cqe, mem, &guard);
            self.lifecycle.end_dma(guard);
            post_res?;
            processed += 1;
        }
        Ok(processed)
    }

    fn write_guest_guarded<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        addr: u64,
        src: &[u8],
        guard: &crate::lifecycle::DmaGuard,
    ) -> Result<(), NvmeError> {
        if !self.lifecycle.is_dma_write_permitted(guard) {
            self.aborted_dma_writes = self.aborted_dma_writes.saturating_add(1);
            return Err(NvmeError::Detached);
        }
        mem.write(addr, src)
    }

    fn post_cqe<M: GuestMemory>(
        &mut self,
        cq_id: u16,
        mut cqe: Cqe,
        mem: &mut M,
        guard: &crate::lifecycle::DmaGuard,
    ) -> Result<(), NvmeError> {
        let idx = cq_id as usize;
        let (addr, phase, next_tail, wrapped, irq_enabled) = {
            let cq = self.cq_queues[idx]
                .as_ref()
                .ok_or(NvmeError::InvalidQueueId)?;
            let addr = cq
                .base
                .checked_add((cq.tail as u64) * (CQE_SIZE as u64))
                .ok_or(NvmeError::DmaOverflow)?;
            let next_tail = (cq.tail + 1) % cq.depth;
            let wrapped = next_tail == 0;
            (addr, cq.phase, next_tail, wrapped, cq.irq_enabled)
        };
        cqe.phase = phase;
        let encoded = cqe.encode();
        self.write_guest_guarded(mem, addr, &encoded, guard)?;
        if let Some(cq) = self.cq_queues[idx].as_mut() {
            cq.tail = next_tail;
            if wrapped {
                cq.phase = !cq.phase;
            }
        }
        if irq_enabled {
            self.irq_pending = true;
        }
        Ok(())
    }

    fn exec_admin<M: GuestMemory>(
        &mut self,
        sqe: &Sqe,
        mem: &mut M,
        guard: &crate::lifecycle::DmaGuard,
    ) -> (u32, u8, u8) {
        match sqe.opcode {
            ADMIN_IDENTIFY => self.exec_identify(sqe, mem, guard),
            ADMIN_CREATE_IO_CQ => self.exec_create_io_cq(sqe, mem.len()),
            ADMIN_CREATE_IO_SQ => self.exec_create_io_sq(sqe, mem.len()),
            ADMIN_DELETE_IO_SQ => self.exec_delete_io_sq(sqe),
            ADMIN_DELETE_IO_CQ => self.exec_delete_io_cq(sqe),
            ADMIN_SET_FEATURES => self.exec_set_features(sqe),
            ADMIN_GET_FEATURES => self.exec_get_features(sqe),
            _ => (0, SCT_GENERIC, SC_INVALID_OPCODE),
        }
    }

    fn exec_identify<M: GuestMemory>(
        &mut self,
        sqe: &Sqe,
        mem: &mut M,
        guard: &crate::lifecycle::DmaGuard,
    ) -> (u32, u8, u8) {
        let cns = (sqe.cdw10 & 0xFF) as u8;
        let mut buf = [0u8; PAGE_SIZE as usize];
        match cns {
            CNS_CONTROLLER => {
                // PCI VID/SSVID (clean-room synthetic IDs).
                buf[0..2].copy_from_slice(&0x1B36u16.to_le_bytes());
                buf[2..4].copy_from_slice(&0x1B36u16.to_le_bytes());
                // Model number (bytes 24..64): "Elysian Virtual NVMe 2.0".
                let model = b"Elysian Virtual NVMe 2.0";
                buf[24..24 + model.len()].copy_from_slice(model);
                // Version (bytes 80..84): NVMe 2.0.
                buf[80..84].copy_from_slice(&NVME_VS_2_0.to_le_bytes());
                // SQES (512): 6<<4 | 6, CQES (513): 4<<4 | 4.
                buf[512] = 0x66;
                buf[513] = 0x44;
                // NN (516..520): 1 namespace.
                buf[516..520].copy_from_slice(&1u32.to_le_bytes());
            }
            CNS_NAMESPACE => {
                if sqe.nsid != 1 {
                    return (0, SCT_GENERIC, SC_INVALID_FIELD);
                }
                let cap = self.backend.capacity_sectors();
                buf[0..8].copy_from_slice(&cap.to_le_bytes()); // NSZE
                buf[8..16].copy_from_slice(&cap.to_le_bytes()); // NCAP
                buf[16..24].copy_from_slice(&cap.to_le_bytes()); // NUSE
                // LBAF0: LBADS = 9 (512 bytes).
                buf[128 + 2] = 9;
            }
            CNS_ACTIVE_NS_LIST => {
                buf[0..4].copy_from_slice(&1u32.to_le_bytes());
            }
            _ => return (0, SCT_GENERIC, SC_INVALID_FIELD),
        }

        if sqe.psdt() != PSDT_PRP {
            return (0, SCT_GENERIC, SC_INVALID_FIELD);
        }
        let regions = match resolve_prp_regions(mem, sqe.dptr1, sqe.dptr2, buf.len()) {
            Ok(r) => r,
            Err(_) => return (0, SCT_GENERIC, SC_DATA_TRANSFER_ERROR),
        };
        if self.scatter_write(mem, &regions, &buf, guard).is_err() {
            return (0, SCT_GENERIC, SC_ABORTED_POWER_LOSS);
        }
        (0, SCT_GENERIC, SC_SUCCESS)
    }

    fn exec_create_io_cq(&mut self, sqe: &Sqe, guest_len: u64) -> (u32, u8, u8) {
        let qid = (sqe.cdw10 & 0xFFFF) as u16;
        let qsize = ((sqe.cdw10 >> 16) & 0xFFFF).saturating_add(1);
        if qid == 0 || qid > MAX_IO_QUEUES || self.cq_queues[qid as usize].is_some() {
            return (0, SCT_CMD_SPECIFIC, SC_INVALID_QUEUE_ID);
        }
        if !(MIN_QUEUE_DEPTH as u32..=MAX_QUEUE_DEPTH as u32).contains(&qsize) {
            return (0, SCT_CMD_SPECIFIC, SC_INVALID_QUEUE_SIZE);
        }
        let qsize = qsize as u16;
        let pc = (sqe.cdw11 & 1) != 0;
        let irq_enabled = (sqe.cdw11 & 2) != 0;
        if !pc || !validate_queue_base(sqe.dptr1, qsize, CQE_SIZE, guest_len) {
            return (0, SCT_GENERIC, SC_INVALID_FIELD);
        }
        self.cq_queues[qid as usize] = Some(CompletionQueue {
            base: sqe.dptr1,
            depth: qsize,
            head: 0,
            tail: 0,
            phase: true,
            irq_enabled,
        });
        (0, SCT_GENERIC, SC_SUCCESS)
    }

    fn exec_create_io_sq(&mut self, sqe: &Sqe, guest_len: u64) -> (u32, u8, u8) {
        let qid = (sqe.cdw10 & 0xFFFF) as u16;
        let qsize = ((sqe.cdw10 >> 16) & 0xFFFF).saturating_add(1);
        let cq_id = ((sqe.cdw11 >> 16) & 0xFFFF) as u16;
        if qid == 0 || qid > MAX_IO_QUEUES || self.sq_queues[qid as usize].is_some() {
            return (0, SCT_CMD_SPECIFIC, SC_INVALID_QUEUE_ID);
        }
        if cq_id == 0 || cq_id > MAX_IO_QUEUES || self.cq_queues[cq_id as usize].is_none() {
            return (0, SCT_CMD_SPECIFIC, SC_INVALID_QUEUE_ID);
        }
        if !(MIN_QUEUE_DEPTH as u32..=MAX_QUEUE_DEPTH as u32).contains(&qsize) {
            return (0, SCT_CMD_SPECIFIC, SC_INVALID_QUEUE_SIZE);
        }
        let qsize = qsize as u16;
        let pc = (sqe.cdw11 & 1) != 0;
        if !pc || !validate_queue_base(sqe.dptr1, qsize, SQE_SIZE, guest_len) {
            return (0, SCT_GENERIC, SC_INVALID_FIELD);
        }
        self.sq_queues[qid as usize] = Some(SubmissionQueue {
            id: qid,
            cq_id,
            base: sqe.dptr1,
            depth: qsize,
            head: 0,
            tail: 0,
        });
        (0, SCT_GENERIC, SC_SUCCESS)
    }

    fn exec_delete_io_sq(&mut self, sqe: &Sqe) -> (u32, u8, u8) {
        let qid = (sqe.cdw10 & 0xFFFF) as u16;
        if qid == 0 || qid > MAX_IO_QUEUES || self.sq_queues[qid as usize].is_none() {
            return (0, SCT_CMD_SPECIFIC, SC_INVALID_QUEUE_ID);
        }
        self.sq_queues[qid as usize] = None;
        (0, SCT_GENERIC, SC_SUCCESS)
    }

    fn exec_delete_io_cq(&mut self, sqe: &Sqe) -> (u32, u8, u8) {
        let qid = (sqe.cdw10 & 0xFFFF) as u16;
        if qid == 0 || qid > MAX_IO_QUEUES || self.cq_queues[qid as usize].is_none() {
            return (0, SCT_CMD_SPECIFIC, SC_INVALID_QUEUE_ID);
        }
        let in_use = self
            .sq_queues
            .iter()
            .flatten()
            .any(|sq| sq.id != 0 && sq.cq_id == qid);
        if in_use {
            return (0, SCT_CMD_SPECIFIC, SC_INVALID_QUEUE_ID);
        }
        self.cq_queues[qid as usize] = None;
        (0, SCT_GENERIC, SC_SUCCESS)
    }

    fn exec_set_features(&mut self, sqe: &Sqe) -> (u32, u8, u8) {
        let fid = (sqe.cdw10 & 0xFF) as u8;
        if fid == FEAT_NUMBER_OF_QUEUES {
            let nsq = ((sqe.cdw11 & 0xFFFF) as u16)
                .saturating_add(1)
                .min(MAX_IO_QUEUES);
            let ncq = (((sqe.cdw11 >> 16) & 0xFFFF) as u16)
                .saturating_add(1)
                .min(MAX_IO_QUEUES);
            self.num_io_queues_req = nsq.min(ncq);
            let encoded = ((MAX_IO_QUEUES - 1) as u32) | (((MAX_IO_QUEUES - 1) as u32) << 16);
            return (encoded, SCT_GENERIC, SC_SUCCESS);
        }
        (0, SCT_GENERIC, SC_INVALID_FIELD)
    }

    fn exec_get_features(&mut self, sqe: &Sqe) -> (u32, u8, u8) {
        let fid = (sqe.cdw10 & 0xFF) as u8;
        if fid == FEAT_NUMBER_OF_QUEUES {
            let q = self.num_io_queues_req.saturating_sub(1) as u32;
            return (q | (q << 16), SCT_GENERIC, SC_SUCCESS);
        }
        (0, SCT_GENERIC, SC_INVALID_FIELD)
    }

    fn exec_io<M: GuestMemory>(
        &mut self,
        sqe: &Sqe,
        mem: &mut M,
        guard: &crate::lifecycle::DmaGuard,
    ) -> (u32, u8, u8) {
        if sqe.nsid != 1 {
            return (0, SCT_GENERIC, SC_INVALID_FIELD);
        }
        match sqe.opcode {
            IO_FLUSH => match self.backend.flush() {
                Ok(()) => (0, SCT_GENERIC, SC_SUCCESS),
                Err(_) => (0, SCT_GENERIC, SC_INTERNAL_ERROR),
            },
            IO_READ => self.exec_rw(sqe, mem, false, guard),
            IO_WRITE => self.exec_rw(sqe, mem, true, guard),
            IO_DSM => self.exec_dsm(sqe, mem, guard),
            _ => (0, SCT_GENERIC, SC_INVALID_OPCODE),
        }
    }

    fn exec_rw<M: GuestMemory>(
        &mut self,
        sqe: &Sqe,
        mem: &mut M,
        is_write: bool,
        guard: &crate::lifecycle::DmaGuard,
    ) -> (u32, u8, u8) {
        let lba = sqe.start_lba();
        let blocks = sqe.num_blocks();
        let cap = self.backend.capacity_sectors();
        let Some(end_lba) = lba.checked_add(blocks as u64) else {
            return (0, SCT_GENERIC, SC_LBA_OUT_OF_RANGE);
        };
        if end_lba > cap {
            return (0, SCT_GENERIC, SC_LBA_OUT_OF_RANGE);
        }
        let sector_size = self.backend.sector_size() as u64;
        let Some(total_u64) = (blocks as u64).checked_mul(sector_size) else {
            return (0, SCT_GENERIC, SC_INVALID_FIELD);
        };
        let Ok(total_len) = usize::try_from(total_u64) else {
            return (0, SCT_GENERIC, SC_INVALID_FIELD);
        };

        let regions: Vec<(Option<DmaRegion>, usize)> = match sqe.psdt() {
            PSDT_PRP => match resolve_prp_regions(mem, sqe.dptr1, sqe.dptr2, total_len) {
                Ok(v) => v.into_iter().map(|r| (Some(r), r.len)).collect(),
                Err(_) => return (0, SCT_GENERIC, SC_DATA_TRANSFER_ERROR),
            },
            PSDT_SGL_DATA => {
                let Ok(root) = SglDescriptor::decode(&sqe.root_sgl_bytes()) else {
                    return (0, SCT_GENERIC, SC_SGL_INVALID_LENGTH);
                };
                match resolve_sgl_regions(mem, root, total_len, !is_write) {
                    Ok(v) => v,
                    Err(NvmeError::InvalidDmaLength) => {
                        return (0, SCT_GENERIC, SC_SGL_INVALID_LENGTH);
                    }
                    Err(_) => return (0, SCT_GENERIC, SC_DATA_TRANSFER_ERROR),
                }
            }
            _ => return (0, SCT_GENERIC, SC_INVALID_FIELD),
        };

        if is_write {
            let mut buf = vec![0u8; total_len];
            let mut pos = 0usize;
            for (region_opt, len) in regions {
                let Some(region) = region_opt else {
                    return (0, SCT_GENERIC, SC_DATA_TRANSFER_ERROR);
                };
                if mem.read(region.addr, &mut buf[pos..pos + len]).is_err() {
                    return (0, SCT_GENERIC, SC_DATA_TRANSFER_ERROR);
                }
                pos += len;
            }
            if !self.lifecycle.is_dma_write_permitted(guard) {
                self.aborted_dma_writes = self.aborted_dma_writes.saturating_add(1);
                return (0, SCT_GENERIC, SC_ABORTED_POWER_LOSS);
            }
            match self.backend.write_at(lba, &buf) {
                Ok(()) => (0, SCT_GENERIC, SC_SUCCESS),
                Err(_) => (0, SCT_GENERIC, SC_INTERNAL_ERROR),
            }
        } else {
            let mut buf = vec![0u8; total_len];
            if self.backend.read_at(lba, &mut buf).is_err() {
                return (0, SCT_GENERIC, SC_INTERNAL_ERROR);
            }
            let mut pos = 0usize;
            for (region_opt, len) in regions {
                if let Some(region) = region_opt
                    && self
                        .write_guest_guarded(mem, region.addr, &buf[pos..pos + len], guard)
                        .is_err()
                {
                    return (0, SCT_GENERIC, SC_ABORTED_POWER_LOSS);
                }
                pos += len;
            }
            (0, SCT_GENERIC, SC_SUCCESS)
        }
    }

    fn exec_dsm<M: GuestMemory>(
        &mut self,
        sqe: &Sqe,
        mem: &mut M,
        guard: &crate::lifecycle::DmaGuard,
    ) -> (u32, u8, u8) {
        if (sqe.cdw11 & DSM_ATTR_DEALLOCATE) == 0 {
            return (0, SCT_GENERIC, SC_SUCCESS);
        }
        if sqe.psdt() != PSDT_PRP {
            return (0, SCT_GENERIC, SC_INVALID_FIELD);
        }
        let Ok(count) = validate_dsm_range_count(sqe.cdw10) else {
            return (0, SCT_GENERIC, SC_INVALID_FIELD);
        };
        let Some(total_len) = count.checked_mul(DSM_RANGE_BYTES) else {
            return (0, SCT_GENERIC, SC_INVALID_FIELD);
        };
        let regions = match resolve_prp_regions(mem, sqe.dptr1, sqe.dptr2, total_len) {
            Ok(v) => v,
            Err(_) => return (0, SCT_GENERIC, SC_DATA_TRANSFER_ERROR),
        };
        let mut raw = vec![0u8; total_len];
        let mut pos = 0usize;
        for r in regions {
            if mem.read(r.addr, &mut raw[pos..pos + r.len]).is_err() {
                return (0, SCT_GENERIC, SC_DATA_TRANSFER_ERROR);
            }
            pos += r.len;
        }

        // Validate every DSM range before mutating backing storage (all-or-nothing bounds check).
        let cap = self.backend.capacity_sectors();
        let mut ranges = Vec::with_capacity(count);
        for i in 0..count {
            let off = i * DSM_RANGE_BYTES;
            let mut entry = [0u8; DSM_RANGE_BYTES];
            entry.copy_from_slice(&raw[off..off + DSM_RANGE_BYTES]);
            let range = DsmRange::decode(&entry);
            if !range.validate_bounds(cap) {
                return (0, SCT_GENERIC, SC_LBA_OUT_OF_RANGE);
            }
            ranges.push(range);
        }
        if !self.lifecycle.is_dma_write_permitted(guard) {
            self.aborted_dma_writes = self.aborted_dma_writes.saturating_add(1);
            return (0, SCT_GENERIC, SC_ABORTED_POWER_LOSS);
        }
        for range in ranges {
            if range.length_blocks > 0
                && self
                    .backend
                    .discard(range.start_lba, range.length_blocks)
                    .is_err()
            {
                return (0, SCT_GENERIC, SC_INTERNAL_ERROR);
            }
        }
        (0, SCT_GENERIC, SC_SUCCESS)
    }

    fn scatter_write<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        regions: &[DmaRegion],
        src: &[u8],
        guard: &crate::lifecycle::DmaGuard,
    ) -> Result<(), NvmeError> {
        let mut pos = 0usize;
        for r in regions {
            self.write_guest_guarded(mem, r.addr, &src[pos..pos + r.len], guard)?;
            pos += r.len;
        }
        Ok(())
    }
}
