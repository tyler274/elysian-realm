//! Host integration and adversarial tests for `elysian-vmm-nvme`.

#![cfg(not(loom))]

use elysian_vmm_nvme::block::{BlockBackend, BlockError, MemBlockBackend};
use elysian_vmm_nvme::cmd::{
    ADMIN_CREATE_IO_CQ, ADMIN_CREATE_IO_SQ, ADMIN_DELETE_IO_CQ, ADMIN_DELETE_IO_SQ,
    ADMIN_GET_FEATURES, ADMIN_IDENTIFY, ADMIN_SET_FEATURES, CNS_ACTIVE_NS_LIST, CNS_CONTROLLER,
    CNS_NAMESPACE, Cqe, DSM_ATTR_DEALLOCATE, DSM_RANGE_BYTES, DsmRange, FEAT_NUMBER_OF_QUEUES,
    IO_DSM, IO_FLUSH, IO_READ, IO_WRITE, PSDT_PRP, PSDT_SGL_DATA, SC_INVALID_FIELD,
    SC_INVALID_OPCODE, SC_INVALID_QUEUE_ID, SC_INVALID_QUEUE_SIZE, SC_LBA_OUT_OF_RANGE,
    SC_SGL_INVALID_LENGTH, SC_SUCCESS, Sqe,
};
use elysian_vmm_nvme::dma::{
    GuestMemory, SglDescriptor, SglType, VecGuestMemory, resolve_prp_regions, resolve_sgl_regions,
};
use elysian_vmm_nvme::lifecycle::LifecycleState;
use elysian_vmm_nvme::regs::{
    BAR0_SIZE, CC_EN, CQE_SIZE, CSTS_RDY, CSTS_SHST_COMPLETE, MMIO_POISON_32, MMIO_POISON_64,
    NSSR_MAGIC, NVME_VS_2_0, PAGE_SIZE, REG_ACQ, REG_AQA, REG_ASQ, REG_CAP, REG_CC, REG_CSTS,
    REG_INTMC, REG_INTMS, REG_NSSR, REG_VS, SECTOR_SIZE, SQE_SIZE, doorbell_offset,
};
use elysian_vmm_nvme::{NvmeController, NvmeError};

const ASQ_ADDR: u64 = 0x1000;
const ACQ_ADDR: u64 = 0x2000;
const IO_SQ1_ADDR: u64 = 0x3000;
const IO_CQ1_ADDR: u64 = 0x4000;
const DATA_PAGE_1: u64 = 0x5000;
const DATA_PAGE_2: u64 = 0x6000;
const DATA_PAGE_3: u64 = 0x7000;
const PRP_LIST_ADDR: u64 = 0x8000;
const SGL_LIST_ADDR: u64 = 0x9000;
const DATA_PAGE_4: u64 = 0xA000;
const DATA_PAGE_5: u64 = 0xB000;
const QUEUE_DEPTH: u16 = 8;

fn setup_controller<B: BlockBackend>(backend: B) -> (NvmeController<B>, VecGuestMemory) {
    let mut ctrl = NvmeController::new(backend);
    let mut mem = VecGuestMemory::new(0x1_0000);
    assert_eq!(ctrl.read_mmio32(REG_VS), NVME_VS_2_0);
    assert_ne!(ctrl.read_mmio64(REG_CAP), 0);
    assert_eq!(ctrl.read_mmio32(REG_CSTS), 0);

    let aqa = ((QUEUE_DEPTH as u32 - 1) << 16) | (QUEUE_DEPTH as u32 - 1);
    ctrl.write_mmio32(REG_AQA, aqa, &mut mem).unwrap();
    ctrl.write_mmio64(REG_ASQ, ASQ_ADDR, &mut mem).unwrap();
    ctrl.write_mmio64(REG_ACQ, ACQ_ADDR, &mut mem).unwrap();
    ctrl.write_mmio32(REG_CC, CC_EN | (6 << 16) | (4 << 20), &mut mem)
        .unwrap();
    assert_eq!(ctrl.read_mmio32(REG_CSTS) & CSTS_RDY, CSTS_RDY);
    (ctrl, mem)
}

fn submit_and_poll<B: BlockBackend>(
    ctrl: &mut NvmeController<B>,
    mem: &mut VecGuestMemory,
    qid: u16,
    sq_base: u64,
    cq_base: u64,
    slot: u16,
    sqe: &Sqe,
) -> Cqe {
    let sqe_addr = sq_base + (slot as u64) * (SQE_SIZE as u64);
    mem.write(sqe_addr, &sqe.encode()).unwrap();
    let db_sq = doorbell_offset(qid, false).unwrap();
    let next_tail = (slot + 1) % QUEUE_DEPTH;
    ctrl.write_mmio32(db_sq, next_tail as u32, mem).unwrap();

    let cqe_addr = cq_base + (slot as u64) * (CQE_SIZE as u64);
    let mut raw_cqe = [0u8; CQE_SIZE];
    mem.read(cqe_addr, &mut raw_cqe).unwrap();
    let cqe = Cqe::decode(&raw_cqe);
    let db_cq = doorbell_offset(qid, true).unwrap();
    ctrl.write_mmio32(db_cq, next_tail as u32, mem).unwrap();
    cqe
}

fn create_io_queue_pair<B: BlockBackend>(ctrl: &mut NvmeController<B>, mem: &mut VecGuestMemory) {
    let cq_sqe = Sqe {
        opcode: ADMIN_CREATE_IO_CQ,
        flags: 0,
        cid: 10,
        nsid: 0,
        dptr1: IO_CQ1_ADDR,
        dptr2: 0,
        cdw10: ((QUEUE_DEPTH as u32 - 1) << 16) | 1,
        cdw11: 0x3, // PC=1, IEN=1
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    let cqe = submit_and_poll(ctrl, mem, 0, ASQ_ADDR, ACQ_ADDR, 0, &cq_sqe);
    assert_eq!(cqe.sc, SC_SUCCESS);

    let sq_sqe = Sqe {
        opcode: ADMIN_CREATE_IO_SQ,
        flags: 0,
        cid: 11,
        nsid: 0,
        dptr1: IO_SQ1_ADDR,
        dptr2: 0,
        cdw10: ((QUEUE_DEPTH as u32 - 1) << 16) | 1,
        cdw11: (1 << 16) | 0x1, // CQID=1, PC=1
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    let cqe = submit_and_poll(ctrl, mem, 0, ASQ_ADDR, ACQ_ADDR, 1, &sq_sqe);
    assert_eq!(cqe.sc, SC_SUCCESS);
}

#[test]
fn full_admin_and_io_lifecycle_prp_and_sgl() {
    let (mut ctrl, mut mem) = setup_controller(MemBlockBackend::new(128));

    // INTMS / INTMC semantics
    ctrl.write_mmio32(REG_INTMS, 0x5, &mut mem).unwrap();
    assert_eq!(ctrl.read_mmio32(REG_INTMS), 0x5);
    ctrl.write_mmio32(REG_INTMC, 0x1, &mut mem).unwrap();
    assert_eq!(ctrl.read_mmio32(REG_INTMC), 0x4);
    ctrl.write_mmio32(REG_INTMC, 0x4, &mut mem).unwrap();

    create_io_queue_pair(&mut ctrl, &mut mem);

    // Identify Controller
    let id_ctrl = Sqe {
        opcode: ADMIN_IDENTIFY,
        flags: 0,
        cid: 20,
        nsid: 0,
        dptr1: DATA_PAGE_1,
        dptr2: 0,
        cdw10: CNS_CONTROLLER as u32,
        cdw11: 0,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    let cqe = submit_and_poll(&mut ctrl, &mut mem, 0, ASQ_ADDR, ACQ_ADDR, 2, &id_ctrl);
    assert_eq!(cqe.sc, SC_SUCCESS);
    assert_eq!(cqe.cid, 20);
    let mut model = [0u8; 24];
    mem.read(DATA_PAGE_1 + 24, &mut model).unwrap();
    assert_eq!(&model, b"Elysian Virtual NVMe 2.0");

    // Identify Namespace 1
    let id_ns = Sqe {
        opcode: ADMIN_IDENTIFY,
        flags: 0,
        cid: 21,
        nsid: 1,
        dptr1: DATA_PAGE_2,
        dptr2: 0,
        cdw10: CNS_NAMESPACE as u32,
        cdw11: 0,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    let cqe = submit_and_poll(&mut ctrl, &mut mem, 0, ASQ_ADDR, ACQ_ADDR, 3, &id_ns);
    assert_eq!(cqe.sc, SC_SUCCESS);
    let mut nsze_bytes = [0u8; 8];
    mem.read(DATA_PAGE_2, &mut nsze_bytes).unwrap();
    assert_eq!(u64::from_le_bytes(nsze_bytes), 128);

    // Active NS list
    let id_list = Sqe {
        opcode: ADMIN_IDENTIFY,
        flags: 0,
        cid: 22,
        nsid: 0,
        dptr1: DATA_PAGE_3,
        dptr2: 0,
        cdw10: CNS_ACTIVE_NS_LIST as u32,
        cdw11: 0,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    let cqe = submit_and_poll(&mut ctrl, &mut mem, 0, ASQ_ADDR, ACQ_ADDR, 4, &id_list);
    assert_eq!(cqe.sc, SC_SUCCESS);
    let mut ns1 = [0u8; 4];
    mem.read(DATA_PAGE_3, &mut ns1).unwrap();
    assert_eq!(u32::from_le_bytes(ns1), 1);

    // Set/Get Features Number of Queues
    let setf = Sqe {
        opcode: ADMIN_SET_FEATURES,
        flags: 0,
        cid: 23,
        nsid: 0,
        dptr1: 0,
        dptr2: 0,
        cdw10: FEAT_NUMBER_OF_QUEUES as u32,
        cdw11: 3 | (3 << 16),
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    let cqe = submit_and_poll(&mut ctrl, &mut mem, 0, ASQ_ADDR, ACQ_ADDR, 5, &setf);
    assert_eq!(cqe.sc, SC_SUCCESS);
    let getf = Sqe {
        opcode: ADMIN_GET_FEATURES,
        flags: 0,
        cid: 24,
        nsid: 0,
        dptr1: 0,
        dptr2: 0,
        cdw10: FEAT_NUMBER_OF_QUEUES as u32,
        cdw11: 0,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    let cqe = submit_and_poll(&mut ctrl, &mut mem, 0, ASQ_ADDR, ACQ_ADDR, 6, &getf);
    assert_eq!(cqe.sc, SC_SUCCESS);
    assert_eq!(cqe.dw0, 3 | (3 << 16));

    // Write 3 pages (24 sectors = 12 KiB) via PRP1 + PRP list
    let p1 = [0x11u8; PAGE_SIZE as usize];
    let p2 = [0x22u8; PAGE_SIZE as usize];
    let p3 = [0x33u8; PAGE_SIZE as usize];
    mem.write(DATA_PAGE_1, &p1).unwrap();
    mem.write(DATA_PAGE_2, &p2).unwrap();
    mem.write(DATA_PAGE_3, &p3).unwrap();
    mem.write(PRP_LIST_ADDR, &DATA_PAGE_2.to_le_bytes())
        .unwrap();
    mem.write(PRP_LIST_ADDR + 8, &DATA_PAGE_3.to_le_bytes())
        .unwrap();

    let wr = Sqe {
        opcode: IO_WRITE,
        flags: PSDT_PRP << 6,
        cid: 100,
        nsid: 1,
        dptr1: DATA_PAGE_1,
        dptr2: PRP_LIST_ADDR,
        cdw10: 0,
        cdw11: 0,
        cdw12: 23, // 24 sectors = 12 KiB
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    let cqe = submit_and_poll(&mut ctrl, &mut mem, 1, IO_SQ1_ADDR, IO_CQ1_ADDR, 0, &wr);
    assert_eq!(cqe.sc, SC_SUCCESS);

    // Read back via SGL LastSegment into DATA_PAGE_4 + DATA_PAGE_5 + BitBucket
    let d1 = SglDescriptor {
        addr: DATA_PAGE_4,
        length: PAGE_SIZE as u32,
        sgl_type: SglType::DataBlock,
        subtype: 0,
    };
    let d2 = SglDescriptor {
        addr: DATA_PAGE_5,
        length: PAGE_SIZE as u32,
        sgl_type: SglType::DataBlock,
        subtype: 0,
    };
    let d3 = SglDescriptor {
        addr: 0,
        length: PAGE_SIZE as u32,
        sgl_type: SglType::BitBucket,
        subtype: 0,
    };
    mem.write(SGL_LIST_ADDR, &d1.encode()).unwrap();
    mem.write(SGL_LIST_ADDR + 16, &d2.encode()).unwrap();
    mem.write(SGL_LIST_ADDR + 32, &d3.encode()).unwrap();
    let root = SglDescriptor {
        addr: SGL_LIST_ADDR,
        length: 48,
        sgl_type: SglType::LastSegment,
        subtype: 0,
    }
    .encode();
    let rd_sgl = Sqe {
        opcode: IO_READ,
        flags: PSDT_SGL_DATA << 6,
        cid: 101,
        nsid: 1,
        dptr1: u64::from_le_bytes(root[0..8].try_into().unwrap()),
        dptr2: u64::from_le_bytes(root[8..16].try_into().unwrap()),
        cdw10: 0,
        cdw11: 0,
        cdw12: 23,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    let cqe = submit_and_poll(&mut ctrl, &mut mem, 1, IO_SQ1_ADDR, IO_CQ1_ADDR, 1, &rd_sgl);
    assert_eq!(cqe.sc, SC_SUCCESS);

    let mut got1 = [0u8; PAGE_SIZE as usize];
    let mut got2 = [0u8; PAGE_SIZE as usize];
    mem.read(DATA_PAGE_4, &mut got1).unwrap();
    mem.read(DATA_PAGE_5, &mut got2).unwrap();
    assert_eq!(got1, p1);
    assert_eq!(got2, p2);

    // Flush
    let flush = Sqe {
        opcode: IO_FLUSH,
        flags: 0,
        cid: 102,
        nsid: 1,
        dptr1: 0,
        dptr2: 0,
        cdw10: 0,
        cdw11: 0,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    let cqe = submit_and_poll(&mut ctrl, &mut mem, 1, IO_SQ1_ADDR, IO_CQ1_ADDR, 2, &flush);
    assert_eq!(cqe.sc, SC_SUCCESS);
    assert_eq!(ctrl.backend().flush_count(), 1);

    // DSM Deallocate LBA 0..8
    let range = DsmRange {
        context_attrs: 0,
        length_blocks: 8,
        start_lba: 0,
    };
    mem.write(DATA_PAGE_1, &range.encode()).unwrap();
    let dsm = Sqe {
        opcode: IO_DSM,
        flags: 0,
        cid: 103,
        nsid: 1,
        dptr1: DATA_PAGE_1,
        dptr2: 0,
        cdw10: 0, // 1 range
        cdw11: DSM_ATTR_DEALLOCATE,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    let cqe = submit_and_poll(&mut ctrl, &mut mem, 1, IO_SQ1_ADDR, IO_CQ1_ADDR, 3, &dsm);
    assert_eq!(cqe.sc, SC_SUCCESS);
    assert_eq!(ctrl.backend().discard_count(), 1);
    assert!(
        ctrl.backend().as_bytes()[..(8 * SECTOR_SIZE as usize)]
            .iter()
            .all(|&b| b == 0)
    );

    // Delete CQ while SQ still references it must fail
    let bad_del_cq = Sqe {
        opcode: ADMIN_DELETE_IO_CQ,
        flags: 0,
        cid: 25,
        nsid: 0,
        dptr1: 0,
        dptr2: 0,
        cdw10: 1,
        cdw11: 0,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    let cqe = submit_and_poll(&mut ctrl, &mut mem, 0, ASQ_ADDR, ACQ_ADDR, 7, &bad_del_cq);
    assert_eq!(cqe.sc, SC_INVALID_QUEUE_ID);

    // Orderly delete SQ then CQ
    let del_sq = Sqe {
        opcode: ADMIN_DELETE_IO_SQ,
        flags: 0,
        cid: 26,
        nsid: 0,
        dptr1: 0,
        dptr2: 0,
        cdw10: 1,
        cdw11: 0,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    // Reset ASQ/ACQ wrap via controller disable/shutdown checks after deleting SQ
    mem.write(ASQ_ADDR, &del_sq.encode()).unwrap();
    ctrl.write_mmio32(doorbell_offset(0, false).unwrap(), 0, &mut mem)
        .unwrap();
    // Shutdown
    ctrl.write_mmio32(REG_CC, CC_EN | (1 << 14), &mut mem)
        .unwrap();
    assert_eq!(
        ctrl.read_mmio32(REG_CSTS) & CSTS_SHST_COMPLETE,
        CSTS_SHST_COMPLETE
    );
    // Disable resets controller
    ctrl.write_mmio32(REG_CC, 0, &mut mem).unwrap();
    assert_eq!(ctrl.read_mmio32(REG_CSTS), 0);
}

#[test]
fn adversarial_bounds_prp_sgl_and_fault_backend() {
    let (mut ctrl, mut mem) = setup_controller(MemBlockBackend::new(16));
    create_io_queue_pair(&mut ctrl, &mut mem);

    // Overflowing LBA + nlb rejected
    let oob_rw = Sqe {
        opcode: IO_READ,
        flags: 0,
        cid: 1,
        nsid: 1,
        dptr1: DATA_PAGE_1,
        dptr2: 0,
        cdw10: 0xFFFF_FFFF,
        cdw11: 0xFFFF_FFFF,
        cdw12: 1,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    let cqe = submit_and_poll(&mut ctrl, &mut mem, 1, IO_SQ1_ADDR, IO_CQ1_ADDR, 0, &oob_rw);
    assert_eq!(cqe.sc, SC_LBA_OUT_OF_RANGE);

    // Unknown opcode fails closed
    let unk = Sqe {
        opcode: 0xFE,
        flags: 0,
        cid: 2,
        nsid: 1,
        dptr1: 0,
        dptr2: 0,
        cdw10: 0,
        cdw11: 0,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    let cqe = submit_and_poll(&mut ctrl, &mut mem, 1, IO_SQ1_ADDR, IO_CQ1_ADDR, 1, &unk);
    assert_eq!(cqe.sc, SC_INVALID_OPCODE);

    // SGL length mismatch rejected
    let bad_sgl = SglDescriptor {
        addr: DATA_PAGE_1,
        length: 256, // command asks for 512 bytes
        sgl_type: SglType::DataBlock,
        subtype: 0,
    }
    .encode();
    let mismatch = Sqe {
        opcode: IO_READ,
        flags: PSDT_SGL_DATA << 6,
        cid: 3,
        nsid: 1,
        dptr1: u64::from_le_bytes(bad_sgl[0..8].try_into().unwrap()),
        dptr2: u64::from_le_bytes(bad_sgl[8..16].try_into().unwrap()),
        cdw10: 0,
        cdw11: 0,
        cdw12: 0, // 1 sector = 512B
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    let cqe = submit_and_poll(
        &mut ctrl,
        &mut mem,
        1,
        IO_SQ1_ADDR,
        IO_CQ1_ADDR,
        2,
        &mismatch,
    );
    assert_eq!(cqe.sc, SC_SGL_INVALID_LENGTH);

    // PRP-list cycle and unaligned PRP2 rejected
    assert_eq!(
        resolve_prp_regions(&mem, DATA_PAGE_1, DATA_PAGE_2 + 4, 8192),
        Err(NvmeError::InvalidPrp)
    );
    // Place a 2-entry PRP list tail at the end of a page whose last entry loops back to itself.
    let self_list = PRP_LIST_ADDR + (PAGE_SIZE - 16);
    mem.write(self_list, &DATA_PAGE_2.to_le_bytes()).unwrap();
    mem.write(self_list + 8, &self_list.to_le_bytes()).unwrap();
    assert_eq!(
        resolve_prp_regions(&mem, DATA_PAGE_1, self_list, 4096 * 4),
        Err(NvmeError::InvalidPrp)
    );

    // SGL bit-bucket rejected for Write
    let bb = SglDescriptor {
        addr: 0,
        length: 512,
        sgl_type: SglType::BitBucket,
        subtype: 0,
    };
    assert_eq!(
        resolve_sgl_regions(&mem, bb, 512, false),
        Err(NvmeError::InvalidSgl)
    );

    // DSM overflow rejected
    let dsm_bad = DsmRange {
        context_attrs: 0,
        length_blocks: 16,
        start_lba: u64::MAX - 4,
    };
    assert!(!dsm_bad.validate_bounds(16));
    assert_eq!(DSM_RANGE_BYTES, 16);

    // Bad Identify CNS rejected
    let bad_ns = Sqe {
        opcode: ADMIN_IDENTIFY,
        flags: 0,
        cid: 4,
        nsid: 99,
        dptr1: DATA_PAGE_1,
        dptr2: 0,
        cdw10: CNS_NAMESPACE as u32,
        cdw11: 0,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    let cqe = submit_and_poll(&mut ctrl, &mut mem, 0, ASQ_ADDR, ACQ_ADDR, 2, &bad_ns);
    assert_eq!(cqe.sc, SC_INVALID_FIELD);

    // Read-only backend surfaces internal error on write
    ctrl.backend_mut().set_read_only(true);
    let ro_wr = Sqe {
        opcode: IO_WRITE,
        flags: 0,
        cid: 5,
        nsid: 1,
        dptr1: DATA_PAGE_1,
        dptr2: 0,
        cdw10: 0,
        cdw11: 0,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    let cqe = submit_and_poll(&mut ctrl, &mut mem, 1, IO_SQ1_ADDR, IO_CQ1_ADDR, 3, &ro_wr);
    assert_eq!(cqe.sct, 0);
    assert_ne!(cqe.sc, SC_SUCCESS);
    assert_eq!(
        ctrl.backend_mut().write_at(0, &[0u8; 512]),
        Err(BlockError::ReadOnly)
    );
}

#[test]
fn mmio_poison_and_surprise_pull_guarantee_zero_post_detach_writes() {
    let (mut ctrl, mut mem) = setup_controller(MemBlockBackend::new(32));

    // Poison mode returns all-ones on MMIO reads and rejects writes.
    ctrl.inject_mmio_poison();
    assert_eq!(ctrl.read_mmio32(REG_VS), MMIO_POISON_32);
    assert_eq!(ctrl.read_mmio32(REG_CSTS), MMIO_POISON_32);
    assert_eq!(ctrl.read_mmio64(REG_CAP), MMIO_POISON_64);
    assert_eq!(
        ctrl.write_mmio32(REG_CC, 0, &mut mem),
        Err(NvmeError::Poisoned)
    );
    ctrl.clear_mmio_poison().unwrap();
    assert_eq!(ctrl.read_mmio32(REG_VS), NVME_VS_2_0);

    // NSSR works while attached.
    ctrl.write_mmio32(REG_NSSR, NSSR_MAGIC, &mut mem).unwrap();
    assert_eq!(ctrl.read_mmio32(REG_CSTS), 0);
    ctrl.write_mmio32(REG_CC, CC_EN | (6 << 16) | (4 << 20), &mut mem)
        .unwrap();
    assert_eq!(ctrl.read_mmio32(REG_CSTS) & CSTS_RDY, CSTS_RDY);

    // Acquire an in-flight DMA guard, then surprise-pull mid-DMA.
    let guard = ctrl.lifecycle().begin_dma().unwrap();
    assert!(ctrl.lifecycle().is_dma_write_permitted(&guard));
    let before = mem.as_slice().to_vec();

    let inflight = ctrl.surprise_pull();
    assert_eq!(inflight, 1);
    assert_eq!(ctrl.lifecycle().snapshot().state, LifecycleState::Detached);
    assert_eq!(ctrl.read_mmio32(REG_CSTS), MMIO_POISON_32);
    assert_eq!(ctrl.read_mmio64(REG_CAP), MMIO_POISON_64);
    assert!(!ctrl.lifecycle().is_dma_write_permitted(&guard));
    assert_eq!(ctrl.lifecycle().begin_dma(), Err(NvmeError::Detached));
    assert_eq!(ctrl.clear_mmio_poison(), Err(NvmeError::Detached));
    assert_eq!(
        ctrl.write_mmio32(REG_CC, CC_EN, &mut mem),
        Err(NvmeError::Detached)
    );
    assert_eq!(
        ctrl.write_mmio32(REG_NSSR, NSSR_MAGIC, &mut mem),
        Err(NvmeError::Detached)
    );
    assert_eq!(mem.as_slice(), before.as_slice());

    ctrl.lifecycle().end_dma(guard);
    assert!(ctrl.lifecycle().try_drain());
}

/// GuestMemory wrapper that injects write failures to verify DmaGuard cleanup on post_cqe error.
struct FailWriteGuestMem {
    inner: VecGuestMemory,
    fail_writes: bool,
}

impl GuestMemory for FailWriteGuestMem {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn read(&self, addr: u64, dst: &mut [u8]) -> Result<(), NvmeError> {
        self.inner.read(addr, dst)
    }
    fn write(&mut self, addr: u64, src: &[u8]) -> Result<(), NvmeError> {
        if self.fail_writes {
            return Err(NvmeError::DmaOutOfBounds);
        }
        self.inner.write(addr, src)
    }
}

#[test]
fn regression_guard_release_qsize_overflow_cc_retry_and_dsm_atomicity() {
    // 1. Failed CC.EN and failed CC.DIS preserve self.cc and allow clean retries.
    let mut ctrl = NvmeController::new(MemBlockBackend::new(32));
    let mut mem = VecGuestMemory::new(0x1_0000);
    assert_eq!(
        ctrl.write_mmio64(BAR0_SIZE, 0x1234, &mut mem),
        Err(NvmeError::InvalidField)
    );
    // Invalid AQA (0) fails enable without flipping CC.EN.
    ctrl.write_mmio32(REG_AQA, 0, &mut mem).unwrap();
    ctrl.write_mmio64(REG_ASQ, ASQ_ADDR, &mut mem).unwrap();
    ctrl.write_mmio64(REG_ACQ, ACQ_ADDR, &mut mem).unwrap();
    assert_eq!(
        ctrl.write_mmio32(REG_CC, CC_EN, &mut mem),
        Err(NvmeError::InvalidQueueSize)
    );
    assert_eq!(ctrl.read_mmio32(REG_CC) & CC_EN, 0);
    assert_eq!(ctrl.read_mmio32(REG_CSTS), 0);

    // Fix AQA and retry enable cleanly.
    let aqa = ((QUEUE_DEPTH as u32 - 1) << 16) | (QUEUE_DEPTH as u32 - 1);
    ctrl.write_mmio32(REG_AQA, aqa, &mut mem).unwrap();
    ctrl.write_mmio32(REG_CC, CC_EN | (6 << 16) | (4 << 20), &mut mem)
        .unwrap();
    assert_eq!(ctrl.read_mmio32(REG_CSTS) & CSTS_RDY, CSTS_RDY);

    // Fail disable while DMA guard is held; CC.EN must remain set so retry succeeds after end_dma.
    let guard = ctrl.lifecycle().begin_dma().unwrap();
    assert_eq!(
        ctrl.write_mmio32(REG_CC, 0, &mut mem),
        Err(NvmeError::DmaInFlight)
    );
    assert_eq!(ctrl.read_mmio32(REG_CC) & CC_EN, CC_EN);
    ctrl.lifecycle().end_dma(guard);
    ctrl.write_mmio32(REG_CC, 0, &mut mem).unwrap();
    assert_eq!(ctrl.read_mmio32(REG_CSTS), 0);

    // Re-enable cleanly for Admin/IO tests below.
    ctrl.write_mmio32(REG_CC, CC_EN | (6 << 16) | (4 << 20), &mut mem)
        .unwrap();

    // 2. CDW10 upper 16 bits == 0xFFFF must not overflow/panic on Create IO CQ/SQ.
    let bad_cq = Sqe {
        opcode: ADMIN_CREATE_IO_CQ,
        flags: 0,
        cid: 1,
        nsid: 0,
        dptr1: IO_CQ1_ADDR,
        dptr2: 0,
        cdw10: 0xFFFF_0001,
        cdw11: 0x3,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    let cqe = submit_and_poll(&mut ctrl, &mut mem, 0, ASQ_ADDR, ACQ_ADDR, 0, &bad_cq);
    assert_eq!(cqe.sc, SC_INVALID_QUEUE_SIZE);

    let cq_ok = Sqe {
        opcode: ADMIN_CREATE_IO_CQ,
        flags: 0,
        cid: 2,
        nsid: 0,
        dptr1: IO_CQ1_ADDR,
        dptr2: 0,
        cdw10: ((QUEUE_DEPTH as u32 - 1) << 16) | 1,
        cdw11: 0x3,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    assert_eq!(
        submit_and_poll(&mut ctrl, &mut mem, 0, ASQ_ADDR, ACQ_ADDR, 1, &cq_ok).sc,
        SC_SUCCESS
    );

    let bad_sq = Sqe {
        opcode: ADMIN_CREATE_IO_SQ,
        flags: 0,
        cid: 3,
        nsid: 0,
        dptr1: IO_SQ1_ADDR,
        dptr2: 0,
        cdw10: 0xFFFF_0001,
        cdw11: (1 << 16) | 0x1,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    let cqe = submit_and_poll(&mut ctrl, &mut mem, 0, ASQ_ADDR, ACQ_ADDR, 2, &bad_sq);
    assert_eq!(cqe.sc, SC_INVALID_QUEUE_SIZE);

    let sq_ok = Sqe {
        opcode: ADMIN_CREATE_IO_SQ,
        flags: 0,
        cid: 4,
        nsid: 0,
        dptr1: IO_SQ1_ADDR,
        dptr2: 0,
        cdw10: ((QUEUE_DEPTH as u32 - 1) << 16) | 1,
        cdw11: (1 << 16) | 0x1,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    assert_eq!(
        submit_and_poll(&mut ctrl, &mut mem, 0, ASQ_ADDR, ACQ_ADDR, 3, &sq_ok).sc,
        SC_SUCCESS
    );

    // 3. DSM rejects non-PRP PSDT and validates all ranges before discarding any range.
    let bad_psdt_dsm = Sqe {
        opcode: IO_DSM,
        flags: PSDT_SGL_DATA << 6,
        cid: 50,
        nsid: 1,
        dptr1: DATA_PAGE_1,
        dptr2: 0,
        cdw10: 0,
        cdw11: DSM_ATTR_DEALLOCATE,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    assert_eq!(
        submit_and_poll(
            &mut ctrl,
            &mut mem,
            1,
            IO_SQ1_ADDR,
            IO_CQ1_ADDR,
            0,
            &bad_psdt_dsm
        )
        .sc,
        SC_INVALID_FIELD
    );

    let r0 = DsmRange {
        context_attrs: 0,
        length_blocks: 4,
        start_lba: 0,
    };
    let r1_oob = DsmRange {
        context_attrs: 0,
        length_blocks: 4,
        start_lba: 30, // capacity is 32, so 30+4 exceeds capacity
    };
    mem.write(DATA_PAGE_1, &r0.encode()).unwrap();
    mem.write(DATA_PAGE_1 + 16, &r1_oob.encode()).unwrap();
    let dsm_partial = Sqe {
        opcode: IO_DSM,
        flags: 0,
        cid: 51,
        nsid: 1,
        dptr1: DATA_PAGE_1,
        dptr2: 0,
        cdw10: 1, // 2 ranges
        cdw11: DSM_ATTR_DEALLOCATE,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    assert_eq!(
        submit_and_poll(
            &mut ctrl,
            &mut mem,
            1,
            IO_SQ1_ADDR,
            IO_CQ1_ADDR,
            1,
            &dsm_partial
        )
        .sc,
        SC_LBA_OUT_OF_RANGE
    );
    assert_eq!(ctrl.backend().discard_count(), 0);

    // 4. Failed post_cqe must release DmaGuard so inflight returns to 0 and disable succeeds.
    let nop_flush = Sqe {
        opcode: IO_FLUSH,
        flags: 0,
        cid: 52,
        nsid: 1,
        dptr1: 0,
        dptr2: 0,
        cdw10: 0,
        cdw11: 0,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
    mem.write(IO_SQ1_ADDR + 2 * (SQE_SIZE as u64), &nop_flush.encode())
        .unwrap();
    let mut failing_mem = FailWriteGuestMem {
        inner: mem,
        fail_writes: true,
    };
    let res = ctrl.write_mmio32(doorbell_offset(1, false).unwrap(), 3, &mut failing_mem);
    assert_eq!(res, Err(NvmeError::DmaOutOfBounds));
    assert_eq!(ctrl.lifecycle().snapshot().inflight, 0);
    ctrl.write_mmio32(REG_CC, 0, &mut failing_mem).unwrap();
    assert_eq!(ctrl.read_mmio32(REG_CSTS), 0);
}
