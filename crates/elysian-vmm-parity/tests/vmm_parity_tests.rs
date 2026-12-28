//! Integration tests for `elysian-vmm-parity` (`M46.6`, `DAB-1948`).

#![forbid(unsafe_code)]

use elysian_vmm::ElysianVmm;
use elysian_vmm::backend::VmmConfig;
use elysian_vmm_parity::VmmParitySubsystem;
use elysian_vmm_parity::audit::{AuditStatus, evaluate_m46_audit};
use elysian_vmm_parity::gfx::{GFX_MMIO_POISON, GfxCapset, GfxError, MAX_GFX_RESOURCES};
use elysian_vmm_parity::pflash::{FlashLockMode, PflashController, PflashError};
use elysian_vmm_parity::xhci::{MAX_TRB_RING_LEN, TrbDesc, XHCI_MMIO_POISON, XhciError};

#[test]
fn gfx_enforces_capset_overflow_registry_and_detach() {
    let mut parity = VmmParitySubsystem::default();
    assert_eq!(
        parity
            .gfx
            .create_resource(1, GfxCapset::UnsafeHostRaw as u32, 64, 64, 4),
        Err(GfxError::CapsetDenied)
    );
    assert_eq!(
        parity
            .gfx
            .create_resource(1, GfxCapset::Virgl2d as u32, u32::MAX, 2, 4),
        Err(GfxError::SizeOutOfBounds)
    );
    for id in 1..=(MAX_GFX_RESOURCES as u32) {
        parity
            .gfx
            .create_resource(id, GfxCapset::Virgl2d as u32, 64, 64, 4)
            .expect("create bounded resource");
    }
    assert_eq!(
        parity
            .gfx
            .create_resource(999, GfxCapset::Virgl2d as u32, 64, 64, 4),
        Err(GfxError::RegistryFull)
    );
    assert!(parity.gfx.submit_command(1, 128).is_ok());
    parity.detach_all();
    assert_eq!(parity.gfx.read_status(), GFX_MMIO_POISON);
    assert_eq!(parity.gfx.submit_command(1, 128), Err(GfxError::Detached));
}

#[test]
fn xhci_validates_slots_ring_wrap_dma_and_detach() {
    let mut parity = VmmParitySubsystem::default();
    assert_eq!(parity.xhci.enable_slot(0), Err(XhciError::InvalidSlot));
    parity.xhci.enable_slot(1).expect("enable slot 1");

    let bad = TrbDesc {
        dma_addr: u64::MAX - 4,
        len: 64,
        cycle: true,
    };
    assert_eq!(
        parity.xhci.submit_trb(1, bad, 1024 * 1024),
        Err(XhciError::InvalidDma)
    );

    let mut cycle = true;
    for step in 0..=MAX_TRB_RING_LEN {
        let trb = TrbDesc {
            dma_addr: 0x1000,
            len: 512,
            cycle,
        };
        let next = parity
            .xhci
            .submit_trb(1, trb, 1024 * 1024)
            .expect("valid trb");
        if step + 1 == MAX_TRB_RING_LEN {
            assert_eq!(next, 0);
            cycle = !cycle;
        }
    }
    parity.detach_all();
    assert_eq!(parity.xhci.read_status(), XHCI_MMIO_POISON);
    assert_eq!(
        parity.xhci.submit_trb(
            1,
            TrbDesc {
                dma_addr: 0x1000,
                len: 64,
                cycle,
            },
            1024 * 1024
        ),
        Err(XhciError::Detached)
    );
}

#[test]
fn pflash_enforces_smm_gate_alignment_and_absorbing_lockdown() {
    let mut ro = PflashController::read_only(65_536);
    assert_eq!(ro.write(0, 4096, true), Err(PflashError::WriteDenied));

    let mut parity = VmmParitySubsystem::new(65_536);
    assert_eq!(parity.pflash.mode(), FlashLockMode::SmmOnly);
    assert_eq!(
        parity.pflash.write(0, 4096, false),
        Err(PflashError::WriteDenied)
    );
    assert_eq!(
        parity.pflash.write(128, 4096, true),
        Err(PflashError::Unaligned)
    );
    assert_eq!(
        parity.pflash.write(65_536, 4096, true),
        Err(PflashError::OutOfBounds)
    );
    assert!(parity.pflash.write(0, 4096, true).is_ok());
    let snap = parity.lock_pflash();
    assert!(snap.pflash_locked);
    assert_eq!(
        parity.pflash.write(0, 4096, true),
        Err(PflashError::WriteDenied)
    );
}

#[test]
fn four_point_audit_passes_models_and_defers_hardware() {
    let vmm = ElysianVmm::new(VmmConfig::default(), 7, 2, None).expect("init vmm");
    let parity = VmmParitySubsystem::default();
    let report = evaluate_m46_audit(&vmm, &parity);
    assert!(report.passed_model_checks());
    assert_eq!(report.points[0].status, AuditStatus::Pass);
    assert_eq!(report.points[1].status, AuditStatus::Pass);
    assert_eq!(report.points[2].status, AuditStatus::Pass);
    assert_eq!(report.points[3].status, AuditStatus::DeferredHardware);
}
