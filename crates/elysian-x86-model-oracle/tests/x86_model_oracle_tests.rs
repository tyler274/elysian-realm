//! Integration and Miri-clean unit tests for `elysian-x86-model-oracle`.

#![forbid(unsafe_code)]

use elysian_x86_model_oracle::{
    AtomicX86OracleLatch, CR0_CD, CR0_NW, CR0_PE, CR0_PG, CR0_WP, CR4_LA57, CR4_PAE, CR4_PCIDE,
    Cr3Switch, DmaBusState, DmaDirection, DmaTransaction, EFER_LMA, EFER_LME, EFER_NXE, EFER_SVME,
    MAX_DMA_LEN_BYTES, MAX_PCID, MAX_PHYS_ADDR, MAX_SVM_ASID, MAX_X86_RUN_ARGS,
    MAX_X86_RUN_MEM_MIB, MAX_X86_RUN_STEPS, MAX_X86_RUN_TIMEOUT_MS, MAX_X86_RUN_VCPUS, MemoryType,
    MmioAccess, MmioRegion, NPF_INFO_EXECUTE, NPF_INFO_PRESENT, NPF_INFO_RESERVED, NPF_INFO_USER,
    NPF_INFO_WRITE, NptExitClass, PAGE_SIZE_1G, PAGE_SIZE_2M, PAGE_SIZE_4K, PageMapping, PageSize,
    PatMsr, PciBar, PciDeviceId, VMCB_INTERCEPT_SHUTDOWN, VMCB_INTERCEPT_VMRUN, VmcbState,
    X86_ORACLE_EPOCH_MASK, X86_ORACLE_FAULT_BIT, X86OracleError, X86RunConfig, X86RunDecision,
    build_x86_run_argv, effective_memory_type, is_canonical_va, is_pci_denylisted,
    pack_oracle_latch, regions_disjoint, unpack_oracle_latch, validate_confined_path,
    validate_cr3_switch, validate_mmio_access, validate_npt_transition, validate_page_mapping,
    validate_pci_bar, validate_vmcb_entry, validate_x86_run_config,
};

fn valid_run_cfg() -> X86RunConfig {
    X86RunConfig {
        opt_in: true,
        allowed_root: "/agents/elysian/host/tmp".to_string(),
        box_dir: "/agents/elysian/host/tmp/x86-box-1".to_string(),
        kernel_image: "/agents/elysian/host/tmp/x86-box-1/elysia.elf".to_string(),
        max_steps: 100_000,
        mem_mib: 512,
        timeout_ms: 10_000,
        vcpus: 2,
        args: vec!["console=ttyS0".to_string()],
    }
}

fn valid_vmcb() -> VmcbState {
    VmcbState {
        asid: 7,
        efer: EFER_SVME | EFER_LME | EFER_LMA | EFER_NXE,
        cr0: CR0_PE | CR0_WP | CR0_PG,
        cr4: CR4_PAE | CR4_PCIDE,
        cr3: 0x0010_0000,
        ncr3: 0x0020_0000,
        np_enable: true,
        intercept_misc1: VMCB_INTERCEPT_SHUTDOWN,
        intercept_misc2: VMCB_INTERCEPT_VMRUN,
        guest_rip: 0xFFFF_8000_0000_1000,
        guest_rsp: 0xFFFF_8000_0010_0000,
    }
}

#[test]
fn runner_opt_in_and_confinement() {
    let mut cfg = valid_run_cfg();
    cfg.opt_in = false;
    assert_eq!(
        validate_x86_run_config(&cfg),
        Ok(X86RunDecision::SkippedOptInRequired)
    );

    cfg.opt_in = true;
    assert_eq!(
        validate_x86_run_config(&cfg),
        Ok(X86RunDecision::Authorized)
    );
    let argv = build_x86_run_argv(&cfg).unwrap();
    assert_eq!(argv[0], "--box");
    assert_eq!(argv[1], cfg.box_dir);
    assert!(argv.contains(&"--".to_string()));

    for bad in [
        "",
        "/",
        "relative/path",
        "/agents/elysian/host/tmp/../etc",
        "/agents/elysian/host/tmp//box",
        "/agents/elysian/host/tmp/./box",
        "/agents/elysian/host/tmp/box/.",
        "/agents/elysian/host/tmp/box\\sub",
        "/agents/elysian/host/tmp/box\0evil",
        "/agents/elysian/host/tmp/box\x7f",
        "/agents/elysian/host/tmp/box\n",
    ] {
        assert_eq!(
            validate_confined_path(bad),
            Err(X86OracleError::InvalidBoxPath),
            "expected InvalidBoxPath for {bad:?}"
        );
    }

    for forbidden in [
        "/boot",
        "/BOOT/vmlinuz",
        "/dev/sda",
        "/ETC/passwd",
        "/proc/self/mem",
        "/Sys/firmware",
        "/rpool/dataset",
        "/var/lib/sbctl/keys",
        "/VAR/LIB/SBCTL",
    ] {
        assert_eq!(
            validate_confined_path(forbidden),
            Err(X86OracleError::ForbiddenHostPath),
            "expected ForbiddenHostPath for {forbidden:?}"
        );
    }

    // Prefix spoofing check: allowed_root sibling must fail.
    assert_eq!(validate_confined_path("/bootleg/box"), Ok(()));
    let mut spoof = valid_run_cfg();
    spoof.box_dir = "/agents/elysian/host/tmp2/box".to_string();
    spoof.kernel_image = "/agents/elysian/host/tmp2/box/elysia.elf".to_string();
    assert_eq!(
        validate_x86_run_config(&spoof),
        Err(X86OracleError::InvalidBoxPath)
    );

    // Kernel outside box_dir must fail.
    let mut esc = valid_run_cfg();
    esc.kernel_image = "/agents/elysian/host/tmp/other/elysia.elf".to_string();
    assert_eq!(
        validate_x86_run_config(&esc),
        Err(X86OracleError::InvalidBoxPath)
    );
}

#[test]
fn runner_bounds_and_arg_hygiene() {
    let mut cfg = valid_run_cfg();
    cfg.max_steps = 0;
    assert_eq!(
        validate_x86_run_config(&cfg),
        Err(X86OracleError::RunBoundExceeded)
    );
    cfg.max_steps = MAX_X86_RUN_STEPS + 1;
    assert_eq!(
        validate_x86_run_config(&cfg),
        Err(X86OracleError::RunBoundExceeded)
    );

    cfg = valid_run_cfg();
    cfg.mem_mib = MAX_X86_RUN_MEM_MIB + 1;
    assert_eq!(
        validate_x86_run_config(&cfg),
        Err(X86OracleError::RunBoundExceeded)
    );

    cfg = valid_run_cfg();
    cfg.timeout_ms = MAX_X86_RUN_TIMEOUT_MS + 1;
    assert_eq!(
        validate_x86_run_config(&cfg),
        Err(X86OracleError::RunBoundExceeded)
    );

    cfg = valid_run_cfg();
    cfg.vcpus = MAX_X86_RUN_VCPUS + 1;
    assert_eq!(
        validate_x86_run_config(&cfg),
        Err(X86OracleError::RunBoundExceeded)
    );

    cfg = valid_run_cfg();
    cfg.args = vec!["a".to_string(); MAX_X86_RUN_ARGS + 1];
    assert_eq!(
        validate_x86_run_config(&cfg),
        Err(X86OracleError::RunBoundExceeded)
    );

    for bad_arg in ["--box", "--box=/etc", "--privileged", "--host-net", "x\0y"] {
        cfg = valid_run_cfg();
        cfg.args = vec![bad_arg.to_string()];
        assert_eq!(
            validate_x86_run_config(&cfg),
            Err(X86OracleError::InvalidRunArg)
        );
    }
}

#[test]
fn pat_msr_and_effective_memory_type_matrix() {
    // Default Linux/UEFI-like PAT: WB, WC, UC-, UC, WB, WC, UC-, UC
    let raw = 0x0007_0106_0007_0106u64;
    let pat = PatMsr::decode(raw).unwrap();
    assert_eq!(pat.entry(false, false, false), MemoryType::Wb);
    assert_eq!(pat.entry(true, false, false), MemoryType::Wc);
    assert_eq!(pat.entry(false, true, false), MemoryType::UcMinus);
    assert_eq!(pat.entry(true, true, false), MemoryType::Uc);
    assert_eq!(pat.entry(false, false, true), MemoryType::Wb);

    // Reserved encoding 2 and 3 must fail.
    assert_eq!(
        PatMsr::decode(0x0000_0000_0000_0002),
        Err(X86OracleError::ReservedPatEncoding)
    );
    assert_eq!(
        PatMsr::decode(0x0300_0000_0000_0000),
        Err(X86OracleError::ReservedPatEncoding)
    );

    assert_eq!(
        effective_memory_type(MemoryType::Uc, MemoryType::Wb),
        Ok(MemoryType::Uc)
    );
    assert_eq!(
        effective_memory_type(MemoryType::Wb, MemoryType::Wc),
        Ok(MemoryType::Wc)
    );
    assert_eq!(
        effective_memory_type(MemoryType::Wc, MemoryType::Wb),
        Ok(MemoryType::Wc)
    );
    assert_eq!(
        effective_memory_type(MemoryType::Wb, MemoryType::UcMinus),
        Ok(MemoryType::Uc)
    );
    assert_eq!(
        effective_memory_type(MemoryType::Wc, MemoryType::UcMinus),
        Ok(MemoryType::Wc)
    );
    assert_eq!(
        effective_memory_type(MemoryType::Wb, MemoryType::Wt),
        Ok(MemoryType::Wt)
    );
    assert_eq!(
        effective_memory_type(MemoryType::Wb, MemoryType::Wp),
        Ok(MemoryType::Wp)
    );
    assert_eq!(
        effective_memory_type(MemoryType::Wt, MemoryType::Wp),
        Ok(MemoryType::Uc)
    );
    assert_eq!(
        effective_memory_type(MemoryType::UcMinus, MemoryType::Wb),
        Err(X86OracleError::InvalidMemoryTypeCombo)
    );
}

#[test]
fn pci_bar_mmio_and_denylist() {
    let ok_bar = PciBar {
        device: PciDeviceId {
            vendor_id: 0x10DE,
            device_id: 0x2684,
        },
        base: 0x0000_00FC_0000_0000,
        size: 0x0010_0000,
        is_64bit: true,
        prefetchable: true,
        is_mmio: true,
    };
    assert_eq!(validate_pci_bar(ok_bar), Ok(()));

    for dev_id in [0xA80A, 0xA80C] {
        let denied = PciDeviceId {
            vendor_id: 0x144D,
            device_id: dev_id,
        };
        assert!(is_pci_denylisted(denied));
        let mut bad_bar = ok_bar;
        bad_bar.device = denied;
        assert_eq!(
            validate_pci_bar(bad_bar),
            Err(X86OracleError::DenylistedPciDevice)
        );
    }

    // Misaligned / non-power-of-two / 32-bit overflow.
    let mut bad = ok_bar;
    bad.size = 3 * PAGE_SIZE_4K;
    assert_eq!(validate_pci_bar(bad), Err(X86OracleError::InvalidBarOrMmio));
    bad = ok_bar;
    bad.base += PAGE_SIZE_4K;
    assert_eq!(validate_pci_bar(bad), Err(X86OracleError::InvalidBarOrMmio));
    bad = ok_bar;
    bad.is_64bit = false;
    assert_eq!(validate_pci_bar(bad), Err(X86OracleError::InvalidBarOrMmio));
    bad = ok_bar;
    bad.base = MAX_PHYS_ADDR - 0x0FFF;
    bad.size = PAGE_SIZE_4K;
    assert_eq!(validate_pci_bar(bad), Ok(()));
    bad.base = MAX_PHYS_ADDR + 1;
    assert_eq!(validate_pci_bar(bad), Err(X86OracleError::InvalidBarOrMmio));

    let r1 = MmioRegion {
        base: 0xFE00_0000,
        size: PAGE_SIZE_4K,
        effective_type: MemoryType::Uc,
        prefetchable: false,
    };
    let r2 = MmioRegion {
        base: 0xFE00_1000,
        size: PAGE_SIZE_4K,
        effective_type: MemoryType::Wc,
        prefetchable: true,
    };
    assert_eq!(regions_disjoint(r1, r2), Ok(true));
    let mut r_overlap = r2;
    r_overlap.base = 0xFE00_0800;
    assert_eq!(regions_disjoint(r1, r_overlap), Ok(false));

    assert_eq!(
        validate_mmio_access(
            r1,
            MmioAccess {
                addr: 0xFE00_0004,
                width: 4,
                is_write: true,
            }
        ),
        Ok(())
    );
    assert_eq!(
        validate_mmio_access(
            r1,
            MmioAccess {
                addr: 0xFE00_0002,
                width: 4,
                is_write: false,
            }
        ),
        Err(X86OracleError::InvalidMmioAccess)
    );
    let mut r_wb = r1;
    r_wb.effective_type = MemoryType::Wb;
    assert_eq!(
        validate_mmio_access(
            r_wb,
            MmioAccess {
                addr: 0xFE00_0000,
                width: 4,
                is_write: false,
            }
        ),
        Err(X86OracleError::InvalidMmioAccess)
    );
    let mut r_wc_nonpref = r1;
    r_wc_nonpref.effective_type = MemoryType::Wc;
    assert_eq!(
        validate_mmio_access(
            r_wc_nonpref,
            MmioAccess {
                addr: 0xFE00_0000,
                width: 4,
                is_write: false,
            }
        ),
        Err(X86OracleError::InvalidMmioAccess)
    );
}

#[test]
fn dma_state_machine_and_iommu_isolation() {
    let mut tx = DmaTransaction {
        state: DmaBusState::Idle,
        device: PciDeviceId {
            vendor_id: 0x1AF4,
            device_id: 0x1041,
        },
        device_domain: 4,
        buffer_domain: 4,
        buffer_addr: 0x1000_0000,
        len: 4096,
        direction: DmaDirection::HostToDevice,
        targets_mmio: false,
        allow_p2p_mmio: false,
    };
    assert_eq!(tx.start(), Err(X86OracleError::InvalidDmaTransition));
    tx.prepare().unwrap();
    tx.authorize().unwrap();
    tx.start().unwrap();
    tx.complete().unwrap();
    assert_eq!(tx.state, DmaBusState::Completed);
    assert_eq!(tx.fault(), Err(X86OracleError::InvalidDmaTransition));

    // Denylisted device faults immediately on prepare.
    let mut denied = tx;
    denied.state = DmaBusState::Idle;
    denied.device = PciDeviceId {
        vendor_id: 0x144D,
        device_id: 0xA80A,
    };
    assert_eq!(denied.prepare(), Err(X86OracleError::DenylistedPciDevice));
    assert_eq!(denied.state, DmaBusState::Faulted);

    // Oversized DMA fails.
    let mut big = tx;
    big.state = DmaBusState::Idle;
    big.len = MAX_DMA_LEN_BYTES + 8;
    assert_eq!(big.prepare(), Err(X86OracleError::InvalidDmaTransition));

    // Domain mismatch and unapproved P2P MMIO fail.
    let mut mismatch = tx;
    mismatch.state = DmaBusState::Idle;
    mismatch.buffer_domain = 9;
    mismatch.prepare().unwrap();
    assert_eq!(
        mismatch.authorize(),
        Err(X86OracleError::InvalidDmaTransition)
    );
    assert_eq!(mismatch.state, DmaBusState::Faulted);

    let mut p2p = tx;
    p2p.state = DmaBusState::Idle;
    p2p.targets_mmio = true;
    p2p.allow_p2p_mmio = false;
    p2p.prepare().unwrap();
    assert_eq!(p2p.authorize(), Err(X86OracleError::InvalidDmaTransition));
    assert_eq!(p2p.state, DmaBusState::Faulted);
}

#[test]
fn svm_vmcb_npt_and_cr3_paging_invariants() {
    let cur = valid_vmcb();
    assert_eq!(validate_vmcb_entry(&cur), Ok(()));

    let mut bad = cur;
    bad.asid = 0;
    assert_eq!(
        validate_vmcb_entry(&bad),
        Err(X86OracleError::InvalidVmcbState)
    );
    bad = cur;
    bad.asid = MAX_SVM_ASID + 1;
    assert_eq!(
        validate_vmcb_entry(&bad),
        Err(X86OracleError::InvalidVmcbState)
    );
    bad = cur;
    bad.intercept_misc2 = 0;
    assert_eq!(
        validate_vmcb_entry(&bad),
        Err(X86OracleError::InvalidVmcbState)
    );
    bad = cur;
    bad.efer &= !EFER_SVME;
    assert_eq!(
        validate_vmcb_entry(&bad),
        Err(X86OracleError::InvalidVmcbState)
    );
    bad = cur;
    bad.cr0 = (cur.cr0 & !CR0_CD) | CR0_NW;
    assert_eq!(
        validate_vmcb_entry(&bad),
        Err(X86OracleError::InvalidVmcbState)
    );
    bad = cur;
    bad.ncr3 = 0;
    assert_eq!(
        validate_vmcb_entry(&bad),
        Err(X86OracleError::InvalidVmcbState)
    );
    bad = cur;
    bad.guest_rip = 0x0001_0000_0000_0000;
    assert_eq!(
        validate_vmcb_entry(&bad),
        Err(X86OracleError::InvalidVmcbState)
    );
    bad.cr4 |= CR4_LA57;
    assert!(is_canonical_va(bad.guest_rip, true));
    assert_eq!(validate_vmcb_entry(&bad), Ok(()));

    // NPT exit classification and safety checks.
    assert_eq!(
        validate_npt_transition(&cur, &cur, 0x0004_0000, 0),
        Ok(NptExitClass::NotPresent)
    );
    assert_eq!(
        validate_npt_transition(&cur, &cur, 0x0004_0000, NPF_INFO_PRESENT | NPF_INFO_WRITE),
        Ok(NptExitClass::WriteViolation)
    );
    assert_eq!(
        validate_npt_transition(&cur, &cur, 0x0004_0000, NPF_INFO_PRESENT | NPF_INFO_EXECUTE),
        Ok(NptExitClass::ExecuteViolation)
    );
    assert_eq!(
        validate_npt_transition(&cur, &cur, 0x0004_0000, NPF_INFO_PRESENT | NPF_INFO_USER),
        Ok(NptExitClass::UserViolation)
    );
    assert_eq!(
        validate_npt_transition(
            &cur,
            &cur,
            0x0004_0000,
            NPF_INFO_PRESENT | NPF_INFO_RESERVED
        ),
        Err(X86OracleError::InvalidNptTransition)
    );
    let mut switched = cur;
    switched.ncr3 = 0x0030_0000;
    assert_eq!(
        validate_npt_transition(&cur, &switched, 0x0004_0000, 0),
        Err(X86OracleError::InvalidNptTransition)
    );
    switched.asid = 8;
    assert_eq!(
        validate_npt_transition(&cur, &switched, 0x0004_0000, 0),
        Ok(NptExitClass::NotPresent)
    );

    // CR3 paging-switch and W^X page mapping.
    let p0 = Cr3Switch {
        cr3_pa: 0x0010_0000,
        pcid: 1,
        pcide_enabled: true,
        la57: false,
        nxe_enabled: true,
        no_flush: false,
    };
    let p1 = Cr3Switch {
        cr3_pa: 0x0020_0000,
        pcid: 2,
        pcide_enabled: true,
        la57: false,
        nxe_enabled: true,
        no_flush: true,
    };
    assert_eq!(validate_cr3_switch(&p0, &p1), Ok(()));

    let mut bad_p = p1;
    bad_p.pcid = MAX_PCID + 1;
    assert_eq!(
        validate_cr3_switch(&p0, &bad_p),
        Err(X86OracleError::InvalidCr3Switch)
    );
    bad_p = p1;
    bad_p.pcid = 1;
    assert_eq!(
        validate_cr3_switch(&p0, &bad_p),
        Err(X86OracleError::InvalidCr3Switch)
    );
    bad_p = p1;
    bad_p.nxe_enabled = false;
    assert_eq!(
        validate_cr3_switch(&p0, &bad_p),
        Err(X86OracleError::InvalidCr3Switch)
    );

    assert_eq!(
        validate_page_mapping(PageMapping {
            va: 0xFFFF_8000_0020_0000,
            pa: 0x0020_0000,
            size: PageSize::Size2M,
            la57: false,
            writable: true,
            executable: false,
        }),
        Ok(())
    );
    assert_eq!(
        validate_page_mapping(PageMapping {
            va: 0xFFFF_8000_4000_0000,
            pa: PAGE_SIZE_1G,
            size: PageSize::Size1G,
            la57: false,
            writable: false,
            executable: true,
        }),
        Ok(())
    );
    assert_eq!(
        validate_page_mapping(PageMapping {
            va: 0xFFFF_8000_0000_1000,
            pa: 0x0000_1000,
            size: PageSize::Size4K,
            la57: false,
            writable: true,
            executable: true,
        }),
        Err(X86OracleError::InvalidPageMapping)
    );
    assert_eq!(
        validate_page_mapping(PageMapping {
            va: 0xFFFF_8000_0000_1000,
            pa: 0x0020_0000,
            size: PageSize::Size2M,
            la57: false,
            writable: true,
            executable: false,
        }),
        Err(X86OracleError::InvalidPageMapping)
    );
    assert_eq!(PAGE_SIZE_2M, 2_097_152);
}

#[test]
fn latch_pack_unpack_and_absorbing_fault() {
    let raw = pack_oracle_latch(X86_ORACLE_EPOCH_MASK, 42, true);
    assert_ne!(raw & X86_ORACLE_FAULT_BIT, 0);
    assert_eq!(unpack_oracle_latch(raw), (X86_ORACLE_EPOCH_MASK, 42, true));

    let latch = AtomicX86OracleLatch::new(3, 1);
    assert_eq!(latch.snapshot(), (3, 1, false));
    assert_eq!(latch.record_step(), (3, 2, false));
    assert_eq!(latch.advance_epoch(), (4, 0, false));
    assert_eq!(latch.trip_fault(), (4, 0, true));
    assert!(latch.is_faulted());
    assert_eq!(latch.record_step(), (4, 0, true));
    assert_eq!(latch.advance_epoch(), (4, 0, true));
    assert_eq!(latch.snapshot(), (4, 0, true));
}
