//! Comprehensive integration and Miri tests for `elysian-uefi-model`.

use elysian_uefi_model::{
    EFI_PAGE_SIZE, EfiMemoryType, FramebufferInfo, HandoverContract, IMAGE_FILE_MACHINE_ARM64,
    IMAGE_FILE_MACHINE_X64, MemoryDescriptor, PE32_PLUS_MAGIC, SbatComponent, SecureBootMode,
    SecureBootState, SystemTableHeader, Tpm2PcrBank, UefiArch, UefiBootState, UefiError, UefiPhase,
    VerifyDecision, sha256, validate_handover, validate_pe_uki,
};

fn build_synthetic_pe(machine: u16, section_names: &[&[u8]], wx_violation: bool) -> Vec<u8> {
    let pe_off = 0x80usize;
    let opt_size = 0x70usize;
    let sec_table = pe_off + 4 + 20 + opt_size;
    let data_start = sec_table + section_names.len() * 40;
    let mut img = vec![0u8; data_start + 64];
    img[0..2].copy_from_slice(b"MZ");
    img[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
    img[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    img[pe_off + 4..pe_off + 6].copy_from_slice(&machine.to_le_bytes());
    img[pe_off + 6..pe_off + 8].copy_from_slice(&(section_names.len() as u16).to_le_bytes());
    img[pe_off + 20..pe_off + 22].copy_from_slice(&(opt_size as u16).to_le_bytes());
    img[pe_off + 24..pe_off + 26].copy_from_slice(&PE32_PLUS_MAGIC.to_le_bytes());
    for (i, name) in section_names.iter().enumerate() {
        let e = sec_table + i * 40;
        let len = name.len().min(8);
        img[e..e + len].copy_from_slice(&name[..len]);
        img[e + 16..e + 20].copy_from_slice(&16u32.to_le_bytes());
        img[e + 20..e + 24].copy_from_slice(&(data_start as u32).to_le_bytes());
        let chars: u32 = if wx_violation {
            0x8000_0000 | 0x2000_0000
        } else {
            0x4000_0000
        };
        img[e + 36..e + 40].copy_from_slice(&chars.to_le_bytes());
    }
    img
}

#[test]
fn memory_map_lifecycle_and_exit_boot_services() {
    let bad_hdr = SystemTableHeader {
        signature: 0,
        revision: 0,
        crc32_valid: false,
    };
    assert!(UefiBootState::new(bad_hdr).is_err());

    let mut boot = UefiBootState::new(SystemTableHeader::new_uefi_2_10()).expect("valid hdr");
    boot.insert_region(MemoryDescriptor {
        mem_type: EfiMemoryType::Conventional,
        phys_start: 0x10_0000,
        num_pages: 16,
        attribute: 0xf,
    })
    .expect("conventional");
    boot.insert_region(MemoryDescriptor {
        mem_type: EfiMemoryType::RuntimeServicesCode,
        phys_start: 0x20_0000,
        num_pages: 4,
        attribute: 0x8000_0000_0000_000f,
    })
    .expect("runtime");
    assert_eq!(
        boot.insert_region(MemoryDescriptor {
            mem_type: EfiMemoryType::LoaderData,
            phys_start: 0x10_2000,
            num_pages: 2,
            attribute: 0xf,
        }),
        Err(UefiError::MemoryOverlap)
    );
    let old_key = boot.get_memory_map().expect("key");
    let addr = boot
        .allocate_pages(4, EfiMemoryType::LoaderData)
        .expect("alloc");
    assert_eq!(addr, 0x10_0000);
    assert!(boot.memory_map().is_valid());
    // Stale map_key rejected!
    assert_eq!(
        boot.exit_boot_services(old_key),
        Err(UefiError::StaleMapKey)
    );
    boot.free_pages(addr, 4).expect("free");
    let final_key = boot.get_memory_map().expect("final key");
    assert!(final_key > old_key);
    boot.exit_boot_services(final_key).expect("exit");
    assert_eq!(boot.phase(), UefiPhase::Exited);
    assert_eq!(
        boot.allocate_pages(1, EfiMemoryType::LoaderData),
        Err(UefiError::BootServicesExited)
    );
    assert_eq!(
        boot.exit_boot_services(final_key),
        Err(UefiError::BootServicesExited)
    );
}

#[test]
fn secure_boot_modes_dbx_override_and_sbat() {
    let mut sb = SecureBootState::new_setup();
    let pk = sha256(b"pk-key");
    let kek = sha256(b"kek-key");
    let good = sha256(b"good-uki");
    let bad = sha256(b"revoked-uki");
    assert_eq!(sb.verify_image(&bad, &[]), VerifyDecision::Allow);
    sb.enroll_kek(kek, false).expect("setup kek");
    sb.enroll_db(good, false).expect("setup db good");
    sb.enroll_db(bad, false).expect("setup db bad");
    sb.enroll_pk(pk).expect("pk -> user");
    assert_eq!(sb.mode(), SecureBootMode::User);
    assert!(sb.enroll_db(sha256(b"unsigned"), false).is_err());
    sb.revoke_dbx(bad, true).expect("dbx revoke");
    // dbx always wins over db!
    assert_eq!(sb.verify_image(&bad, &[]), VerifyDecision::Deny);
    assert_eq!(sb.verify_image(&good, &[]), VerifyDecision::Allow);
    sb.set_sbat_min_generation("philia093", 3).expect("sbat 3");
    assert!(sb.set_sbat_min_generation("philia093", 2).is_err());
    assert_eq!(
        sb.verify_image(
            &good,
            &[SbatComponent {
                name: "philia093".to_owned(),
                generation: 2
            }]
        ),
        VerifyDecision::Deny
    );
    sb.enter_audit_mode().expect("audit");
    assert_eq!(sb.verify_image(&bad, &[]), VerifyDecision::AuditViolation);
    sb.enter_deployed_mode().expect("deployed");
    assert!(sb.enter_audit_mode().is_err());
    assert_eq!(sb.verify_image(&bad, &[]), VerifyDecision::Deny);
    assert!(sb.clear_pk(&kek).is_err());
    sb.clear_pk(&pk).expect("clear pk");
    assert_eq!(sb.mode(), SecureBootMode::Setup);
}

#[test]
fn tpm_pcr_chain_pe_uki_and_dual_arch_handover() {
    // FIPS 180-4 empty-string known-answer test.
    let empty_digest = sha256(b"");
    assert_eq!(
        empty_digest[..4],
        [0xe3, 0xb0, 0xc4, 0x42],
        "SHA-256 empty prefix"
    );

    let mut bank = Tpm2PcrBank::new();
    let d0 = sha256(b"ovmf-firmware");
    let d7 = sha256(b"secure-boot-policy");
    assert_eq!(bank.extend_pcr(0, d0).expect("pcr0"), 1);
    assert_eq!(bank.extend_pcr(7, d7).expect("pcr7"), 2);
    assert_eq!(bank.extend_count(0).expect("cnt0"), 1);
    assert!(bank.extend_pcr(8, d0).is_err());
    assert!(bank.verify_event_log());

    let x64_uki = build_synthetic_pe(
        IMAGE_FILE_MACHINE_X64,
        &[b".linux", b".initrd", b".cmdline", b".osrel", b".sbat"],
        false,
    );
    let info = validate_pe_uki(&x64_uki).expect("x64 uki");
    assert!(info.uki.is_complete_uki());
    let arm_wx = build_synthetic_pe(IMAGE_FILE_MACHINE_ARM64, &[b".text"], true);
    assert!(validate_pe_uki(&arm_wx).is_err());

    let mut boot = UefiBootState::new(SystemTableHeader::new_uefi_2_10()).expect("boot");
    boot.insert_region(MemoryDescriptor {
        mem_type: EfiMemoryType::Conventional,
        phys_start: 0x10_0000,
        num_pages: 64,
        attribute: 0xf,
    })
    .expect("ram");
    boot.insert_region(MemoryDescriptor {
        mem_type: EfiMemoryType::RuntimeServicesData,
        phys_start: 0x40_0000,
        num_pages: 8,
        attribute: 0xf,
    })
    .expect("rt");
    let key = boot.get_memory_map().expect("key");
    let contract = HandoverContract {
        arch: UefiArch::X86_64,
        map_key: key,
        acpi_rsdp: 0x20_0000,
        dtb_addr: 0,
        kernel_heap_base: 0x10_0000,
        kernel_heap_size: 8 * EFI_PAGE_SIZE,
        framebuffer: Some(FramebufferInfo {
            base: 0xe000_0000,
            width: 1920,
            height: 1080,
            stride_bytes: 1920 * 4,
        }),
        require_measured_boot: true,
    };
    // Must fail before ExitBootServices.
    assert!(validate_handover(&boot, &bank, contract).is_err());
    boot.exit_boot_services(key).expect("exit");
    validate_handover(&boot, &bank, contract).expect("x64 handover ok");

    // Overlapping RuntimeServicesData heap must be rejected.
    let mut bad_heap = contract;
    bad_heap.kernel_heap_base = 0x40_0000;
    assert_eq!(
        validate_handover(&boot, &bank, bad_heap),
        Err(UefiError::MemoryOverlap)
    );

    // AArch64 with DTB only succeeds.
    let arm_contract = HandoverContract {
        arch: UefiArch::AArch64,
        acpi_rsdp: 0,
        dtb_addr: 0x30_0000,
        ..contract
    };
    validate_handover(&boot, &bank, arm_contract).expect("arm64 handover ok");
}
