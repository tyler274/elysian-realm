//! Integration tests for `elysian-app-corpus-oracle` (synthetic inputs only).

use elysian_app_corpus_oracle::{
    AtomicCorpusLatch, BinaryFormat, CorpusError, CorpusVerdict, ELF_MACHINE_X86_64,
    ExternalRunRequest, ExternalRunnerPolicy, FAT_MAGIC, LinuxCompatSpec, MAX_RUNNER_ARGS,
    MH_MAGIC_64, MacOsCompatSpec, OsDomain, PE_MACHINE_AMD64, RunnerOutcome, WindowsPrefixSpec,
    WorkloadKind, evaluate_external_run, evaluate_linux_workload, evaluate_macos_workload,
    evaluate_windows_workload, parse_elf64, parse_macho_or_fat, parse_pe64, validate_confined_path,
};

fn synthetic_elf64(p_flags: u32) -> Vec<u8> {
    let mut b = vec![0u8; 64 + 56];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[18..20].copy_from_slice(&ELF_MACHINE_X86_64.to_le_bytes());
    b[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    b[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    b[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    // PT_LOAD = 1
    b[64..68].copy_from_slice(&1u32.to_le_bytes());
    b[68..72].copy_from_slice(&p_flags.to_le_bytes());
    b
}

fn synthetic_pe64(sec_chars: u32) -> Vec<u8> {
    // DOS header (64B) + COFF (24B) + PE32+ opt header (16B) + 1 section (40B)
    let mut b = vec![0u8; 64 + 24 + 16 + 40];
    b[0..2].copy_from_slice(b"MZ");
    b[60..64].copy_from_slice(&64u32.to_le_bytes());
    b[64..68].copy_from_slice(b"PE\0\0");
    b[68..70].copy_from_slice(&PE_MACHINE_AMD64.to_le_bytes());
    b[70..72].copy_from_slice(&1u16.to_le_bytes()); // num_sections
    b[84..86].copy_from_slice(&16u16.to_le_bytes()); // opt_size
    b[88..90].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+ magic
    b[104 + 36..104 + 40].copy_from_slice(&sec_chars.to_le_bytes());
    b
}

fn synthetic_macho64(initprot: u32, maxprot: u32) -> Vec<u8> {
    let mut b = vec![0u8; 32 + 72];
    b[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    b[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes()); // arm64
    b[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds
    b[20..24].copy_from_slice(&72u32.to_le_bytes()); // sizeofcmds
    b[32..36].copy_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
    b[36..40].copy_from_slice(&72u32.to_le_bytes()); // cmdsize
    b[32 + 56..32 + 60].copy_from_slice(&maxprot.to_le_bytes());
    b[32 + 60..32 + 64].copy_from_slice(&initprot.to_le_bytes());
    b
}

#[test]
fn mode1_parsers_enforce_wx_across_elf_pe_and_macho() {
    let elf = parse_elf64(&synthetic_elf64(5)).unwrap(); // R|X
    assert_eq!(elf.format, BinaryFormat::Elf64);
    assert!(elf.is_x86_64);
    assert_eq!(
        parse_elf64(&synthetic_elf64(3)), // W|X
        Err(CorpusError::WxViolation)
    );

    let pe = parse_pe64(&synthetic_pe64(0x6000_0020)).unwrap(); // R|X
    assert_eq!(pe.format, BinaryFormat::Pe64);
    assert_eq!(
        parse_pe64(&synthetic_pe64(0xA000_0000)), // W|X
        Err(CorpusError::WxViolation)
    );

    let macho = parse_macho_or_fat(&synthetic_macho64(5, 5)).unwrap();
    assert_eq!(macho.format, BinaryFormat::Macho64);
    assert!(!macho.is_x86_64);
    assert_eq!(
        parse_macho_or_fat(&synthetic_macho64(6, 6)),
        Err(CorpusError::WxViolation)
    );

    let mut fat = vec![0u8; 64];
    fat[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
    fat[4..8].copy_from_slice(&1u32.to_be_bytes());
    fat[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
    fat[16..20].copy_from_slice(&32u32.to_be_bytes());
    fat[20..24].copy_from_slice(&16u32.to_be_bytes());
    assert_eq!(
        parse_macho_or_fat(&fat).unwrap().format,
        BinaryFormat::MachoFat32
    );

    let linux_rep = evaluate_linux_workload(
        elf,
        LinuxCompatSpec {
            workload: WorkloadKind::SystemdClient,
            has_pipewire_m38: true,
            has_systemd_m47: true,
        },
    );
    assert_eq!(linux_rep.verdict, CorpusVerdict::Pass);

    let aagl_fail = evaluate_windows_workload(
        pe,
        WindowsPrefixSpec {
            workload: WorkloadKind::AaglLauncherPrefix,
            case_insensitive_fs: false,
            has_fast_veh: true,
            has_dx12_directstorage: true,
            external_opt_in: false,
        },
    );
    assert_eq!(aagl_fail.verdict, CorpusVerdict::Fail);

    let aagl_optin = evaluate_windows_workload(
        pe,
        WindowsPrefixSpec {
            workload: WorkloadKind::AaglLauncherPrefix,
            case_insensitive_fs: true,
            has_fast_veh: true,
            has_dx12_directstorage: true,
            external_opt_in: false,
        },
    );
    assert_eq!(aagl_optin.verdict, CorpusVerdict::OptInRequired);

    let lmb_optin = evaluate_windows_workload(
        pe,
        WindowsPrefixSpec {
            workload: WorkloadKind::LarpMoreBetterHook,
            case_insensitive_fs: true,
            has_fast_veh: true,
            has_dx12_directstorage: true,
            external_opt_in: false,
        },
    );
    assert_eq!(lmb_optin.verdict, CorpusVerdict::OptInRequired);

    let metal_gap = evaluate_macos_workload(
        macho,
        MacOsCompatSpec {
            workload: WorkloadKind::MetalOverVulkan,
            has_dyld4_loader: true,
            has_metal_lowering: false,
        },
    );
    assert_eq!(metal_gap.verdict, CorpusVerdict::GapDocumented);
}

#[test]
fn mode2_runner_enforces_opt_in_silicon_and_sandbox_confinement() {
    let root = "/agents/elysian/host/work/corpus-sandbox";
    assert!(validate_confined_path(&format!("{root}/bin/app"), root));
    for bad in [
        "/",
        root,
        "/agents/elysian/host/work/corpus-sandbox-evil/bin/app",
        "/agents/elysian/host/work/corpus-sandbox/../escape",
        "//boot/efi",
        "/dev/sdd",
        "/ETC/passwd",
        "/var/lib/sbctl/keys",
        "/rpool/data",
    ] {
        assert!(!validate_confined_path(bad, root), "should deny {bad}");
    }

    let mut policy = ExternalRunnerPolicy {
        opt_in: false,
        sandbox_root: root.to_owned(),
        allow_network: false,
        max_runtime_ms: 10_000,
        max_mem_mib: 1_024,
        allowed_domains: vec![OsDomain::Linux, OsDomain::Windows],
    };
    let req = ExternalRunRequest {
        domain: OsDomain::Windows,
        workload: WorkloadKind::AaglLauncherPrefix,
        binary_path: "/agents/elysian/host/work/corpus-sandbox/aagl/launcher.exe",
        prefix_path: Some("/agents/elysian/host/work/corpus-sandbox/aagl/prefix"),
        arg_count: 2,
        requires_gpu_silicon: false,
        gpu_silicon_attached: false,
    };
    assert_eq!(
        evaluate_external_run(&policy, &req),
        RunnerOutcome::SkippedNotOptedIn
    );
    policy.opt_in = true;
    assert_eq!(
        evaluate_external_run(&policy, &req),
        RunnerOutcome::ReadyToExecute
    );
    assert_eq!(
        evaluate_external_run(
            &policy,
            &ExternalRunRequest {
                requires_gpu_silicon: true,
                gpu_silicon_attached: false,
                ..req
            }
        ),
        RunnerOutcome::HardwareBlocked
    );
    assert_eq!(
        evaluate_external_run(
            &policy,
            &ExternalRunRequest {
                arg_count: MAX_RUNNER_ARGS + 1,
                ..req
            }
        ),
        RunnerOutcome::SandboxDenied("too_many_args")
    );
    assert_eq!(
        evaluate_external_run(
            &policy,
            &ExternalRunRequest {
                domain: OsDomain::MacOs,
                ..req
            }
        ),
        RunnerOutcome::SandboxDenied("domain_not_allowed")
    );

    let latch = AtomicCorpusLatch::new(2, 1);
    assert!(!latch.is_faulted());
    assert_eq!(latch.record_evaluated(), (2, 2, false));
    assert_eq!(latch.latch_fault(), (2, 2, true));
    assert_eq!(latch.record_evaluated(), (2, 3, true));
    assert!(latch.is_faulted());
}
