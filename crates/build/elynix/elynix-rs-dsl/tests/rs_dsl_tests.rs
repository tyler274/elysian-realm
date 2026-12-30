//! Integration tests for `elynix-rs-dsl`.

use elynix_drv::{parse_drv, to_aterm};
use elynix_rs_dsl::{
    Aarch64, AtomicDslLatch, DENIED_PCI_A80A, DENIED_PCI_A80C, Drv, DslError, Elysia, HasIfd,
    IfdState, Linux, MAX_DRV_ARGS, MitOrApache2, Restricted, X86_64, ZeroIfd, build_module,
    is_pci_allowed, is_storage_path_allowed, lower_module_to_drv, resolve_target,
};
use elynix_typed_ir::{PolicyConstraint, TargetTriple};

const SAMPLE_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn zero_ifd_drv_lowers_and_roundtrips_aterm() {
    let drv =
        Drv::<X86_64, Elysia, MitOrApache2>::new("/nix/store/aaaa-app.drv", "/nix/store/0000-sh")
            .arg("-e")
            .env("Z_KEY", "last")
            .env("A_KEY", "first")
            .output("out", "/nix/store/1111-out")
            .output("dev", "/nix/store/1111-dev")
            .pure_input("/nix/store/2222-src", SAMPLE_HASH)
            .pci_device::<0x1002, 0x13c0>()
            .requested_caps(0b011)
            .lower_zero_ifd()
            .unwrap();

    assert_eq!(drv.platform, "x86_64-elysia");
    assert_eq!(drv.outputs[0].name, "dev");
    assert_eq!(drv.outputs[1].name, "out");
    assert_eq!(drv.env[0].key, "A_KEY");
    assert_eq!(drv.env[1].key, "Z_KEY");
    assert_eq!(parse_drv(&to_aterm(&drv)).unwrap(), drv);
    assert_eq!(
        resolve_target::<Aarch64, Linux>(),
        TargetTriple::Aarch64Linux
    );
}

#[test]
fn compile_time_policy_helpers_and_hardening() {
    assert!(!is_pci_allowed(DENIED_PCI_A80A.0, DENIED_PCI_A80A.1));
    assert!(!is_pci_allowed(DENIED_PCI_A80C.0, DENIED_PCI_A80C.1));
    assert!(is_pci_allowed(0x1002, 0x13c0));
    const { assert!(ZeroIfd::IS_ZERO_IFD) };
    const { assert!(!HasIfd::IS_ZERO_IFD) };

    // #6286 hardening: bare "/" rejected.
    let bare = Drv::<X86_64, Elysia, MitOrApache2>::new("/", "/nix/store/0000-sh");
    assert_eq!(bare.into_typed_drv(), Err(DslError::BareRootPath));

    // #6286 hardening: args.len() > MAX_DRV_ARGS rejected.
    let mut many =
        Drv::<X86_64, Elysia, MitOrApache2>::new("/nix/store/aaaa-args.drv", "/nix/store/0000-sh")
            .output("out", "/nix/store/1111-out");
    for i in 0..=MAX_DRV_ARGS {
        many = many.arg(format!("arg-{i}"));
    }
    assert_eq!(
        many.into_typed_drv(),
        Err(DslError::TooManyArgs(MAX_DRV_ARGS + 1))
    );

    for bad in [
        "/",
        "//boot/efi",
        "//dev/sdd",
        "/ETC/passwd",
        "/rpool/root",
        "/var/lib/sbctl/keys",
        "/nix/../boot/efi",
        "/nix/store/a\x7fb",
    ] {
        assert!(!is_storage_path_allowed(bad), "expected denial for {bad}");
    }
    assert!(is_storage_path_allowed("/nix/store/1111-ok"));

    let restricted =
        Drv::<X86_64, Elysia, Restricted>::new("/nix/store/aaaa-res.drv", "/nix/store/0000-sh")
            .output("out", "/nix/store/1111-out");
    assert!(restricted.lower_zero_ifd().is_err());

    let td =
        Drv::<X86_64, Elysia, MitOrApache2>::new("/nix/store/aaaa-mod.drv", "/nix/store/0000-sh")
            .output("out", "/nix/store/1111-out")
            .into_typed_drv()
            .unwrap();
    let module = build_module("demo", PolicyConstraint::default(), vec![td]).unwrap();
    assert_eq!(lower_module_to_drv(&module).unwrap().len(), 1);
}

#[test]
fn dsl_latch_fault_absorbs() {
    let latch = AtomicDslLatch::new(3, 1);
    assert!(!latch.is_faulted());
    assert_eq!(latch.record_compiled(), (3, 2, false));
    assert_eq!(latch.latch_fault(), (3, 2, true));
    assert_eq!(latch.record_compiled(), (3, 3, true));
    assert!(latch.is_faulted());
}
