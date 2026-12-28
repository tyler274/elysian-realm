//! Integration tests for `elynix-typed-ir`.

use std::collections::BTreeMap;

use elynix_drv::{DrvOutput, parse_drv, to_aterm};
use elynix_typed_ir::{
    AtomicLoweringLatch, DENIED_PCI_SAMSUNG_A80A, DENIED_PCI_SAMSUNG_A80C, InputRef, LicenseTag,
    LoweringError, PolicyConstraint, TargetTriple, TypedDrv, TypedModule, lower_drv, lower_module,
    validate_store_path,
};

const ZERO_SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn sample_drv(name: &str, inputs: Vec<InputRef>) -> TypedDrv {
    let mut env = BTreeMap::new();
    env.insert("z_key".to_owned(), "last".to_owned());
    env.insert("a_key".to_owned(), "first".to_owned());
    TypedDrv {
        name: name.to_owned(),
        target: TargetTriple::X86_64Elysia,
        license: LicenseTag::MitOrApache2,
        builder: "/nix/store/0000-sh".to_owned(),
        args: vec!["-e".to_owned()],
        outputs: vec![
            DrvOutput {
                name: "out".to_owned(),
                path: "/nix/store/1111-out".to_owned(),
                hash_algo: String::new(),
                hash: String::new(),
            },
            DrvOutput {
                name: "dev".to_owned(),
                path: "/nix/store/1111-dev".to_owned(),
                hash_algo: String::new(),
                hash: String::new(),
            },
        ],
        inputs,
        env,
        requested_caps: 0b011,
        pci_devices: vec![(0x1002, 0x13c0)],
    }
}

#[test]
fn canonical_lowering_and_aterm_roundtrip() {
    let drv = sample_drv(
        "/nix/store/aaaa-app.drv",
        vec![
            InputRef::PureStorePath {
                path: "/nix/store/zzz-src".to_owned(),
                sha256_hex: ZERO_SHA256.to_owned(),
            },
            InputRef::PureStorePath {
                path: "/nix/store/aaa-src".to_owned(),
                sha256_hex: ZERO_SHA256.to_owned(),
            },
            InputRef::PureDrvOutput {
                drv_path: "/nix/store/bbbb-dep.drv".to_owned(),
                output: "out".to_owned(),
            },
            InputRef::PureDrvOutput {
                drv_path: "/nix/store/bbbb-dep.drv".to_owned(),
                output: "dev".to_owned(),
            },
        ],
    );
    let lowered = lower_drv(&drv, &PolicyConstraint::default()).unwrap();
    assert_eq!(lowered.platform, "x86_64-elysia");
    assert_eq!(lowered.outputs[0].name, "dev");
    assert_eq!(lowered.outputs[1].name, "out");
    assert_eq!(
        lowered.input_srcs,
        vec!["/nix/store/aaa-src", "/nix/store/zzz-src"]
    );
    assert_eq!(lowered.input_drvs[0].outputs, vec!["dev", "out"]);
    assert_eq!(lowered.env[0].key, "a_key");
    assert_eq!(lowered.env[1].key, "z_key");

    let aterm = to_aterm(&lowered);
    let reparsed = parse_drv(&aterm).unwrap();
    assert_eq!(reparsed, lowered);
}

#[test]
fn policy_enforces_ifd_pci_paths_caps_and_license() {
    let policy = PolicyConstraint {
        allowed_caps: 0b011,
        ..PolicyConstraint::default()
    };

    // Zero-IFD rejection.
    let ifd_drv = sample_drv(
        "/nix/store/aaaa-ifd.drv",
        vec![InputRef::IfdForbidden {
            expr: "builtins.readFile drv".to_owned(),
        }],
    );
    assert!(matches!(
        lower_drv(&ifd_drv, &policy),
        Err(LoweringError::IfdViolation(_))
    ));

    // Unconditional M28.6 PCI denylist rejection.
    let mut pci_drv = sample_drv("/nix/store/aaaa-pci.drv", vec![]);
    pci_drv.pci_devices.push(DENIED_PCI_SAMSUNG_A80A);
    assert_eq!(
        lower_drv(&pci_drv, &policy),
        Err(LoweringError::DeniedPciDevice(0x144d, 0xa80a))
    );
    pci_drv.pci_devices = vec![DENIED_PCI_SAMSUNG_A80C];
    assert_eq!(
        lower_drv(&pci_drv, &policy),
        Err(LoweringError::DeniedPciDevice(0x144d, 0xa80c))
    );

    // Capability violation.
    let mut cap_drv = sample_drv("/nix/store/aaaa-cap.drv", vec![]);
    cap_drv.requested_caps = 0b1000;
    assert_eq!(
        lower_drv(&cap_drv, &policy),
        Err(LoweringError::CapabilityViolation)
    );

    // License violation.
    let mut lic_drv = sample_drv("/nix/store/aaaa-lic.drv", vec![]);
    lic_drv.license = LicenseTag::Restricted;
    assert!(matches!(
        lower_drv(&lic_drv, &policy),
        Err(LoweringError::LicenseViolation(_))
    ));

    // Protected path and traversal rejections.
    for bad in [
        "//boot/efi",
        "//dev/sdd",
        "/ETC/shadow",
        "/var/lib/sbctl/keys",
        "/nix/../boot/efi",
        "/nix/store/a\x7fb",
        "/rpool/dataset",
    ] {
        assert!(
            validate_store_path(bad, 1_024, &[]).is_err(),
            "expected rejection for {bad}"
        );
    }
}

#[test]
fn module_lowering_detects_cycles() {
    let a = sample_drv(
        "/nix/store/aaaa-a.drv",
        vec![InputRef::PureDrvOutput {
            drv_path: "/nix/store/bbbb-b.drv".to_owned(),
            output: "out".to_owned(),
        }],
    );
    let b = sample_drv(
        "/nix/store/bbbb-b.drv",
        vec![InputRef::PureDrvOutput {
            drv_path: "/nix/store/aaaa-a.drv".to_owned(),
            output: "out".to_owned(),
        }],
    );
    let module = TypedModule {
        name: "cyclic".to_owned(),
        policy: PolicyConstraint::default(),
        derivations: vec![a, b],
    };
    assert!(matches!(
        lower_module(&module),
        Err(LoweringError::CycleDetected(_))
    ));

    let acyclic = TypedModule {
        name: "ok".to_owned(),
        policy: PolicyConstraint::default(),
        derivations: vec![sample_drv("/nix/store/aaaa-a.drv", vec![])],
    };
    assert_eq!(lower_module(&acyclic).unwrap().len(), 1);
}

#[test]
fn lowering_latch_fault_absorbs() {
    let latch = AtomicLoweringLatch::new(2, 1);
    assert!(!latch.is_faulted());
    assert_eq!(latch.record_lowered(), (2, 2, false));
    assert_eq!(latch.latch_fault(), (2, 2, true));
    assert_eq!(latch.record_lowered(), (2, 3, true));
    assert!(latch.is_faulted());
}
