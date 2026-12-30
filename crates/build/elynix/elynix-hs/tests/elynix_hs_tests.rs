//! Integration tests for `elynix-hs`: canonical JSON schema round-trip,
//! strict rejection of malformed/duplicate/unknown payloads, optional GHC 9.12+
//! bridge path/version confinement, and cross-frontend differential `.drv`
//! hash oracle verification against `tests/typed-elynix-drv-oracle.json`.

use std::collections::BTreeMap;

use elynix_drv::DrvOutput;
use elynix_hs::{
    BridgeStatus, GhcVersion, HsBridgeError, MAX_GHC_TIMEOUT_MS, SCHEMA_ID, clamp_timeout_ms,
    emit_typed_module_json, format_oracle_json, is_supported_ghc_version, parse_ghc_version,
    parse_typed_module_json, probe_ghc, run_differential_oracle, validate_bridge_path,
};
use elynix_typed_ir::{
    DENIED_PCI_SAMSUNG_A80A, InputRef, LicenseTag, LoweringError, PolicyConstraint, TargetTriple,
    TypedDrv, TypedModule, lower_module,
};

#[test]
fn schema_roundtrip_and_strict_rejections() {
    let mut env = BTreeMap::new();
    env.insert("Z".to_owned(), "last".to_owned());
    env.insert("A".to_owned(), "first".to_owned());

    let module = TypedModule {
        name: "sample".to_owned(),
        policy: PolicyConstraint::default(),
        derivations: vec![TypedDrv {
            name: "/nix/store/aaaa-sample.drv".to_owned(),
            target: TargetTriple::X86_64Elysia,
            license: LicenseTag::MitOrApache2,
            builder: "/nix/store/bbbb-sh".to_owned(),
            args: vec!["-c".to_owned(), "echo hi".to_owned()],
            outputs: vec![DrvOutput {
                name: "out".to_owned(),
                path: "/nix/store/cccc-sample".to_owned(),
                hash_algo: String::new(),
                hash: String::new(),
            }],
            inputs: vec![InputRef::PureDrvOutput {
                drv_path: "/nix/store/0000-dep.drv".to_owned(),
                output: "out".to_owned(),
            }],
            env,
            requested_caps: 0,
            pci_devices: vec![(0x10de, 0x2684)],
        }],
    };

    let json = emit_typed_module_json(&module).expect("emit");
    assert!(json.contains(SCHEMA_ID));
    let decoded = parse_typed_module_json(&json).expect("parse");
    assert_eq!(decoded, module);

    // Duplicate key rejected.
    let dup = r#"{"schema":"elynix-typed-module/v1","name":"a","name":"b","derivations":[]}"#;
    assert!(matches!(
        parse_typed_module_json(dup),
        Err(HsBridgeError::DuplicateKey(_))
    ));

    // Wrong schema rejected.
    let bad_schema = r#"{"schema":"elynix-typed-module/v99","name":"a","derivations":[]}"#;
    assert!(matches!(
        parse_typed_module_json(bad_schema),
        Err(HsBridgeError::SchemaMismatch(_))
    ));

    // Unknown field rejected.
    let unknown = r#"{"schema":"elynix-typed-module/v1","name":"a","derivations":[],"evil":true}"#;
    assert!(matches!(
        parse_typed_module_json(unknown),
        Err(HsBridgeError::InvalidSchema(_))
    ));

    // Trailing bytes rejected.
    let trailing = format!("{json} garbage");
    assert!(matches!(
        parse_typed_module_json(&trailing),
        Err(HsBridgeError::InvalidJson(_))
    ));

    // Unescaped control byte rejected.
    let ctrl = "{\"schema\":\"elynix-typed-module/v1\",\"name\":\"a\nb\",\"derivations\":[]}";
    assert!(matches!(
        parse_typed_module_json(ctrl),
        Err(HsBridgeError::InvalidJson(_))
    ));
}

#[test]
fn schema_preserves_m286_pci_denylist_on_lowering() {
    let denied = format!(
        "{{\"schema\":\"{SCHEMA_ID}\",\"name\":\"bad\",\"derivations\":[{{\"name\":\"/nix/store/aaaa-bad.drv\",\"builder\":\"/nix/store/bbbb-sh\",\"target\":\"x86_64-elysia\",\"license\":\"MIT\",\"outputs\":[{{\"name\":\"out\",\"path\":\"/nix/store/cccc-bad\"}}],\"pci\":[\"{:04x}:{:04x}\"]}}]}}",
        DENIED_PCI_SAMSUNG_A80A.0, DENIED_PCI_SAMSUNG_A80A.1
    );
    let module = parse_typed_module_json(&denied).expect("schema parses");
    let err = lower_module(&module).expect_err("M28.6 PCI denylist must reject");
    assert_eq!(
        err,
        LoweringError::DeniedPciDevice(DENIED_PCI_SAMSUNG_A80A.0, DENIED_PCI_SAMSUNG_A80A.1)
    );
}

#[test]
fn ghc_bridge_version_path_timeout_and_optional_absence() {
    assert!(!is_supported_ghc_version(9, 11));
    assert!(is_supported_ghc_version(9, 12));
    assert!(is_supported_ghc_version(10, 0));
    assert_eq!(
        parse_ghc_version("9.12.1\n"),
        Some(GhcVersion {
            major: 9,
            minor: 12,
            patch: 1
        })
    );
    assert_eq!(clamp_timeout_ms(0), 1);
    assert_eq!(
        clamp_timeout_ms(MAX_GHC_TIMEOUT_MS + 99),
        MAX_GHC_TIMEOUT_MS
    );

    for bad in [
        "",
        "/",
        "ghc",
        "/etc/nixos/script.hs",
        "/VAR/LIB/SBCTL/key",
        "/rpool/secret",
        "/nix/store/../evil",
        "/nix/store//bad",
        "/nix/store/bad\0null",
    ] {
        assert!(
            validate_bridge_path(bad).is_err(),
            "expected reject for {bad:?}"
        );
    }
    assert!(validate_bridge_path("/nix/store/0000-ghc/bin/ghc").is_ok());

    // Absence of GHC reports ToolchainOptional without failing CI.
    assert!(matches!(
        probe_ghc(None),
        BridgeStatus::ToolchainOptional { .. }
    ));
    assert!(matches!(
        probe_ghc(Some("/nix/store/nonexistent-ghc-9.12/bin/ghc")),
        BridgeStatus::ToolchainOptional { .. }
    ));
}

#[test]
fn differential_oracle_matches_all_four_frontends_and_golden_json() {
    let report = run_differential_oracle(None).expect("all 4 frontends must match");
    assert_eq!(report.fixtures.len(), 4);
    assert!(report.fixtures.iter().all(|f| f.all_matched));
    assert!(matches!(
        report.ghc_status,
        BridgeStatus::ToolchainOptional { .. }
    ));

    let rendered = format_oracle_json(&report);
    #[cfg(not(miri))]
    if std::env::var("ELYNIX_UPDATE_ORACLE").ok().as_deref() == Some("1") {
        let golden_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../tests/typed-elynix-drv-oracle.json"
        );
        std::fs::write(golden_path, &rendered).expect("write golden oracle");
    }
    let golden = include_str!("../../../../../tests/typed-elynix-drv-oracle.json");
    assert_eq!(rendered, golden);
}
