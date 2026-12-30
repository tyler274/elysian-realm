//! Integration tests for `elysian-m50-audit`.

use elysian_milestone_audits::m50::{
    M50_AUDITED_CRATES, bar32_end_valid, gop_dims_valid, has_no_high_findings,
    is_clean_room_license, run_m50_audit,
};

#[test]
fn m50_audit_has_zero_high_findings_and_checks_predicates() {
    let findings = run_m50_audit();
    assert!(has_no_high_findings(&findings));
    for id in ["M50-01", "M50-02", "M50-03", "M50-04", "M50-05", "M50-06"] {
        assert!(findings.iter().any(|f| f.id == id), "missing {id}");
    }
    assert!(bar32_end_valid(0x1000, 0x1000));
    assert!(!bar32_end_valid(0, 8 * 1024 * 1024 * 1024));
    assert!(gop_dims_valid(1920, 1080, 4));
    assert!(!gop_dims_valid(0, 1080, 4));
}

#[test]
fn all_m50_crates_are_mit_or_apache_with_zero_copyleft() {
    let elynix_ws = include_str!("../../../build/elynix/Cargo.toml");
    let ws_license = elynix_ws
        .lines()
        .find_map(|l| l.strip_prefix("license = "))
        .expect("elynix workspace license")
        .trim()
        .trim_matches('"');
    assert!(is_clean_room_license(ws_license));

    let manifests = [
        (
            "elysian-antt-bridge",
            include_str!("../../elysian-antt-bridge/Cargo.toml"),
        ),
        (
            "elysian-x86-model-oracle",
            include_str!("../../elysian-x86-model-oracle/Cargo.toml"),
        ),
        (
            "elysian-aarch64-model",
            include_str!("../../elysian-aarch64-model/Cargo.toml"),
        ),
        (
            "elysian-uefi-model",
            include_str!("../../elysian-uefi-model/Cargo.toml"),
        ),
        (
            "elysian-rattle-target",
            include_str!("../../elysian-rattle-target/Cargo.toml"),
        ),
        (
            "elynix/elynix-rattle",
            include_str!("../../../build/elynix/elynix-rattle/Cargo.toml"),
        ),
    ];
    assert_eq!(manifests.len(), M50_AUDITED_CRATES.len());
    for (name, text) in manifests {
        if let Some(raw) = text.lines().find_map(|l| l.strip_prefix("license = ")) {
            let license = raw.trim().trim_matches('"');
            assert!(is_clean_room_license(license), "{name}: {license}");
        } else {
            assert!(
                text.lines().any(|l| l.trim() == "license.workspace = true"),
                "{name} missing license"
            );
        }
    }
    assert!(!is_clean_room_license("LGPL-2.1-or-later"));
    assert!(!is_clean_room_license("GPL-3.0-only"));
}
