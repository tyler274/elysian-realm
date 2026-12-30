//! Integration tests for `elysian-m49-audit`.

use elysian_milestone_audits::m49::{
    M49_AUDITED_CRATES, has_no_high_findings, is_clean_room_license, run_deterministic_audit,
};

#[test]
fn m49_deterministic_audit_has_zero_high_findings() {
    let findings = run_deterministic_audit();
    assert!(has_no_high_findings(&findings));
    assert!(findings.iter().any(|f| f.id == "M49-01"));
    assert!(findings.iter().any(|f| f.id == "M49-02"));
    assert!(findings.iter().any(|f| f.id == "M49-03"));
}

#[test]
fn all_m49_crates_are_mit_or_apache_with_zero_copyleft() {
    let manifests = [
        (
            "elysian-sys",
            include_str!("../../../os/elysian-sys/Cargo.toml"),
        ),
        (
            "elysian-libudev-abi",
            include_str!("../../../os/elysian-libudev-abi/Cargo.toml"),
        ),
        (
            "elysian-libsystemd-abi",
            include_str!("../../../os/elysian-libsystemd-abi/Cargo.toml"),
        ),
        (
            "elysian-libnss-systemd-abi",
            include_str!("../../../os/elysian-libnss-systemd-abi/Cargo.toml"),
        ),
        (
            "elysian-pam-systemd-abi",
            include_str!("../../../os/elysian-pam-systemd-abi/Cargo.toml"),
        ),
        (
            "elysian-app-corpus-oracle",
            include_str!("../../../os/elysian-app-corpus-oracle/Cargo.toml"),
        ),
        (
            "elysian-systemd-oracle",
            include_str!("../../../os/elysian-systemd-oracle/Cargo.toml"),
        ),
    ];
    assert_eq!(manifests.len(), M49_AUDITED_CRATES.len());
    for (name, text) in manifests {
        let license = text
            .lines()
            .find_map(|l| l.strip_prefix("license = "))
            .expect("license key present")
            .trim()
            .trim_matches('"');
        assert!(
            is_clean_room_license(license),
            "crate {name} has non-clean-room license: {license}"
        );
    }
    assert!(!is_clean_room_license("LGPL-2.1-or-later"));
    assert!(!is_clean_room_license("GPL-2.0-only"));
}
