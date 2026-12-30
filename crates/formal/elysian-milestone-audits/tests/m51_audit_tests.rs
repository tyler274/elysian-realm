//! Integration and license-isolation tests for `elysian-m51-audit`.

use elysian_milestone_audits::m51::{
    M51_AUDITED_PRS, M51_EXPECTED_NEW_UNSAFE_ITEMS, align_reloc_in_bounds,
    contains_copyleft_or_simpipe_leak, has_no_high_findings, is_clean_room_license,
    mem_map_ptr_consistent, pa_is_page_aligned, run_m51_audit,
};

#[test]
fn m51_audit_has_zero_high_findings_and_verifies_boundaries() {
    let findings = run_m51_audit();
    assert!(has_no_high_findings(&findings));
    assert_eq!(M51_AUDITED_PRS.len(), 6);
    assert_eq!(M51_EXPECTED_NEW_UNSAFE_ITEMS, 11);
    for id in ["M51-01", "M51-02", "M51-03", "M51-04", "M51-05", "M51-06"] {
        assert!(findings.iter().any(|f| f.id == id), "missing {id}");
    }
    assert!(pa_is_page_aligned(0x8020_0000));
    assert!(!pa_is_page_aligned(0x8020_0001));
    assert!(mem_map_ptr_consistent(0, 0));
    assert!(mem_map_ptr_consistent(0x8000_0000, 4));
    assert!(!mem_map_ptr_consistent(0, 1));
    assert!(!mem_map_ptr_consistent(0x8000_0004, 1));
    assert!(align_reloc_in_bounds(16, 8, 4, 32));
    assert!(!align_reloc_in_bounds(16, -4, 0, 32));
    assert!(!align_reloc_in_bounds(30, 8, 0, 32));
    assert!(!align_reloc_in_bounds(u64::MAX, 1, 0, u64::MAX));
}

#[test]
fn m51_elysian_realm_crates_are_clean_room_with_zero_copyleft_leaks() {
    let manifests = [
        (
            "elysian-riscv64-model",
            include_str!("../../elysian-riscv64-model/Cargo.toml"),
        ),
        (
            "elysian-simpipe-oracle",
            include_str!("../../elysian-simpipe-oracle/Cargo.toml"),
        ),
        ("elysian-m51-audit", include_str!("../Cargo.toml")),
    ];
    for (name, text) in manifests {
        let raw = text
            .lines()
            .find_map(|l| l.strip_prefix("license = "))
            .expect("license field")
            .trim()
            .trim_matches('"');
        assert!(is_clean_room_license(raw), "{name}: {raw}");
    }
    assert!(is_clean_room_license("Apache-2.0"));
    assert!(!is_clean_room_license("GPL-3.0-or-later"));
    assert!(!is_clean_room_license("LGPL-2.1-or-later"));

    let oracle_sources = [
        (
            "lib.rs",
            include_str!("../../elysian-simpipe-oracle/src/lib.rs"),
        ),
        (
            "preset.rs",
            include_str!("../../elysian-simpipe-oracle/src/preset.rs"),
        ),
        (
            "runner.rs",
            include_str!("../../elysian-simpipe-oracle/src/runner.rs"),
        ),
        (
            "confinement.rs",
            include_str!("../../elysian-simpipe-oracle/src/confinement.rs"),
        ),
        (
            "metrics.rs",
            include_str!("../../elysian-simpipe-oracle/src/metrics.rs"),
        ),
        (
            "parity.rs",
            include_str!("../../elysian-simpipe-oracle/src/parity.rs"),
        ),
    ];
    for (name, text) in oracle_sources {
        for (idx, line) in text.lines().enumerate() {
            assert!(
                !contains_copyleft_or_simpipe_leak(line),
                "unexpected copyleft/simpipe reference in {name}:{}: {line}",
                idx + 1
            );
        }
    }
    assert!(contains_copyleft_or_simpipe_leak(
        "use leondavi_simpipe::core;"
    ));
    assert!(contains_copyleft_or_simpipe_leak(
        "// SPDX-License-Identifier: GPL-3.0-or-later"
    ));
}
