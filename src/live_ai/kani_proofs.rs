//! Zero-`kani::assume` bounded formal verification harnesses for `live_ai`.

use super::accessibility::{ContrastTheme, clamp_brltty_cols, contrast_ratio_x100, meets_wcag_aaa};
use super::install_fsm::{
    InstallerPhase, MIN_INSTALL_DISK_BYTES, can_transition_execute, check_confirm_match,
    check_disk_size_ok,
};

#[kani::proof]
fn kani_wcag_aaa_high_contrast_themes_meet_7_to_1() {
    let dark = ContrastTheme::HighContrastDark.palette();
    let light = ContrastTheme::HighContrastLight.palette();
    assert!(meets_wcag_aaa(dark.fg, dark.bg));
    assert!(meets_wcag_aaa(dark.accent, dark.bg));
    assert!(meets_wcag_aaa(light.fg, light.bg));
    assert!(meets_wcag_aaa(light.accent, light.bg));
    assert!(contrast_ratio_x100(dark.fg, dark.bg) >= 700);
}

#[kani::proof]
fn kani_install_fsm_cannot_execute_unconfirmed() {
    let phase = match kani::any::<u8>() % 6 {
        0 => InstallerPhase::Unplanned,
        1 => InstallerPhase::Planned,
        2 => InstallerPhase::Confirmed,
        3 => InstallerPhase::Executing,
        4 => InstallerPhase::Complete,
        _ => InstallerPhase::Aborted,
    };
    let ok = can_transition_execute(phase);
    assert_eq!(ok, matches!(phase, InstallerPhase::Confirmed));

    let size_bytes: u64 = kani::any();
    assert_eq!(
        check_disk_size_ok(size_bytes),
        size_bytes >= MIN_INSTALL_DISK_BYTES
    );
}

#[kani::proof]
fn kani_install_fsm_requires_matching_hash_to_confirm() {
    let expected_hash: u64 = kani::any();
    let typed_hash: u64 = kani::any();
    let serial_match: bool = kani::any();
    let wwn_match: bool = kani::any();
    let ok = check_confirm_match(serial_match, wwn_match, expected_hash, typed_hash);
    assert_eq!(ok, serial_match && wwn_match && expected_hash == typed_hash);
}

#[kani::proof]
fn kani_brltty_line_bounded_and_clean() {
    let cols: usize = kani::any();
    let capped = clamp_brltty_cols(cols);
    assert!((16..=80).contains(&capped));
}
