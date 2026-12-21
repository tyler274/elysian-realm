//! Zero-`kani::assume` formal proofs for `elysian-install-gui` (`DAB-683`).

use crate::layout::{Layout, Viewport};
use crate::state::{
    InputEvent, InstallStep, InstallerState, MAX_DISKS, SelectionOutcome, default_cyrene_fixture,
};
use crate::theme::Palette;

// Compile-time exhaustive check of every canonical viewport x step x drawer state.
const _: () = {
    let mut vi = 0usize;
    while vi < Viewport::ALL_CANONICAL.len() {
        let vp = Viewport::ALL_CANONICAL[vi];
        let mut si = 0usize;
        while si < InstallStep::ALL.len() {
            let step = InstallStep::ALL[si];
            assert!(Layout::compute(vp, step, false).is_valid());
            assert!(Layout::compute(vp, step, true).is_valid());
            si += 1;
        }
        vi += 1;
    }
};

#[kani::proof]
fn kani_rect_math_overflow_free_and_symmetric() {
    let a = crate::layout::Rect::new(kani::any(), kani::any(), kani::any(), kani::any());
    let b = crate::layout::Rect::new(kani::any(), kani::any(), kani::any(), kani::any());
    assert_eq!(a.overlaps(b), b.overlaps(a));
    if a.w == 0 || a.h == 0 {
        assert!(!a.fits_within(b));
    }
    if a.right().is_none() || a.bottom().is_none() {
        assert!(!a.fits_within(b));
    }
}

#[kani::proof]
fn kani_layout_non_overlapping_and_in_bounds() {
    let drawer_open: bool = kani::any();
    let vp = Viewport::WXGA_1X;
    let bounds = vp.bounds();
    let l = Layout::compute(vp, InstallStep::DiskSafety, drawer_open);

    assert!(l.header.fits_within(bounds));
    assert!(l.sidebar.fits_within(bounds));
    assert!(l.body.fits_within(bounds));
    assert!(l.footer.fits_within(bounds));
    assert!(!l.header.overlaps(l.sidebar));
    assert!(!l.header.overlaps(l.body));
    assert!(!l.header.overlaps(l.footer));
    assert!(!l.sidebar.overlaps(l.body));
    assert!(!l.sidebar.overlaps(l.footer));
    assert!(!l.body.overlaps(l.footer));
    if let Some(dr) = l.drawer {
        assert!(dr.fits_within(bounds));
        assert!(!dr.overlaps(l.header));
        assert!(!dr.overlaps(l.sidebar));
        assert!(!dr.overlaps(l.body));
        assert!(!dr.overlaps(l.footer));
    }

    assert_eq!(l.control_count, 6);
    let c0 = l.controls[0].unwrap().rect;
    let c1 = l.controls[1].unwrap().rect;
    let c2 = l.controls[2].unwrap().rect;
    let c3 = l.controls[3].unwrap().rect;
    let c4 = l.controls[4].unwrap().rect;
    let c5 = l.controls[5].unwrap().rect;
    assert!(c0.fits_within(bounds) && c1.fits_within(bounds) && c2.fits_within(bounds));
    assert!(c3.fits_within(bounds) && c4.fits_within(bounds) && c5.fits_within(bounds));
    assert!(!c0.overlaps(c1) && !c0.overlaps(c2) && !c1.overlaps(c2));
    assert!(!c3.overlaps(c4) && !c3.overlaps(c5) && !c4.overlaps(c5));
    assert!(!c0.overlaps(c3) && !c0.overlaps(c4) && !c0.overlaps(c5));
    assert!(!c1.overlaps(c3) && !c1.overlaps(c4) && !c1.overlaps(c5));
    assert!(!c2.overlaps(c3) && !c2.overlaps(c4) && !c2.overlaps(c5));
}

#[kani::proof]
fn kani_locked_zpool_unclickable_and_unconfirmable() {
    let mut state = InstallerState::new(default_cyrene_fixture());
    state.step = InstallStep::DiskSafety;

    // Arbitrary pointer click anywhere in the 1280x800 viewport.
    let px: u32 = kani::any();
    let py: u32 = kani::any();
    state.handle_event(InputEvent::PointerClick { x: px, y: py }, Viewport::WXGA_1X);

    // Locked ZPools (slots 0 = agents, 1 = rpool) can NEVER be selected.
    if let Some(sel) = state.selected_disk {
        assert!(sel < MAX_DISKS);
        assert!(!state.disks[sel].is_locked());
    }

    // Explicit direct selection of locked slots is always refused.
    assert_eq!(state.try_select_disk(0), SelectionOutcome::RefusedLocked(0));
    assert_eq!(state.try_select_disk(1), SelectionOutcome::RefusedLocked(1));

    // Force-testing confirmation invariant when locked or missing serial ack.
    assert!(!state.try_confirm_install());
    assert!(!state.committed_dry_run);
}

#[kani::proof]
fn kani_wcag_aaa_palette_contrast() {
    let aaa = Palette::high_contrast_aaa();
    assert!(aaa.meets_contrast(700));
    let elysia = Palette::elysia();
    assert!(elysia.meets_contrast(450));
}

#[kani::proof]
fn kani_step_navigation_safe_and_gated() {
    let mut state = InstallerState::new(default_cyrene_fixture());
    let target_idx: usize = kani::any();
    if target_idx >= InstallStep::ALL.len() {
        return;
    }
    let target = InstallStep::ALL[target_idx];
    state.handle_event(InputEvent::JumpStep(target), Viewport::WXGA_1X);
    // Without an unlocked scratch disk selected, state cannot advance past DiskSafety.
    assert!(matches!(
        state.step,
        InstallStep::Welcome | InstallStep::DiskSafety
    ));
    assert!(!state.can_confirm_install());
}
