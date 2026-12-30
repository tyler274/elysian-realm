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

#[kani::proof]
fn kani_headless_rejects_poison_capacity_and_bad_sector() {
    use crate::headless::{
        CAPACITY_POISON_32, CAPACITY_POISON_64, DeviceProbe, HeadlessError, MIN_INSTALL_DISK_BYTES,
        validate_device_probe,
    };

    let capacity_bytes: u64 = kani::any();
    let sector_size: u32 = kani::any();
    let has_existing_zpool: bool = kani::any();
    let read_only: bool = kani::any();

    let probe = DeviceProbe {
        capacity_bytes,
        sector_size,
        has_existing_zpool,
        read_only,
    };
    let res = validate_device_probe(&probe);

    if capacity_bytes == CAPACITY_POISON_32 || capacity_bytes == CAPACITY_POISON_64 {
        assert_eq!(res, Err(HeadlessError::PoisonedCapacity));
    } else if capacity_bytes < MIN_INSTALL_DISK_BYTES {
        assert_eq!(res, Err(HeadlessError::CapacityTooSmall));
    } else if sector_size == 0
        || sector_size == u32::MAX
        || !sector_size.is_power_of_two()
        || sector_size < 512
        || sector_size > 65536
    {
        assert_eq!(res, Err(HeadlessError::InvalidSectorSize));
    } else if has_existing_zpool || read_only {
        assert_eq!(res, Err(HeadlessError::ProtectedTarget));
    } else {
        assert_eq!(res, Ok(()));
    }
}

#[kani::proof]
fn kani_headless_partition_overlap_and_oob_rejected() {
    use crate::headless::{
        DeviceProbe, HeadlessError, MIN_INSTALL_DISK_BYTES, PartitionKind, PartitionSpec,
        SECTOR_ALIGN_BYTES, ranges_overlap, validate_partition_layout,
    };

    let probe = DeviceProbe {
        capacity_bytes: MIN_INSTALL_DISK_BYTES * 2,
        sector_size: 4096,
        has_existing_zpool: false,
        read_only: false,
    };
    let s0: u64 = kani::any();
    let l0: u64 = kani::any();
    let s1: u64 = kani::any();
    let l1: u64 = kani::any();

    let parts = [
        PartitionSpec {
            start_byte: s0,
            len_byte: l0,
            kind: PartitionKind::Esp,
        },
        PartitionSpec {
            start_byte: s1,
            len_byte: l1,
            kind: PartitionKind::ZfsRoot,
        },
    ];
    let res = validate_partition_layout(&probe, &parts);

    if res.is_ok() {
        assert!(l0 > 0 && l1 > 0);
        assert!(s0.is_multiple_of(SECTOR_ALIGN_BYTES) && l0.is_multiple_of(SECTOR_ALIGN_BYTES));
        assert!(s1.is_multiple_of(SECTOR_ALIGN_BYTES) && l1.is_multiple_of(SECTOR_ALIGN_BYTES));
        let e0 = s0.checked_add(l0).unwrap();
        let e1 = s1.checked_add(l1).unwrap();
        assert!(e0 <= probe.capacity_bytes && e1 <= probe.capacity_bytes);
        assert!(!ranges_overlap(s0, l0, s1, l1));
    } else if s0.checked_add(l0).is_none() || s1.checked_add(l1).is_none() {
        assert_eq!(res, Err(HeadlessError::InvalidPartitionBounds));
    }
}

#[kani::proof]
fn kani_headless_stage_transition_strict_linear() {
    use crate::headless::LiveUsbStage;

    let from_idx: usize = kani::any();
    let to_idx: usize = kani::any();
    if from_idx >= LiveUsbStage::ALL.len() || to_idx >= LiveUsbStage::ALL.len() {
        return;
    }
    let from = LiveUsbStage::ALL[from_idx];
    let to = LiveUsbStage::ALL[to_idx];
    assert_eq!(from.can_transition_to(to), to_idx == from_idx + 1);
}

#[kani::proof]
#[kani::unwind(12)]
fn kani_voice_dispatch_never_advances_or_bypasses_kill_switch() {
    use crate::headless::{HeadlessInstaller, VoiceDispatchOutcome, VoiceRejectReason};

    let mut inst = HeadlessInstaller::new();
    let stage_before = inst.stage;
    let enabled: bool = kani::any();
    let kill_switch: bool = kani::any();
    let cmd_epoch: u64 = kani::any();
    let expected_epoch: u64 = kani::any();
    inst.voice_hook_enabled = enabled;

    let outcome = inst.dispatch_voice_command("status", cmd_epoch, expected_epoch, kill_switch);
    assert_eq!(inst.stage, stage_before);
    assert!(!inst.install_executed);
    assert!(!inst.verified);

    if !enabled {
        assert_eq!(
            outcome,
            VoiceDispatchOutcome::Rejected(VoiceRejectReason::HookDisabled)
        );
    } else if kill_switch {
        assert_eq!(
            outcome,
            VoiceDispatchOutcome::Rejected(VoiceRejectReason::KillSwitchTripped)
        );
    } else if cmd_epoch != expected_epoch {
        assert_eq!(
            outcome,
            VoiceDispatchOutcome::Rejected(VoiceRejectReason::StaleEpoch)
        );
    }
}
