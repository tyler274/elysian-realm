use super::*;

#[kani::proof]
fn kani_dogfood_config_enforces_pure_elysia_and_rollback() {
    let cfg = DogfoodTrialConfig {
        memory_mib: kani::any(),
        vcpus: kani::any(),
        boot_timeout_secs: kani::any(),
        build_timeout_secs: kani::any(),
        trial_index: kani::any(),
        pure_elysia_boot: kani::any(),
        zfs_cow_rollback: kani::any(),
        allow_host_storage_rw: kani::any(),
    };
    if validate_trial_config(&cfg).is_ok() {
        assert!(cfg.pure_elysia_boot);
        assert!(cfg.zfs_cow_rollback);
        assert!(!cfg.allow_host_storage_rw);
        assert!(cfg.memory_mib >= DOGFOOD_MIN_MEMORY_MIB);
        assert!(cfg.vcpus >= 1 && cfg.vcpus <= DOGFOOD_MAX_VCPUS);
    }
}

#[kani::proof]
fn kani_dogfood_ux_bounds_strict() {
    let snap = DesktopUxSnapshot {
        clipboard_ok: kani::any(),
        dnd_ok: kani::any(),
        portal_file_picker_ok: kani::any(),
        portal_screencast_ok: kani::any(),
        ime_ok: kani::any(),
        hidpi_scale_pct: kani::any(),
        vrr_period_ns: kani::any(),
        hdr10_peak_nits: kani::any(),
    };
    if let Ok(count) = check_desktop_ux_invariants(&snap) {
        assert!(count == DOGFOOD_UX_REQUIRED_COUNT);
        assert!(snap.clipboard_ok && snap.dnd_ok && snap.ime_ok);
        assert!(snap.portal_file_picker_ok && snap.portal_screencast_ok);
        assert!(snap.hidpi_scale_pct >= DOGFOOD_HIDPI_MIN_SCALE_PCT);
        assert!(snap.hidpi_scale_pct <= DOGFOOD_HIDPI_MAX_SCALE_PCT);
        assert!(snap.hdr10_peak_nits <= DOGFOOD_HDR10_MAX_NITS);
    }
}

#[kani::proof]
fn kani_dogfood_complete_requires_rollback() {
    let from_idx: u8 = kani::any();
    let from = match from_idx % 8 {
        0 => DogfoodStage::Ready,
        1 => DogfoodStage::Booting,
        2 => DogfoodStage::Telemetry,
        3 => DogfoodStage::NativeBuild,
        4 => DogfoodStage::UxAssert,
        5 => DogfoodStage::Rollback,
        6 => DogfoodStage::Complete,
        _ => DogfoodStage::Faulted,
    };
    assert!(
        is_transition_allowed(from, DogfoodStage::Complete)
            == matches!(from, DogfoodStage::Rollback)
    );
}
