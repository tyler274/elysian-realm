//! Zero-`kani::assume` bounded model-checking proofs for `elysian-vodka-check`.

use crate::{
    MIN_VRAM_BYTES, RECOMMENDED_MAX_MAP_COUNT, RECOMMENDED_NOFILE, REQUIRED_SUBGROUP_LANES,
    SandboxPolicyError, check_mount_policy_flags, constant_time_eq_32, evaluate_readiness_mask,
    is_safe_manifest_path_bytes,
};

#[kani::proof]
fn kani_readiness_rejects_software_and_missing_caps() {
    let has_avx2: bool = kani::any();
    let vram_gib: u64 = kani::any();
    let is_sw: bool = kani::any();
    let has_sync2: bool = kani::any();
    let has_desc: bool = kani::any();
    let has_mesh: bool = kani::any();
    let has_sg_ctl: bool = kani::any();
    let sg_min: u32 = kani::any();
    let sg_max: u32 = kani::any();
    let has_ntsync: bool = kani::any();
    let max_map: u64 = kani::any();
    let nofile: u64 = kani::any();

    let vram_bytes = vram_gib.saturating_mul(1024 * 1024 * 1024);
    let mask = evaluate_readiness_mask(
        has_avx2, is_sw, vram_bytes, has_sync2, has_desc, has_mesh, has_sg_ctl, sg_min, sg_max,
        has_ntsync, max_map, nofile,
    );
    if mask == 0 {
        assert!(has_avx2);
        assert!(!is_sw);
        assert!(vram_bytes >= MIN_VRAM_BYTES);
        assert!(has_sync2 && has_desc && has_mesh && has_sg_ctl);
        assert!(sg_min > 0 && sg_min <= REQUIRED_SUBGROUP_LANES);
        assert!(sg_max >= REQUIRED_SUBGROUP_LANES && sg_max >= sg_min);
        assert!(has_ntsync);
        assert!(max_map >= RECOMMENDED_MAX_MAP_COUNT);
        assert!(nofile >= RECOMMENDED_NOFILE);
    }

    // Non-vacuity witnesses: software renderer always sets bit 1; good GPU returns 0.
    let sw_mask = evaluate_readiness_mask(
        true,
        true,
        MIN_VRAM_BYTES,
        true,
        true,
        true,
        true,
        32,
        32,
        true,
        RECOMMENDED_MAX_MAP_COUNT,
        RECOMMENDED_NOFILE,
    );
    assert_ne!(sw_mask & (1 << 1), 0);
    let ok_mask = evaluate_readiness_mask(
        true,
        false,
        MIN_VRAM_BYTES,
        true,
        true,
        true,
        true,
        32,
        32,
        true,
        RECOMMENDED_MAX_MAP_COUNT,
        RECOMMENDED_NOFILE,
    );
    assert_eq!(ok_mask, 0);
}

#[kani::proof]
fn kani_sandbox_mount_policy_blocks_sensitive_and_rw_game() {
    let game_dir_ro: bool = kani::any();
    let has_traversal: bool = kani::any();
    let exposes_sensitive: bool = kani::any();

    let res = check_mount_policy_flags(game_dir_ro, has_traversal, exposes_sensitive);
    if res.is_ok() {
        assert!(game_dir_ro);
        assert!(!has_traversal);
        assert!(!exposes_sensitive);
    }

    // Non-vacuity witnesses.
    assert_eq!(check_mount_policy_flags(true, false, false), Ok(()));
    assert_eq!(
        check_mount_policy_flags(false, false, false),
        Err(SandboxPolicyError::GameDirWritable)
    );
    assert_eq!(
        check_mount_policy_flags(true, false, true),
        Err(SandboxPolicyError::SensitiveHostPath)
    );
    assert_eq!(
        check_mount_policy_flags(true, true, false),
        Err(SandboxPolicyError::InvalidPath)
    );
}

#[kani::proof]
fn kani_sha256sums_path_guard_fail_closed() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let b2: u8 = kani::any();
    let arr = [b0, b1, b2];
    if is_safe_manifest_path_bytes(&arr) {
        assert!(b0 != b'/' && b2 != b'/');
        assert!(b0 != 0 && b1 != 0 && b2 != 0);
        assert!(b0 != b'\\' && b1 != b'\\' && b2 != b'\\');
        assert!(b0 >= 0x20 && b1 >= 0x20 && b2 >= 0x20);
        assert!(arr != *b"../" && arr != *b"/..");
    }
    // Non-vacuity witnesses.
    assert!(!is_safe_manifest_path_bytes(b".."));
    assert!(!is_safe_manifest_path_bytes(b"/a"));
    assert!(!is_safe_manifest_path_bytes(b"a\\b"));
    assert!(!is_safe_manifest_path_bytes(b"a\0b"));
    assert!(is_safe_manifest_path_bytes(b"abc"));
}

#[kani::proof]
fn kani_sha256_const_time_eq_sound() {
    let x: u8 = kani::any();
    let y: u8 = kani::any();
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    a[0] = x;
    b[0] = y;
    assert_eq!(constant_time_eq_32(&a, &b), x == y);
}

#[kani::proof]
fn kani_gui_launch_mask_sound() {
    use crate::gui_launch::{
        VODKA_MIN_MAJOR, VODKA_MIN_MINOR, VODKA_MIN_PATCH, evaluate_gui_launch_mask,
        version_at_least,
    };

    let maj: u16 = kani::any();
    let min: u16 = kani::any();
    let pat: u16 = kani::any();
    let mount_ok: bool = kani::any();
    let disjoint: bool = kani::any();
    let display_ok: bool = kani::any();
    let ntsync: bool = kani::any();
    let unshare: bool = kani::any();
    let die_parent: bool = kani::any();
    let new_session: bool = kani::any();
    let no_new_privs: bool = kani::any();

    let mask = evaluate_gui_launch_mask(
        maj,
        min,
        pat,
        mount_ok,
        disjoint,
        display_ok,
        ntsync,
        unshare,
        die_parent,
        new_session,
        no_new_privs,
    );
    let ver_ok = version_at_least(
        maj,
        min,
        pat,
        VODKA_MIN_MAJOR,
        VODKA_MIN_MINOR,
        VODKA_MIN_PATCH,
    );
    let expected_ok = ver_ok
        && mount_ok
        && disjoint
        && display_ok
        && ntsync
        && unshare
        && die_parent
        && new_session
        && no_new_privs;
    assert_eq!(mask == 0, expected_ok);

    // Non-vacuity witnesses.
    assert_eq!(
        evaluate_gui_launch_mask(0, 9, 2, true, true, true, true, true, true, true, true),
        0
    );
    assert_ne!(
        evaluate_gui_launch_mask(0, 9, 1, true, true, true, true, true, true, true, true) & 1,
        0
    );
}

#[kani::proof]
fn kani_sdl3_mask_sound() {
    use crate::gui_launch::{
        SDL3_MIN_MAJOR, SDL3_MIN_MINOR, SDL3_MIN_PATCH, evaluate_sdl3_mask, version_at_least,
    };

    let maj: u16 = kani::any();
    let min: u16 = kani::any();
    let pat: u16 = kani::any();
    let wayland_first: bool = kani::any();
    let display_ok: bool = kani::any();
    let xdg_ok: bool = kani::any();
    let wsi_ok: bool = kani::any();
    let hidraw_ok: bool = kani::any();

    let mask = evaluate_sdl3_mask(
        maj,
        min,
        pat,
        wayland_first,
        display_ok,
        xdg_ok,
        wsi_ok,
        hidraw_ok,
    );
    let ver_ok = version_at_least(
        maj,
        min,
        pat,
        SDL3_MIN_MAJOR,
        SDL3_MIN_MINOR,
        SDL3_MIN_PATCH,
    );
    assert_eq!(
        mask == 0,
        ver_ok && wayland_first && display_ok && xdg_ok && wsi_ok && hidraw_ok
    );

    // Non-vacuity witnesses.
    assert_eq!(
        evaluate_sdl3_mask(3, 4, 20, true, true, true, true, true),
        0
    );
    assert_ne!(
        evaluate_sdl3_mask(3, 4, 19, true, true, true, true, true) & 1,
        0
    );
}

#[kani::proof]
fn kani_frame_pacing_summary_sound() {
    use crate::gui_launch::evaluate_frame_pacing_summary;

    let p99: u64 = kani::any();
    let jitter: u64 = kani::any();
    let max_us: u64 = kani::any();
    let drop_bps: u16 = kani::any();
    let b_p99: u64 = kani::any();
    let b_jitter: u64 = kani::any();
    let b_spike: u64 = kani::any();
    let b_drop: u16 = kani::any();

    let mask = evaluate_frame_pacing_summary(
        p99, jitter, max_us, drop_bps, b_p99, b_jitter, b_spike, b_drop,
    );
    assert_eq!(
        mask == 0,
        p99 <= b_p99 && jitter <= b_jitter && max_us <= b_spike && drop_bps <= b_drop
    );

    // Non-vacuity witnesses.
    assert_eq!(
        evaluate_frame_pacing_summary(16_667, 300, 17_000, 0, 18_500, 4_000, 33_334, 100),
        0
    );
    assert_ne!(
        evaluate_frame_pacing_summary(18_501, 300, 18_501, 0, 18_500, 4_000, 33_334, 100) & 1,
        0
    );
}

#[kani::proof]
fn kani_profile_latch_pack_unpack_roundtrip() {
    use crate::gui_launch::{pack_latch, unpack_latch};

    let generation: u32 = kani::any();
    let slot: u32 = kani::any();
    assert_eq!(
        unpack_latch(pack_latch(generation, slot)),
        (generation, slot)
    );
}
