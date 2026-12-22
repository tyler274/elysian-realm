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
