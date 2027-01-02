//! Unconstrained (assume-free) bounded model-checking harnesses for `elysian-dev-env`.

use crate::latch::{M45_FAULT_BIT, M45_MAX_EPOCH, decode_state, encode_state};
use crate::log_collector::{
    BootCapTracker, CapDecision, ColorMode, is_safe_sgr_byte, resolve_color_enabled,
    should_prune_boots, validate_collector_bounds,
};
use crate::policy::{
    AskpassMode, M45_MAX_KDF_ROUNDS, M45_MIN_KDF_ROUNDS, M45_MIN_MEMORY_MIB, M45_MIN_UNPRIV_PORT,
    M45_MIN_VCPUS, M45_MIN_VSOCK_CID, M45_PRIVKEY_MODE, M45_PUBKEY_MODE, is_valid_existing_keypair,
    select_askpass_mode, validate_kdf_rounds, validate_key_modes, validate_ssh_port,
    validate_vm_sizing,
};

#[kani::proof]
fn kani_kdf_rounds_bounded() {
    let rounds: u32 = kani::any();
    let ok = validate_kdf_rounds(rounds).is_ok();
    assert_eq!(
        ok,
        (M45_MIN_KDF_ROUNDS..=M45_MAX_KDF_ROUNDS).contains(&rounds)
    );
}

#[kani::proof]
fn kani_ssh_port_unprivileged() {
    let port: u16 = kani::any();
    let ok = validate_ssh_port(port).is_ok();
    assert_eq!(ok, port >= M45_MIN_UNPRIV_PORT);
}

#[kani::proof]
fn kani_key_modes_strict() {
    let priv_mode: u32 = kani::any();
    let pub_mode: u32 = kani::any();
    let ok = validate_key_modes(priv_mode, pub_mode).is_ok();
    assert_eq!(
        ok,
        (priv_mode & 0o777) == M45_PRIVKEY_MODE && (pub_mode & 0o777) == M45_PUBKEY_MODE
    );
}

#[kani::proof]
fn kani_vm_sizing_bounds() {
    let vcpus: u32 = kani::any();
    let memory_mib: u64 = kani::any();
    let vsock_cid: u32 = kani::any();
    let ok = validate_vm_sizing(vcpus, memory_mib, vsock_cid).is_ok();
    assert_eq!(
        ok,
        vcpus >= M45_MIN_VCPUS
            && memory_mib >= M45_MIN_MEMORY_MIB
            && vsock_cid >= M45_MIN_VSOCK_CID
    );
}

#[kani::proof]
fn kani_askpass_mode_desktop_requires_both() {
    let has_display: bool = kani::any();
    let has_bin: bool = kani::any();
    let mode = select_askpass_mode(has_display, has_bin);
    assert_eq!(mode == AskpassMode::Desktop, has_display && has_bin);
}

#[kani::proof]
fn kani_latch_encode_decode_preserves_fault_and_clamps_epoch() {
    let epoch: u64 = kani::any();
    let faulted: bool = kani::any();
    let raw = encode_state(epoch, faulted);
    let snap = decode_state(raw);
    assert_eq!(snap.faulted, faulted);
    assert_eq!((raw & M45_FAULT_BIT) != 0, faulted);
    assert!(snap.epoch <= M45_MAX_EPOCH);
    if epoch <= M45_MAX_EPOCH {
        assert_eq!(snap.epoch, epoch);
    } else {
        assert_eq!(snap.epoch, M45_MAX_EPOCH);
    }
}

#[kani::proof]
fn kani_idempotent_keypair_requires_both_and_exact_modes() {
    let priv_exists: bool = kani::any();
    let pub_exists: bool = kani::any();
    let priv_mode: u32 = kani::any();
    let pub_mode: u32 = kani::any();
    let ok = is_valid_existing_keypair(priv_exists, pub_exists, priv_mode, pub_mode);
    assert_eq!(
        ok,
        priv_exists
            && pub_exists
            && (priv_mode & 0o777) == M45_PRIVKEY_MODE
            && (pub_mode & 0o777) == M45_PUBKEY_MODE
    );
}

#[kani::proof]
fn kani_log_collector_bounds_and_retention() {
    let max_boot: u64 = kani::any();
    let max_total: u64 = kani::any();
    let max_boots: usize = kani::any();
    let burst: u64 = kani::any();
    let summary_secs: u64 = kani::any();
    let ok = validate_collector_bounds(max_boot, max_total, max_boots, burst, summary_secs);
    if ok {
        assert!(max_total >= max_boot);
        assert!(max_boots >= 1 && max_boots <= 1024);
        assert!(burst >= 1 && burst <= 1000);
        assert!(summary_secs >= 1 && summary_secs <= 3600);
    }
    let count: usize = kani::any();
    let total: u64 = kani::any();
    let prune = should_prune_boots(count, total, max_boots, max_total);
    if count == 0 && max_boots >= 1 {
        assert!(!prune);
    }
}

#[kani::proof]
fn kani_log_cap_tracker_monotonic_and_absorbing() {
    let max_boot: u64 = kani::any();
    let a: u64 = kani::any();
    let b: u64 = kani::any();
    let mut tracker = BootCapTracker::new(max_boot);
    let d1 = tracker.record_bytes(a);
    assert!(tracker.bytes_written <= max_boot);
    if d1 == CapDecision::EmitMarkerOnce {
        assert!(tracker.capped);
        assert_eq!(tracker.record_bytes(b), CapDecision::DrainOnly);
    } else {
        assert_eq!(d1, CapDecision::Write);
        assert!(!tracker.capped);
    }
}

#[kani::proof]
fn kani_color_mode_and_sgr_byte_policy() {
    let is_tty: bool = kani::any();
    let no_color: bool = kani::any();
    let force: bool = kani::any();
    assert!(resolve_color_enabled(
        ColorMode::Always,
        is_tty,
        no_color,
        force
    ));
    assert!(!resolve_color_enabled(
        ColorMode::Never,
        is_tty,
        no_color,
        force
    ));
    if no_color {
        assert!(!resolve_color_enabled(ColorMode::Auto, is_tty, true, force));
    }
    let b: u8 = kani::any();
    assert_eq!(is_safe_sgr_byte(b), (b >= b'0' && b <= b'9') || b == b';');
}

#[kani::proof]
fn kani_boot_slot_latch_bounded_and_absorbing() {
    let faulted: bool = kani::any();
    let generation: u64 = kani::any();
    let word = crate::boot_update::pack_boot_slot(faulted, generation);
    let (f2, g2) = crate::boot_update::unpack_boot_slot(word);
    assert_eq!(f2, faulted);
    assert!(g2 <= crate::boot_update::MAX_BOOT_GENERATIONS);
    let latched = word | crate::boot_update::BOOT_SLOT_FAULT_BIT;
    assert!(crate::boot_update::unpack_boot_slot(latched).0);
}

#[kani::proof]
fn kani_boot_image_and_cmdline_guards() {
    let bytes: u64 = kani::any();
    let ok = crate::boot_update::validate_boot_image_size(bytes).is_ok();
    assert_eq!(
        ok,
        bytes > 0 && bytes <= crate::boot_update::MAX_BOOT_IMAGE_BYTES
    );
    let b: u8 = kani::any();
    let safe = crate::boot_update::is_safe_cmdline_byte(b);
    if matches!(b, b';' | b'|' | b'&' | b'$' | b'`' | b'\n' | b'\r' | b'\\') {
        assert!(!safe);
    }
}

#[kani::proof]
fn kani_control_dir_perms_rejects_symlink_and_open_modes() {
    let mode: u32 = kani::any();
    let is_symlink: bool = kani::any();
    let ok = crate::policy::validate_control_dir_perms(mode, is_symlink);
    assert_eq!(ok, !is_symlink && (mode & 0o777) == 0o700);
    assert!(crate::policy::SSH_CONTROL_PERSIST_SECS == 60);
}

#[kani::proof]
fn kani_deploy_efi_validation_bounds_and_hex() {
    let wait_secs: u64 = kani::any();
    assert_eq!(
        crate::commands::is_valid_deploy_wait_secs(wait_secs),
        wait_secs >= 1 && wait_secs <= crate::commands::MAX_DEPLOY_WAIT_SECS
    );

    let efi_bytes: u64 = kani::any();
    assert_eq!(
        crate::commands::validate_deploy_efi_size(efi_bytes).is_ok(),
        efi_bytes >= crate::commands::MIN_DEPLOY_EFI_BYTES
            && efi_bytes <= crate::boot_update::MAX_BOOT_IMAGE_BYTES
    );

    let b: u8 = kani::any();
    assert_eq!(
        crate::commands::is_lower_hex_byte(b),
        b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
    );

    let magic: [u8; 2] = kani::any();
    assert_eq!(
        crate::commands::has_pe_mz_magic(&magic),
        magic[0] == b'M' && magic[1] == b'Z'
    );
}
