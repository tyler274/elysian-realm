//! Zero-`kani::assume` Kani harnesses for `elysian-zfs-delegate`.

use crate::policy::{
    AccessMode, DatasetScope, is_cas_write_forbidden, is_nfs_options_valid,
    is_valid_virtiofs_tag_byte,
};
use crate::session::{MAX_SESSION_EPOCH, SessionPhase, pack_for_kani};

fn any_scope() -> DatasetScope {
    match kani::any::<u8>() % 5 {
        0 => DatasetScope::Cache,
        1 => DatasetScope::Src,
        2 => DatasetScope::Ci,
        3 => DatasetScope::Forge,
        _ => DatasetScope::Vms,
    }
}

fn any_mode() -> AccessMode {
    if kani::any() {
        AccessMode::ReadOnlyCas
    } else {
        AccessMode::ReadWriteClone
    }
}

#[kani::proof]
fn kani_cas_base_write_always_forbidden() {
    let scope = any_scope();
    let is_child: bool = kani::any();
    let mode = any_mode();
    let forbidden = is_cas_write_forbidden(scope, is_child, mode);
    if matches!(scope, DatasetScope::Cache | DatasetScope::Src)
        && !is_child
        && matches!(mode, AccessMode::ReadWriteClone)
    {
        assert!(forbidden);
    } else {
        assert!(!forbidden);
    }
}

#[kani::proof]
fn kani_nfs_options_enforces_root_squash_and_ro_cas() {
    let has_rs: bool = kani::any();
    let has_nrs: bool = kani::any();
    let has_ro: bool = kani::any();
    let has_rw: bool = kani::any();
    let mode = any_mode();
    if is_nfs_options_valid(has_rs, has_nrs, has_ro, has_rw, mode) {
        assert!(has_rs);
        assert!(!has_nrs);
        assert!(!(has_ro && has_rw));
        if matches!(mode, AccessMode::ReadOnlyCas) {
            assert!(has_ro && !has_rw);
        }
    }
}

#[kani::proof]
fn kani_virtiofs_tag_byte_rejects_traversal_and_control() {
    let b: u8 = kani::any();
    if is_valid_virtiofs_tag_byte(b) {
        assert!(b >= 0x20 && b != 0x7F);
        assert!(b != b'/' && b != b'\\' && b != b'.' && b != 0);
    }
}

#[kani::proof]
fn kani_session_pack_roundtrip_and_bounds() {
    let phase = match kani::any::<u8>() % 5 {
        0 => SessionPhase::Idle,
        1 => SessionPhase::Cloned,
        2 => SessionPhase::Mounted,
        3 => SessionPhase::RollingBack,
        _ => SessionPhase::Revoked,
    };
    let epoch: u32 = kani::any();
    let active: u32 = kani::any();
    if epoch <= MAX_SESSION_EPOCH {
        let (p2, e2, a2) = pack_for_kani(phase, epoch, active);
        assert_eq!(p2, phase);
        assert_eq!(e2, epoch);
        assert_eq!(a2, active);
    }
}
