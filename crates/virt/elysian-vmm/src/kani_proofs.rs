//! Assume-free Kani harnesses for `elysian-vmm` (`M46.5`, `DAB-1947`).

use crate::adapter::map_faultblk_error;
use crate::backend::{is_allowed_pci_id, is_safe_rpc_socket_path};
use crate::lifecycle::{MAX_AUTH_FAILURES, VmmPhase, VmmStateSnapshot};
use crate::rpc::{RPC_TOKEN_BYTES, RpcCommand, constant_time_eq};
use elysian_vmm_faultblk::FaultBlkError;
use elysian_vmm_nvme::BlockError;

#[kani::proof]
fn kani_vmm_phase_reserved_fails_closed_to_detached() {
    let raw: u64 = kani::any();
    let snap = VmmStateSnapshot::from_word(raw);
    let low = raw & 0x7;
    if low >= 5 {
        assert_eq!(snap.phase, VmmPhase::Detached);
    }
    if snap.auth_failures >= MAX_AUTH_FAILURES {
        assert!(snap.is_auth_locked());
    } else {
        assert!(!snap.is_auth_locked());
    }
}

#[kani::proof]
fn kani_constant_time_eq_iff_slice_eq() {
    let a: [u8; RPC_TOKEN_BYTES] = kani::any();
    let b: [u8; RPC_TOKEN_BYTES] = kani::any();
    assert_eq!(constant_time_eq(&a, &b), a == b);
}

#[kani::proof]
fn kani_denied_m286_pci_ids_unconditionally_rejected() {
    assert!(!is_allowed_pci_id("144d:a80a"));
    assert!(!is_allowed_pci_id("144D:A80A"));
    assert!(!is_allowed_pci_id("144d:a80c"));
    assert!(!is_allowed_pci_id("144D:A80C"));
    assert!(is_allowed_pci_id("10de:2b85"));
    assert!(!is_safe_rpc_socket_path("/tmp/vmm-rpc.sock"));
    assert!(!is_safe_rpc_socket_path("/run/elysian-subhost/../x.sock"));
    assert!(is_safe_rpc_socket_path("/run/elysian-subhost/vmm-rpc.sock"));
}

#[kani::proof]
fn kani_map_faultblk_error_preserves_detached_and_bounds() {
    assert_eq!(
        map_faultblk_error(FaultBlkError::OutOfBounds),
        BlockError::OutOfBounds
    );
    assert_eq!(
        map_faultblk_error(FaultBlkError::UnalignedLength),
        BlockError::Unaligned
    );
    assert_eq!(
        map_faultblk_error(FaultBlkError::DeviceUnavailable),
        BlockError::Detached
    );
    assert_eq!(
        map_faultblk_error(FaultBlkError::PowerCutTriggered),
        BlockError::Detached
    );
    assert_eq!(RpcCommand::parse("UNKNOWN").is_err(), true);
}
