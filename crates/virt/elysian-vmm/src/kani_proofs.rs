//! Assume-free Kani harnesses for `elysian-vmm` (`M46.5`, `DAB-1947`).

use crate::adapter::map_faultblk_error;
use crate::backend::{MIN_VSOCK_CID, is_allowed_pci_id, is_safe_rpc_socket_path};
use crate::devices::{DEFAULT_VHOST_VSOCK_DEV, DeviceError, IsaDebugExit, VhostVsockConfig};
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

#[kani::proof]
fn kani_isa_debug_exit_port_and_formula() {
    let port: u16 = kani::any();
    let iosize: u8 = kani::any();
    let write_port: u16 = kani::any();
    let val: u32 = kani::any();

    let created = IsaDebugExit::new(port, iosize);
    let expected_ok = port != 0 && matches!(iosize, 1 | 2 | 4);
    assert_eq!(created.is_ok(), expected_ok);
    if let Ok(mut dev) = created {
        let out = dev.write_port(write_port, val);
        if write_port == port {
            assert_eq!(out, Some((val << 1) | 1));
            assert_eq!(dev.latched_exit_code(), Some((val << 1) | 1));
        } else {
            assert_eq!(out, None);
            assert_eq!(dev.latched_exit_code(), None);
        }
    } else {
        assert_eq!(created.unwrap_err(), DeviceError::InvalidPort);
    }
}

#[kani::proof]
fn kani_vhost_vsock_cid_and_device_bounds() {
    let cid: u32 = kani::any();
    let res = VhostVsockConfig::new(cid, DEFAULT_VHOST_VSOCK_DEV);
    assert_eq!(res.is_ok(), cid >= MIN_VSOCK_CID);
    assert!(VhostVsockConfig::new(cid, "/dev/null").is_err());
}
