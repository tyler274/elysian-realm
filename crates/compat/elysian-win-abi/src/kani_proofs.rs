//! Kani bounded model-checking proofs for `elysian-win-abi`.

use crate::caps::{
    ALL_NATIVE_CAPS, BackendRoute, HostKernelKind, MAX_HIDRAW_QUEUE_DEPTH, MAX_VEH_NESTING_DEPTH,
    WIN_ABI_MAGIC, WIN_ABI_VERSION, WinAbiDescriptor, WinAbiError, negotiate_descriptor,
    validate_placeholder_range,
};
use crate::latch::{ABI_EPOCH_STEP, ABI_FAULT_BIT, ABI_READY_BIT, AtomicWinAbiLatch};

#[kani::proof]
fn kani_unknown_host_always_unavailable() {
    let native_caps: u64 = kani::any();
    let fallback_caps: u64 = kani::any();
    let desc = WinAbiDescriptor {
        magic: WIN_ABI_MAGIC,
        abi_version: WIN_ABI_VERSION,
        native_caps,
        fallback_caps,
        max_veh_depth: MAX_VEH_NESTING_DEPTH,
        max_hidraw_depth: MAX_HIDRAW_QUEUE_DEPTH,
    };
    let routes = negotiate_descriptor(&desc, HostKernelKind::Unknown).unwrap();
    assert_eq!(routes.fast_veh, BackendRoute::Unavailable);
    assert_eq!(routes.dual_teb, BackendRoute::Unavailable);
    assert_eq!(routes.virtual_alloc2_watch, BackendRoute::Unavailable);
    assert_eq!(routes.ntsync_iocp, BackendRoute::Unavailable);
    assert_eq!(routes.direct_storage_casefold, BackendRoute::Unavailable);
    assert_eq!(routes.rt_hidraw_drm, BackendRoute::Unavailable);
    assert_eq!(ALL_NATIVE_CAPS, 0xFF);
}

#[kani::proof]
fn kani_linux_never_selects_elysia_native() {
    let native_caps: u64 = kani::any();
    let fallback_caps: u64 = kani::any();
    let desc = WinAbiDescriptor {
        magic: WIN_ABI_MAGIC,
        abi_version: WIN_ABI_VERSION,
        native_caps,
        fallback_caps,
        max_veh_depth: 1,
        max_hidraw_depth: 1,
    };
    let routes = negotiate_descriptor(&desc, HostKernelKind::Linux).unwrap();
    assert_ne!(routes.fast_veh, BackendRoute::ElysiaNative);
    assert_ne!(routes.dual_teb, BackendRoute::ElysiaNative);
    assert_ne!(routes.virtual_alloc2_watch, BackendRoute::ElysiaNative);
    assert_ne!(routes.ntsync_iocp, BackendRoute::ElysiaNative);
    assert_ne!(routes.direct_storage_casefold, BackendRoute::ElysiaNative);
    assert_ne!(routes.rt_hidraw_drm, BackendRoute::ElysiaNative);
}

#[kani::proof]
fn kani_placeholder_range_no_overflow() {
    let base: u64 = kani::any();
    let len: u64 = kani::any();
    if validate_placeholder_range(base, len, 4096).is_ok() {
        assert!(len > 0);
        assert_eq!(base & 4095, 0);
        assert_eq!(len & 4095, 0);
        assert!(base.checked_add(len).is_some());
    }
}

#[kani::proof]
#[kani::unwind(2)]
fn kani_win_abi_latch_fault_absorbs() {
    let latch = AtomicWinAbiLatch::new();
    let ready_first: bool = kani::any();
    if ready_first {
        assert!(latch.mark_ready().is_ok());
    }
    assert!(latch.fault() >= 1);
    assert!(latch.is_faulted());
    assert!(!latch.is_ready());
    assert_eq!(latch.mark_ready(), Err(WinAbiError::Faulted));
    let _ = latch.reset_ready();
    assert!(latch.is_faulted());
    assert_eq!(latch.mark_ready(), Err(WinAbiError::Faulted));
    const {
        assert!(ABI_READY_BIT == 1);
        assert!(ABI_FAULT_BIT == 2);
        assert!(ABI_EPOCH_STEP == 4);
    }
}
