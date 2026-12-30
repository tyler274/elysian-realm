//! Integration tests for `elysian-win-abi`.

use core::mem::{align_of, offset_of, size_of};

use elysian_win_abi::{
    ALL_NATIVE_CAPS, AtomicWinAbiLatch, BackendRoute, CAP_DIRECT_STORAGE_P2P, CAP_FAST_VEH,
    CAP_NTSYNC_IOCP, HostKernelKind, MAX_HIDRAW_QUEUE_DEPTH, MAX_VEH_NESTING_DEPTH,
    ScanoutTimingDesc, TebBasePair, WIN_ABI_MAGIC, WIN_ABI_VERSION, WinAbiDescriptor, WinAbiError,
    WriteWatchRange, negotiate_descriptor, validate_hidraw_depth, validate_placeholder_range,
    validate_veh_depth,
};

fn full_desc() -> WinAbiDescriptor {
    WinAbiDescriptor {
        magic: WIN_ABI_MAGIC,
        abi_version: WIN_ABI_VERSION,
        native_caps: ALL_NATIVE_CAPS,
        fallback_caps: ALL_NATIVE_CAPS,
        max_veh_depth: MAX_VEH_NESTING_DEPTH,
        max_hidraw_depth: MAX_HIDRAW_QUEUE_DEPTH,
    }
}

#[test]
fn c_abi_layouts_match_contract() {
    assert_eq!(size_of::<WinAbiDescriptor>(), 32);
    assert_eq!(align_of::<WinAbiDescriptor>(), 8);
    assert_eq!(offset_of!(WinAbiDescriptor, native_caps), 8);
    assert_eq!(offset_of!(WinAbiDescriptor, fallback_caps), 16);
    assert_eq!(size_of::<TebBasePair>(), 24);
    assert_eq!(size_of::<WriteWatchRange>(), 24);
    assert_eq!(size_of::<ScanoutTimingDesc>(), 24);
}

#[test]
fn negotiation_routes_native_fallback_and_fail_closed() {
    let desc = full_desc();
    let elysia = negotiate_descriptor(&desc, HostKernelKind::Elysia).unwrap();
    assert_eq!(elysia.fast_veh, BackendRoute::ElysiaNative);
    assert_eq!(elysia.dual_teb, BackendRoute::ElysiaNative);
    assert_eq!(elysia.virtual_alloc2_watch, BackendRoute::ElysiaNative);
    assert_eq!(elysia.ntsync_iocp, BackendRoute::ElysiaNative);
    assert_eq!(elysia.direct_storage_casefold, BackendRoute::ElysiaNative);
    assert_eq!(elysia.rt_hidraw_drm, BackendRoute::ElysiaNative);

    // Missing ZFS case-insensitivity falls back for the composite pair.
    let mut partial = desc;
    partial.native_caps = CAP_FAST_VEH | CAP_DIRECT_STORAGE_P2P | CAP_NTSYNC_IOCP;
    let partial_routes = negotiate_descriptor(&partial, HostKernelKind::Elysia).unwrap();
    assert_eq!(partial_routes.fast_veh, BackendRoute::ElysiaNative);
    assert_eq!(
        partial_routes.direct_storage_casefold,
        BackendRoute::LinuxFallback
    );
    assert_eq!(partial_routes.dual_teb, BackendRoute::LinuxFallback);

    let linux = negotiate_descriptor(&desc, HostKernelKind::Linux).unwrap();
    assert_eq!(linux.fast_veh, BackendRoute::LinuxFallback);
    assert_eq!(linux.ntsync_iocp, BackendRoute::LinuxFallback);

    let unknown = negotiate_descriptor(&desc, HostKernelKind::Unknown).unwrap();
    assert_eq!(unknown.fast_veh, BackendRoute::Unavailable);
    assert_eq!(unknown.rt_hidraw_drm, BackendRoute::Unavailable);

    let mut bad_magic = desc;
    bad_magic.magic = 0;
    assert_eq!(
        negotiate_descriptor(&bad_magic, HostKernelKind::Elysia),
        Err(WinAbiError::BadMagic)
    );
    let mut bad_ver = desc;
    bad_ver.abi_version = 99;
    assert_eq!(
        negotiate_descriptor(&bad_ver, HostKernelKind::Elysia),
        Err(WinAbiError::BadAbiVersion)
    );
}

#[test]
fn bounds_and_range_validators_reject_invalid_inputs() {
    assert!(validate_veh_depth(1).is_ok());
    assert!(validate_veh_depth(MAX_VEH_NESTING_DEPTH).is_ok());
    assert_eq!(validate_veh_depth(0), Err(WinAbiError::InvalidDepth));
    assert_eq!(
        validate_veh_depth(MAX_VEH_NESTING_DEPTH + 1),
        Err(WinAbiError::InvalidDepth)
    );

    assert!(validate_hidraw_depth(1).is_ok());
    assert!(validate_hidraw_depth(MAX_HIDRAW_QUEUE_DEPTH).is_ok());
    assert_eq!(validate_hidraw_depth(0), Err(WinAbiError::InvalidDepth));
    assert_eq!(
        validate_hidraw_depth(MAX_HIDRAW_QUEUE_DEPTH + 1),
        Err(WinAbiError::InvalidDepth)
    );

    assert!(validate_placeholder_range(0x1_0000, 0x2000, 4096).is_ok());
    assert_eq!(
        validate_placeholder_range(0x1_0001, 4096, 4096),
        Err(WinAbiError::UnalignedRange)
    );
    assert_eq!(
        validate_placeholder_range(0x1_0000, 0, 4096),
        Err(WinAbiError::UnalignedRange)
    );
    assert_eq!(
        validate_placeholder_range(u64::MAX - 4095, 8192, 4096),
        Err(WinAbiError::Overflow)
    );
}

#[test]
fn absorbing_fault_latch_stays_faulted() {
    let latch = AtomicWinAbiLatch::new();
    assert!(!latch.is_ready());
    assert!(!latch.is_faulted());
    let ep1 = latch.mark_ready().unwrap();
    assert!(ep1 >= 1);
    assert!(latch.is_ready());
    let ep2 = latch.fault();
    assert!(ep2 > ep1);
    assert!(latch.is_faulted());
    assert!(!latch.is_ready());
    assert_eq!(latch.mark_ready(), Err(WinAbiError::Faulted));
    let _ = latch.reset_ready();
    assert!(latch.is_faulted());
    assert_eq!(latch.mark_ready(), Err(WinAbiError::Faulted));
}
