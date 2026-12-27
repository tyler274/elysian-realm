//! Pure-safe `#[repr(C)]` descriptors, capability bitmasks, validators, and
//! automatic Linux fallback negotiation for the six native Windows/GDK primitives.

use core::mem::{align_of, offset_of, size_of};

/// ASCII magic `"EWIN"` identifying a [`WinAbiDescriptor`].
pub const WIN_ABI_MAGIC: u32 = 0x4557_494E;
/// Current Windows/GDK capability ABI version.
pub const WIN_ABI_VERSION: u32 = 1;

/// Maximum nested Fast-VEH user exception dispatch depth.
pub const MAX_VEH_NESTING_DEPTH: u32 = 16;
/// Maximum `VirtualAlloc2` placeholder split/coalesce operations per batch.
pub const MAX_PLACEHOLDER_SPLITS: u32 = 4096;
/// Maximum dirty pages returned per `MEM_WRITE_WATCH` query.
pub const MAX_WRITE_WATCH_PAGES: u32 = 1_048_576;
/// Maximum bounded RT `hidraw` DualSense report queue depth.
pub const MAX_HIDRAW_QUEUE_DEPTH: u32 = 256;

/// Capability bit: Fast-VEH user exception dispatch.
pub const CAP_FAST_VEH: u64 = 1 << 0;
/// Capability bit: dual `FS_BASE`/`GS_BASE` TEB switching (`FSGSBASE` / `TPIDR*`).
pub const CAP_DUAL_TEB_FSGSBASE: u64 = 1 << 1;
/// Capability bit: `VirtualAlloc2` placeholders and `MEM_WRITE_WATCH` tracking.
pub const CAP_VIRTUAL_ALLOC2_WATCH: u64 = 1 << 2;
/// Capability bit: `elysia-ntsync` and IOCP/`XAsync` completion ports.
pub const CAP_NTSYNC_IOCP: u64 = 1 << 3;
/// Capability bit: `elysia-dmabuf-nvme` NVMe-to-VRAM P2P DirectStorage queue.
pub const CAP_DIRECT_STORAGE_P2P: u64 = 1 << 4;
/// Capability bit: `elysia-zfs` `casesensitivity=insensitive` dataset hook.
pub const CAP_ZFS_CASE_INSENSITIVE: u64 = 1 << 5;
/// Capability bit: RT `hidraw` DualSense bounded queue.
pub const CAP_RT_HIDRAW_DUALSENSE: u64 = 1 << 6;
/// Capability bit: `elysia-drm` explicit sync, VRR, and HDR10 direct scanout.
pub const CAP_DRM_EXPLICIT_SYNC_HDR: u64 = 1 << 7;
/// Union of all defined native capability bits.
pub const ALL_NATIVE_CAPS: u64 = CAP_FAST_VEH
    | CAP_DUAL_TEB_FSGSBASE
    | CAP_VIRTUAL_ALLOC2_WATCH
    | CAP_NTSYNC_IOCP
    | CAP_DIRECT_STORAGE_P2P
    | CAP_ZFS_CASE_INSENSITIVE
    | CAP_RT_HIDRAW_DUALSENSE
    | CAP_DRM_EXPLICIT_SYNC_HDR;

/// `#[repr(C)]` capability probe descriptor shared across Rust and C callers.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WinAbiDescriptor {
    /// Must equal [`WIN_ABI_MAGIC`].
    pub magic: u32,
    /// Must equal [`WIN_ABI_VERSION`].
    pub abi_version: u32,
    /// Bitmask of advertised Elysia native capabilities (`CAP_*`).
    pub native_caps: u64,
    /// Bitmask of available upstream Linux fallback capabilities (`CAP_*`).
    pub fallback_caps: u64,
    /// Configured Fast-VEH nesting depth cap.
    pub max_veh_depth: u32,
    /// Configured RT `hidraw` queue depth cap.
    pub max_hidraw_depth: u32,
}

/// `#[repr(C)]` dual TEB segment base pair (`FS_BASE`/`GS_BASE` or `TPIDR*`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TebBasePair {
    /// Primary thread-environment base (`FS_BASE` or `TPIDR_EL0`).
    pub fs_base: u64,
    /// Secondary thread-environment base (`GS_BASE` or `TPIDRRO_EL0`).
    pub gs_base: u64,
    /// Architecture selector (`1` = `x86_64`, `2` = `aarch64`).
    pub arch_kind: u32,
    /// Reserved zero padding for C-ABI alignment.
    pub reserved: u32,
}

/// `#[repr(C)]` descriptor for `VirtualAlloc2` / `MEM_WRITE_WATCH` queries.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteWatchRange {
    /// Page-aligned base virtual address.
    pub base_va: u64,
    /// Non-zero page-aligned length in bytes.
    pub byte_len: u64,
    /// Reported dirty page count (bounded by [`MAX_WRITE_WATCH_PAGES`]).
    pub dirty_pages: u32,
    /// Caller flags (zero reserved bits).
    pub flags: u32,
}

/// `#[repr(C)]` direct-scanout pacing and HDR10/VRR timing descriptor.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanoutTimingDesc {
    /// Monotonic presentation timestamp in nanoseconds (`D3DKMT`-class).
    pub present_ns: u64,
    /// Minimum VRR refresh rate in Hz.
    pub vrr_min_hz: u32,
    /// Maximum VRR refresh rate in Hz.
    pub vrr_max_hz: u32,
    /// Non-zero when HDR10/PQ metadata is active.
    pub hdr10_enabled: u32,
    /// Non-zero when explicit DRM syncobj pacing is active.
    pub sync_obj_active: u32,
}

const _: () = {
    assert!(size_of::<WinAbiDescriptor>() == 32);
    assert!(align_of::<WinAbiDescriptor>() == 8);
    assert!(offset_of!(WinAbiDescriptor, native_caps) == 8);
    assert!(offset_of!(WinAbiDescriptor, fallback_caps) == 16);
    assert!(offset_of!(WinAbiDescriptor, max_veh_depth) == 24);
    assert!(offset_of!(WinAbiDescriptor, max_hidraw_depth) == 28);

    assert!(size_of::<TebBasePair>() == 24);
    assert!(align_of::<TebBasePair>() == 8);
    assert!(offset_of!(TebBasePair, gs_base) == 8);
    assert!(offset_of!(TebBasePair, arch_kind) == 16);

    assert!(size_of::<WriteWatchRange>() == 24);
    assert!(align_of::<WriteWatchRange>() == 8);
    assert!(offset_of!(WriteWatchRange, byte_len) == 8);
    assert!(offset_of!(WriteWatchRange, dirty_pages) == 16);

    assert!(size_of::<ScanoutTimingDesc>() == 24);
    assert!(align_of::<ScanoutTimingDesc>() == 8);
    assert!(offset_of!(ScanoutTimingDesc, vrr_min_hz) == 8);
    assert!(offset_of!(ScanoutTimingDesc, hdr10_enabled) == 16);
};

/// Identified host kernel family used for fail-closed capability negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostKernelKind {
    /// Native Elysia kernel exposing `elysia-*` Windows/GDK primitives.
    Elysia,
    /// Upstream Linux kernel using automatic fallback interfaces.
    Linux,
    /// Unrecognized host kernel (fails closed to [`BackendRoute::Unavailable`]).
    Unknown,
}

/// The six native Windows/GDK primitive groups negotiated by `elysian-win-abi`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WinPrimitive {
    /// Fast-VEH user exception dispatch vs POSIX `SA_SIGINFO`.
    FastVeh,
    /// Dual TEB base switching vs `arch_prctl` fallback.
    DualTebBase,
    /// `VirtualAlloc2` placeholders and `MEM_WRITE_WATCH` vs `mmap`/`uffd`.
    VirtualAlloc2WriteWatch,
    /// `elysia-ntsync` + IOCP/`XAsync` vs Linux `ntsync`/`futex`.
    NtsyncIocp,
    /// DirectStorage NVMe-to-VRAM P2P + ZFS case-insensitivity vs `io_uring`/casefold.
    DirectStorageCasefold,
    /// RT `hidraw` DualSense + DRM explicit sync/VRR/HDR10 vs standard drivers.
    RtHidrawDrmPacing,
}

/// Selected backend route for a [`WinPrimitive`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendRoute {
    /// Dispatched to Elysia's native kernel primitive.
    ElysiaNative,
    /// Dispatched to the corresponding upstream Linux fallback.
    LinuxFallback,
    /// Primitive unavailable on the current host configuration.
    Unavailable,
}

/// Resolved routing table returned by [`negotiate_descriptor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WinAbiRouteTable {
    /// Route for Fast-VEH user exception dispatch.
    pub fast_veh: BackendRoute,
    /// Route for dual TEB base switching.
    pub dual_teb: BackendRoute,
    /// Route for `VirtualAlloc2` + `MEM_WRITE_WATCH`.
    pub virtual_alloc2_watch: BackendRoute,
    /// Route for `ntsync` + IOCP/`XAsync`.
    pub ntsync_iocp: BackendRoute,
    /// Route for DirectStorage P2P + case-insensitive prefix storage.
    pub direct_storage_casefold: BackendRoute,
    /// Route for RT `hidraw` + DRM explicit sync/VRR/HDR10 pacing.
    pub rt_hidraw_drm: BackendRoute,
}

/// Validation or negotiation failure returned by safe ABI helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WinAbiError {
    /// Descriptor magic did not equal [`WIN_ABI_MAGIC`].
    BadMagic,
    /// Descriptor ABI version did not equal [`WIN_ABI_VERSION`].
    BadAbiVersion,
    /// Configured depth was zero or exceeded its maximum cap.
    InvalidDepth,
    /// Address range was zero or not aligned to `page_size`.
    UnalignedRange,
    /// Range end calculation overflowed `u64`.
    Overflow,
    /// Latch is permanently faulted.
    Faulted,
}

/// Validates a Fast-VEH nesting depth bound.
pub const fn validate_veh_depth(depth: u32) -> Result<(), WinAbiError> {
    if depth == 0 || depth > MAX_VEH_NESTING_DEPTH {
        Err(WinAbiError::InvalidDepth)
    } else {
        Ok(())
    }
}

/// Validates an RT `hidraw` DualSense queue depth bound.
pub const fn validate_hidraw_depth(depth: u32) -> Result<(), WinAbiError> {
    if depth == 0 || depth > MAX_HIDRAW_QUEUE_DEPTH {
        Err(WinAbiError::InvalidDepth)
    } else {
        Ok(())
    }
}

/// Validates a non-empty, page-aligned virtual address range without overflow.
pub const fn validate_placeholder_range(
    base_va: u64,
    byte_len: u64,
    page_size: u64,
) -> Result<(), WinAbiError> {
    if page_size == 0 || !page_size.is_power_of_two() || byte_len == 0 {
        return Err(WinAbiError::UnalignedRange);
    }
    let mask = page_size - 1;
    if (base_va & mask) != 0 || (byte_len & mask) != 0 {
        return Err(WinAbiError::UnalignedRange);
    }
    if base_va.checked_add(byte_len).is_none() {
        return Err(WinAbiError::Overflow);
    }
    Ok(())
}

const fn select_route(
    host: HostKernelKind,
    native_caps: u64,
    fallback_caps: u64,
    required_mask: u64,
) -> BackendRoute {
    let native_ok = (native_caps & required_mask) == required_mask;
    let fallback_ok = (fallback_caps & required_mask) == required_mask;
    match host {
        HostKernelKind::Elysia => {
            if native_ok {
                BackendRoute::ElysiaNative
            } else if fallback_ok {
                BackendRoute::LinuxFallback
            } else {
                BackendRoute::Unavailable
            }
        }
        HostKernelKind::Linux => {
            if fallback_ok {
                BackendRoute::LinuxFallback
            } else {
                BackendRoute::Unavailable
            }
        }
        HostKernelKind::Unknown => BackendRoute::Unavailable,
    }
}

/// Validates `desc` and resolves each primitive to native Elysia, automatic
/// Linux fallback, or fail-closed [`BackendRoute::Unavailable`].
pub const fn negotiate_descriptor(
    desc: &WinAbiDescriptor,
    host: HostKernelKind,
) -> Result<WinAbiRouteTable, WinAbiError> {
    if desc.magic != WIN_ABI_MAGIC {
        return Err(WinAbiError::BadMagic);
    }
    if desc.abi_version != WIN_ABI_VERSION {
        return Err(WinAbiError::BadAbiVersion);
    }
    if validate_veh_depth(desc.max_veh_depth).is_err() {
        return Err(WinAbiError::InvalidDepth);
    }
    if validate_hidraw_depth(desc.max_hidraw_depth).is_err() {
        return Err(WinAbiError::InvalidDepth);
    }
    let native = desc.native_caps & ALL_NATIVE_CAPS;
    let fallback = desc.fallback_caps & ALL_NATIVE_CAPS;
    Ok(WinAbiRouteTable {
        fast_veh: select_route(host, native, fallback, CAP_FAST_VEH),
        dual_teb: select_route(host, native, fallback, CAP_DUAL_TEB_FSGSBASE),
        virtual_alloc2_watch: select_route(host, native, fallback, CAP_VIRTUAL_ALLOC2_WATCH),
        ntsync_iocp: select_route(host, native, fallback, CAP_NTSYNC_IOCP),
        direct_storage_casefold: select_route(
            host,
            native,
            fallback,
            CAP_DIRECT_STORAGE_P2P | CAP_ZFS_CASE_INSENSITIVE,
        ),
        rt_hidraw_drm: select_route(
            host,
            native,
            fallback,
            CAP_RT_HIDRAW_DUALSENSE | CAP_DRM_EXPLICIT_SYNC_HDR,
        ),
    })
}
