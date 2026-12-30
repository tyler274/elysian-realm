//! Pure-safe, slice-based OpenZFS vdev label and uberblock fingerprinting
//! for installer anti-clobber detection.
//!
//! Never performs disk I/O and never touches live `/dev/nvme*` devices.

use crate::policy::PoolLockState;

/// Size of one OpenZFS vdev label (256 KiB).
pub const VDEV_LABEL_SIZE: usize = 256 * 1024;

/// Byte offset of the XDR-encoded nvlist inside a vdev label (16 KiB).
pub const VDEV_NVLIST_OFFSET: usize = 16 * 1024;

/// Size of the XDR-encoded nvlist region inside a vdev label (112 KiB).
pub const VDEV_NVLIST_SIZE: usize = 112 * 1024;

/// Byte offset of the uberblock ring inside a vdev label (128 KiB).
pub const VDEV_UBERBLOCK_OFFSET: usize = 128 * 1024;

/// Size of the uberblock ring inside a vdev label (128 KiB).
pub const VDEV_UBERBLOCK_RING_SIZE: usize = 128 * 1024;

/// Standard uberblock magic number (`0x00ba_b10c`).
pub const UBERBLOCK_MAGIC: u64 = 0x00ba_b10c;

/// Minimum uberblock slot stride in bytes (`ashift <= 10`).
pub const UBERBLOCK_SIZE: usize = 1024;

/// Maximum plausible OpenZFS on-disk pool version (`SPA_VERSION_FEATURES == 5000`).
pub const MAX_PLAUSIBLE_SPA_VERSION: u64 = 5000;

/// Summary of a validated uberblock slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UberblockSummary {
    /// True when decoded as little-endian; false for big-endian.
    pub endian_le: bool,
    /// Pool SPA version (`1..=5000`; `5000` means feature flags).
    pub version: u64,
    /// Transaction group number (`> 0`).
    pub txg: u64,
    /// UTC seconds timestamp stored in the uberblock.
    pub timestamp: u64,
    /// True when the root block pointer words contain non-zero metadata.
    pub rootbp_present: bool,
}

/// Summary of an XDR-encoded ZFS vdev label nvlist header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvlistSummary {
    /// True when valid ZFS XDR nvlist encoding header bytes were found.
    pub has_xdr_header: bool,
    /// True when little-endian (`NV_LITTLE_ENDIAN`), false for big-endian.
    pub endian_le: bool,
    /// True when the `"pool_guid"` key bytes appear inside the nvlist window.
    pub has_pool_guid_key: bool,
    /// True when the `"name"` key bytes appear inside the nvlist window.
    pub has_name_key: bool,
    /// True when the `"version"` key bytes appear inside the nvlist window.
    pub has_version_key: bool,
}

/// Anti-clobber detection result returned by [`detect_existing_zpool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExistingPoolDetection {
    /// No valid ZFS uberblock or vdev nvlist signature was found.
    Clean,
    /// Existing ZFS pool fingerprint discovered; device must stay locked.
    Detected {
        /// Always [`PoolLockState::LockedExistingPool`].
        lock: PoolLockState,
        /// Highest-TXG valid uberblock found, if any.
        uberblock: Option<UberblockSummary>,
        /// Detected XDR nvlist metadata summary, if any.
        nvlist: Option<NvlistSummary>,
        /// Label index (`0..=3`) where the fingerprint matched.
        matched_label_index: u8,
    },
}

impl ExistingPoolDetection {
    /// Returns the anti-clobber [`PoolLockState`] for this detection result.
    #[must_use]
    pub const fn lock_state(&self) -> PoolLockState {
        match self {
            Self::Clean => PoolLockState::Unclaimed,
            Self::Detected { lock, .. } => *lock,
        }
    }

    /// Returns `true` when an existing ZFS pool was detected.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        matches!(self, Self::Detected { .. })
    }
}

const fn read_u64_endian(bytes: &[u8], offset: usize, le: bool) -> Option<u64> {
    let end = match offset.checked_add(8) {
        Some(v) => v,
        None => return None,
    };
    if end > bytes.len() {
        return None;
    }
    let arr = [
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ];
    Some(if le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    })
}

/// Parses a single uberblock slot (`>= 48` bytes) with exact magic, version, and TXG checks.
#[must_use]
pub const fn parse_uberblock_at(slot: &[u8]) -> Option<UberblockSummary> {
    if slot.len() < 48 {
        return None;
    }
    let magic_le = match read_u64_endian(slot, 0, true) {
        Some(v) => v,
        None => return None,
    };
    let endian_le = if magic_le == UBERBLOCK_MAGIC {
        true
    } else {
        match read_u64_endian(slot, 0, false) {
            Some(v) if v == UBERBLOCK_MAGIC => false,
            _ => return None,
        }
    };

    let version = match read_u64_endian(slot, 8, endian_le) {
        Some(v) => v,
        None => return None,
    };
    if version == 0 || version > MAX_PLAUSIBLE_SPA_VERSION {
        return None;
    }
    let txg = match read_u64_endian(slot, 16, endian_le) {
        Some(v) => v,
        None => return None,
    };
    if txg == 0 {
        return None;
    }
    let timestamp = match read_u64_endian(slot, 32, endian_le) {
        Some(v) => v,
        None => return None,
    };

    // Check first two words of ub_rootbp (offset 40..56 if present) for non-zero bytes.
    let mut rootbp_present = false;
    let mut i = 40;
    while i < slot.len() && i < 56 {
        if slot[i] != 0 {
            rootbp_present = true;
            break;
        }
        i += 1;
    }

    Some(UberblockSummary {
        endian_le,
        version,
        txg,
        timestamp,
        rootbp_present,
    })
}

/// Scans an uberblock ring slice on 1 KiB slot boundaries and returns the highest-TXG match.
#[must_use]
pub fn detect_existing_zpool_in_uberblock_ring(ring: &[u8]) -> Option<UberblockSummary> {
    let mut best: Option<UberblockSummary> = None;
    let mut offset = 0usize;
    while offset.saturating_add(48) <= ring.len() {
        if let Some(ub) = parse_uberblock_at(&ring[offset..]) {
            match best {
                Some(prev) if prev.txg >= ub.txg => {}
                _ => best = Some(ub),
            }
        }
        offset = match offset.checked_add(UBERBLOCK_SIZE) {
            Some(next) => next,
            None => break,
        };
    }
    best
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Inspects the XDR-encoded nvlist window inside a ZFS vdev label.
#[must_use]
pub fn parse_nvlist_summary(nvlist_region: &[u8]) -> Option<NvlistSummary> {
    if nvlist_region.len() < 16 {
        return None;
    }
    // OpenZFS `nvpair_header_t`: encoding == 1 (NV_ENCODE_XDR), endian in {0, 1}, reserved == 0, 0.
    if nvlist_region[0] != 1 || (nvlist_region[1] != 0 && nvlist_region[1] != 1) {
        return None;
    }
    if nvlist_region[2] != 0 || nvlist_region[3] != 0 {
        return None;
    }
    let endian_le = nvlist_region[1] == 1;
    let has_pool_guid_key = contains_bytes(nvlist_region, b"pool_guid");
    let has_name_key = contains_bytes(nvlist_region, b"name");
    let has_version_key = contains_bytes(nvlist_region, b"version");

    // Require at least two canonical ZFS label keys to avoid random false positives.
    let key_hits =
        usize::from(has_pool_guid_key) + usize::from(has_name_key) + usize::from(has_version_key);
    if key_hits < 2 {
        return None;
    }

    Some(NvlistSummary {
        has_xdr_header: true,
        endian_le,
        has_pool_guid_key,
        has_name_key,
        has_version_key,
    })
}

/// Inspects a single 256 KiB vdev label slice (`L0`..=`L3`).
#[must_use]
pub fn detect_existing_zpool_in_label(label: &[u8], label_index: u8) -> ExistingPoolDetection {
    let nvlist = if label.len() >= VDEV_NVLIST_OFFSET + 16 {
        let nv_end = label.len().min(VDEV_NVLIST_OFFSET + VDEV_NVLIST_SIZE);
        parse_nvlist_summary(&label[VDEV_NVLIST_OFFSET..nv_end])
    } else {
        None
    };

    let uberblock = if label.len() >= VDEV_UBERBLOCK_OFFSET + 48 {
        let ub_end = label
            .len()
            .min(VDEV_UBERBLOCK_OFFSET + VDEV_UBERBLOCK_RING_SIZE);
        detect_existing_zpool_in_uberblock_ring(&label[VDEV_UBERBLOCK_OFFSET..ub_end])
    } else {
        None
    };

    if nvlist.is_some() || uberblock.is_some() {
        ExistingPoolDetection::Detected {
            lock: PoolLockState::LockedExistingPool,
            uberblock,
            nvlist,
            matched_label_index: label_index,
        }
    } else {
        ExistingPoolDetection::Clean
    }
}

/// Scans standard OpenZFS vdev label positions (`L0`, `L1`, and tail `L2`, `L3` when present)
/// across a caller-supplied device image slice.
#[must_use]
pub fn detect_existing_zpool(disk_bytes: &[u8]) -> ExistingPoolDetection {
    if disk_bytes.is_empty() {
        return ExistingPoolDetection::Clean;
    }

    // L0 at offset 0.
    let l0_end = disk_bytes.len().min(VDEV_LABEL_SIZE);
    let det = detect_existing_zpool_in_label(&disk_bytes[..l0_end], 0);
    if det.is_locked() {
        return det;
    }

    // L1 at offset 256 KiB.
    if disk_bytes.len() > VDEV_LABEL_SIZE {
        let l1_end = disk_bytes.len().min(2 * VDEV_LABEL_SIZE);
        let det = detect_existing_zpool_in_label(&disk_bytes[VDEV_LABEL_SIZE..l1_end], 1);
        if det.is_locked() {
            return det;
        }
    }

    // Tail L2 and L3 (aligned back from end of disk in 256 KiB steps).
    if disk_bytes.len() >= 4 * VDEV_LABEL_SIZE {
        let aligned_end = disk_bytes.len() & !(VDEV_LABEL_SIZE - 1);
        let l2_start = aligned_end - 2 * VDEV_LABEL_SIZE;
        let l3_start = aligned_end - VDEV_LABEL_SIZE;
        let det = detect_existing_zpool_in_label(&disk_bytes[l2_start..l3_start], 2);
        if det.is_locked() {
            return det;
        }
        let det = detect_existing_zpool_in_label(&disk_bytes[l3_start..aligned_end], 3);
        if det.is_locked() {
            return det;
        }
    }

    ExistingPoolDetection::Clean
}
