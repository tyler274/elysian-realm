// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! DirectStorage NVMe-to-VRAM P2P routing, automatic `io_uring` fallback,
//! alignment/batch validation, and `elysia-zfs` case-insensitive prefix rules.

use crate::IoHapticsError;

/// Maximum read requests permitted in one DirectStorage submission batch.
pub const MAX_DS_BATCH_REQUESTS: usize = 64;
/// Maximum byte length permitted in a single DirectStorage read (64 MiB).
pub const MAX_DS_READ_BYTES: u64 = 67_108_864;
/// Required 4 KiB page alignment for NVMe-to-VRAM P2P DMA reads.
pub const DS_ALIGN_BYTES: u64 = 4_096;
/// Primary protected host NVMe PCI ID (`vendor:device`).
pub const DENYLIST_NVME_PRIMARY: &str = "144d:a80a";
/// Secondary protected host NVMe PCI ID (`vendor:device`).
pub const DENYLIST_NVME_SECONDARY: &str = "144d:a80c";

/// Selected DirectStorage read backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageRoute {
    /// Zero-copy `elysia-dmabuf-nvme` NVMe-to-VRAM P2P queue.
    DmabufNvmeP2p,
    /// Automatic Linux-compatible `io_uring` buffered/direct fallback.
    IoUringFallback,
}

/// Capabilities describing the target storage device and runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectStorageCaps {
    /// True when `elysia-dmabuf-nvme` P2P DMA is available on a non-protected device.
    pub has_dmabuf_nvme_p2p: bool,
    /// True when `io_uring` fallback queue submission is available.
    pub has_io_uring: bool,
    /// True when the backing NVMe controller is denylisted host storage.
    pub device_is_denylisted: bool,
}

/// Descriptor for a single DirectStorage read request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectStorageRead {
    /// Source byte offset inside the file or container.
    pub offset: u64,
    /// Byte length to transfer.
    pub len: u64,
    /// True when destination buffer alignment satisfies `DS_ALIGN_BYTES`.
    pub dest_aligned: bool,
    /// True when destination handle belongs to a validated GPU heap.
    pub gpu_dest_valid: bool,
}

/// Return `false` for unconditionally denylisted host NVMe PCI IDs.
#[must_use]
pub fn is_nvme_pci_allowed(pci_id: &str) -> bool {
    let trimmed = pci_id.trim();
    if trimmed.is_empty() {
        return false;
    }
    !trimmed.eq_ignore_ascii_case(DENYLIST_NVME_PRIMARY)
        && !trimmed.eq_ignore_ascii_case(DENYLIST_NVME_SECONDARY)
}

/// Deterministically select P2P or `io_uring` fallback while enforcing denylist.
pub const fn select_storage_route(caps: DirectStorageCaps) -> Result<StorageRoute, IoHapticsError> {
    if caps.device_is_denylisted {
        Err(IoHapticsError::HostStorageDenied)
    } else if caps.has_dmabuf_nvme_p2p {
        Ok(StorageRoute::DmabufNvmeP2p)
    } else if caps.has_io_uring {
        Ok(StorageRoute::IoUringFallback)
    } else {
        Err(IoHapticsError::NoStorageBackend)
    }
}

/// Validate a DirectStorage read request against alignment, size, and overflow bounds.
pub const fn validate_ds_read(req: DirectStorageRead) -> Result<(), IoHapticsError> {
    if req.len == 0 || req.len > MAX_DS_READ_BYTES {
        return Err(IoHapticsError::InvalidDirectStorageRead);
    }
    if !req.offset.is_multiple_of(DS_ALIGN_BYTES) || !req.len.is_multiple_of(DS_ALIGN_BYTES) {
        return Err(IoHapticsError::InvalidDirectStorageRead);
    }
    if req.offset.checked_add(req.len).is_none() {
        return Err(IoHapticsError::InvalidDirectStorageRead);
    }
    if !req.dest_aligned || !req.gpu_dest_valid {
        return Err(IoHapticsError::InvalidDirectStorageRead);
    }
    Ok(())
}

/// Validate that a DirectStorage batch count is in `1..=MAX_DS_BATCH_REQUESTS`.
pub const fn validate_ds_batch_len(count: usize) -> Result<(), IoHapticsError> {
    if count == 0 || count > MAX_DS_BATCH_REQUESTS {
        Err(IoHapticsError::InvalidBatchSize)
    } else {
        Ok(())
    }
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return false;
    }
    let mut i = 0;
    while i + nb.len() <= hb.len() {
        let mut ok = true;
        let mut j = 0;
        while j < nb.len() {
            if !hb[i + j].eq_ignore_ascii_case(&nb[j]) {
                ok = false;
                break;
            }
            j += 1;
        }
        if ok {
            return true;
        }
        i += 1;
    }
    false
}

/// Validate a Wine/GDK prefix path intended for `elysia-zfs` `casesensitivity=insensitive`.
///
/// Rejects empty, relative, NUL/DEL/control-containing, double-slash (`//`),
/// traversal (`.` / `..`), backslash, and protected host paths (`rpool`, `/boot`,
/// `/dev`, `/etc`, `/proc`, `/sys`, `/var/lib/sbctl`) using ASCII case-insensitive checks.
pub fn validate_wine_prefix_path(
    path: &str,
    case_insensitive_zfs: bool,
) -> Result<(), IoHapticsError> {
    if !case_insensitive_zfs || path.is_empty() || !path.starts_with('/') {
        return Err(IoHapticsError::InvalidPrefixPath);
    }
    if path
        .bytes()
        .any(|b| b == 0 || b == 0x7f || b == b'\\' || b < 0x20)
    {
        return Err(IoHapticsError::InvalidPrefixPath);
    }
    if path.contains("//") {
        return Err(IoHapticsError::InvalidPrefixPath);
    }
    if contains_ascii_ci(path, "rpool") {
        return Err(IoHapticsError::HostStorageDenied);
    }
    for seg in path.split('/') {
        if seg == ".." || seg == "." {
            return Err(IoHapticsError::InvalidPrefixPath);
        }
    }
    let first_seg = path.split('/').find(|s| !s.is_empty()).unwrap_or("");
    if first_seg.eq_ignore_ascii_case("boot")
        || first_seg.eq_ignore_ascii_case("dev")
        || first_seg.eq_ignore_ascii_case("etc")
        || first_seg.eq_ignore_ascii_case("proc")
        || first_seg.eq_ignore_ascii_case("sys")
    {
        return Err(IoHapticsError::HostStorageDenied);
    }
    let mut segs = path.split('/').filter(|s| !s.is_empty());
    if let (Some(s0), Some(s1), Some(s2)) = (segs.next(), segs.next(), segs.next())
        && s0.eq_ignore_ascii_case("var")
        && s1.eq_ignore_ascii_case("lib")
        && s2.eq_ignore_ascii_case("sbctl")
    {
        return Err(IoHapticsError::HostStorageDenied);
    }
    Ok(())
}
