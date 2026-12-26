// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Adversarial M28.6 host-storage denylist bypass checks across both
//! `L0 -> L1 Elysia` and `L1 Elysia -> L2 Elysia` hops.

use alloc::vec::Vec;

/// PCI vendor ID for Samsung NVMe controllers (`144d`).
pub const SAMSUNG_VENDOR_ID: u16 = 0x144d;
/// Permanently denied Samsung 980 PRO device ID (`144d:a80a`).
pub const DENIED_PCI_980_PRO: u16 = 0xa80a;
/// Permanently denied Samsung 990 PRO device ID (`144d:a80c`).
pub const DENIED_PCI_990_PRO: u16 = 0xa80c;

/// Normalizes a POSIX path into a canonical lowercase ASCII byte vector by
/// collapsing duplicate slashes, `.` segments, and `..` segments.
/// Returns `None` if control bytes or NUL are encountered.
#[must_use]
pub fn normalize_posix_path_bytes(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed
        .bytes()
        .any(|b| b == 0 || b < 0x20 || b == 0x7f || b == b'\\')
    {
        return None;
    }
    let is_abs = trimmed.starts_with('/');
    let mut segs: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if is_abs {
                segs.pop();
            } else if segs.last().copied() == Some("..") || segs.is_empty() {
                segs.push("..");
            } else {
                segs.pop();
            }
            continue;
        }
        segs.push(seg);
    }
    let mut out = Vec::with_capacity(trimmed.len());
    if is_abs {
        out.push(b'/');
    }
    for (idx, seg) in segs.iter().enumerate() {
        if idx > 0 {
            out.push(b'/');
        }
        for b in seg.bytes() {
            out.push(b.to_ascii_lowercase());
        }
    }
    Some(out)
}

/// Returns `true` when `path` resolves to or beneath `/boot` after full
/// slash collapsing, dot/dotdot resolution, and ASCII case folding.
#[must_use]
pub fn is_protected_boot_mount_canonical(path: &str) -> bool {
    let Some(norm) = normalize_posix_path_bytes(path) else {
        // Control bytes, NUL, or backslashes fail closed as protected.
        return true;
    };
    if norm == b"/boot" {
        return true;
    }
    norm.starts_with(b"/boot/")
}

/// Returns `true` iff `path` is safe (neither raw nor canonical form targets
/// `/boot`, nor does it traverse a symlinked parent or contain control bytes).
#[must_use]
pub fn is_boot_mount_bypass_free(path: &str, has_symlink_parent: bool) -> bool {
    if has_symlink_parent {
        return false;
    }
    if path.contains("..") {
        return false;
    }
    !is_protected_boot_mount_canonical(path)
}

/// Returns `true` when `name` references or descends from the protected `rpool`
/// host ZFS pool (case-insensitive, stripping leading slashes/whitespace).
#[must_use]
pub fn is_rpool_reference(name: &str) -> bool {
    let trimmed = name.trim().trim_start_matches('/');
    let bytes = trimmed.as_bytes();
    if bytes.len() < 5 {
        return false;
    }
    let mut prefix = [0u8; 5];
    let mut i = 0;
    while i < 5 {
        prefix[i] = bytes[i].to_ascii_lowercase();
        i += 1;
    }
    if &prefix != b"rpool" {
        return false;
    }
    bytes.len() == 5 || matches!(bytes[5], b'/' | b'@' | b':' | b' ' | b'\t')
}

/// Pure dual-hop M28.6 policy check guaranteeing denied host NVMe controllers,
/// `rpool`, `/boot` (raw or normalized), symlinked parents, and missing opt-in
/// are unconditionally rejected at both `L0 -> L1` and `L1 -> L2`.
#[must_use]
pub const fn is_dual_hop_device_allowed(
    vendor: u16,
    device: u16,
    is_rpool: bool,
    is_boot_path: bool,
    has_symlink_parent: bool,
    explicit_opt_in: bool,
    iommu_group_nonzero: bool,
) -> bool {
    if vendor == SAMSUNG_VENDOR_ID && (device == DENIED_PCI_980_PRO || device == DENIED_PCI_990_PRO)
    {
        return false;
    }
    if vendor == 0 || vendor == 0xffff || device == 0 || device == 0xffff {
        return false;
    }
    if is_rpool || is_boot_path || has_symlink_parent {
        return false;
    }
    explicit_opt_in && iommu_group_nonzero
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_boot_and_rpool_bypasses_blocked() {
        for bad in [
            "/boot",
            "/boot/efi",
            "//boot/x",
            "/./boot/x",
            "/var/../boot/x",
            "/BOOT/EFI",
            "/tmp/a\0b",
        ] {
            assert!(
                !is_boot_mount_bypass_free(bad, false),
                "expected blocked: {bad}"
            );
        }
        assert!(!is_boot_mount_bypass_free("/data/vm", true));
        assert!(is_boot_mount_bypass_free("/data/vm", false));
        assert!(is_rpool_reference("rpool"));
        assert!(is_rpool_reference("/RPOOL/data"));
        assert!(!is_rpool_reference("agents/elysian/vms/l1"));
    }

    #[test]
    fn denied_samsung_nvme_blocked_even_with_opt_in() {
        assert!(!is_dual_hop_device_allowed(
            SAMSUNG_VENDOR_ID,
            DENIED_PCI_980_PRO,
            false,
            false,
            false,
            true,
            true
        ));
        assert!(!is_dual_hop_device_allowed(
            SAMSUNG_VENDOR_ID,
            DENIED_PCI_990_PRO,
            false,
            false,
            false,
            true,
            true
        ));
        assert!(is_dual_hop_device_allowed(
            0x10de, 0x2684, false, false, false, true, true
        ));
        assert!(!is_dual_hop_device_allowed(
            0x10de, 0x2684, false, false, true, true, true
        ));
    }
}
