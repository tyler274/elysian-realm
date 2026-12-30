//! Milestone M28.6 host-resource denylist verifier (strict dry-run/reject).
//!
//! Never touches hardware or host filesystems; evaluates candidate PCI IDs
//! and paths purely in memory and fails closed on every protected target.

/// Host `rpool` backing Samsung NVMe vendor ID (`144d`).
pub const PCI_VENDOR_SAMSUNG: u16 = 0x144D;
/// Host `rpool` backing Samsung PM9A1/980 Pro device ID (`a80a`).
pub const PCI_DEVICE_HOST_NVME_A: u16 = 0xA80A;
/// Host backing Samsung 990 Pro device ID (`a80c`).
pub const PCI_DEVICE_HOST_NVME_B: u16 = 0xA80C;
/// Host NVIDIA vendor ID (`10de`).
pub const PCI_VENDOR_NVIDIA: u16 = 0x10DE;
/// Host RTX 4090 device ID (`2684`, denied unless explicitly opted in).
pub const PCI_DEVICE_HOST_RTX4090: u16 = 0x2684;

/// Pure scalar M28.6 PCIe passthrough policy check.
///
/// Host NVMe IDs (`144d:a80a`, `144d:a80c`) are unconditionally denied even
/// when `explicit_opt_in` is `true`. RTX 4090 (`10de:2684`) is denied unless
/// `explicit_opt_in` is strictly `true`.
#[inline]
#[must_use]
pub const fn is_pci_device_allowed_in_l1(vendor: u16, device: u16, explicit_opt_in: bool) -> bool {
    if vendor == PCI_VENDOR_SAMSUNG
        && (device == PCI_DEVICE_HOST_NVME_A || device == PCI_DEVICE_HOST_NVME_B)
    {
        return false;
    }
    if vendor == PCI_VENDOR_NVIDIA && device == PCI_DEVICE_HOST_RTX4090 && !explicit_opt_in {
        return false;
    }
    if vendor == 0 || vendor == 0xFFFF || device == 0 || device == 0xFFFF {
        return false;
    }
    true
}

/// Checks whether a candidate device or mount path targets any M28.6 protected
/// host resource (`rpool`, `/boot`, `/etc/nixos`, `/var/lib/sbctl`, `/dev/sdd`).
///
/// Fails closed (returns `true` = denied) on empty paths, control bytes,
/// percent-encoding, backslashes, `..`, or `.zfs` segments.
#[must_use]
pub fn is_protected_host_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > 256 {
        return true;
    }
    if bytes
        .iter()
        .any(|&b| b < 0x20 || b == 0x7F || b == b'\\' || b == b'%')
    {
        return true;
    }
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "rpool"
        || lower.starts_with("rpool/")
        || lower.starts_with("/rpool")
        || lower.starts_with("/dev/rpool")
        || lower == "/boot"
        || lower.starts_with("/boot/")
        || lower == "/etc/nixos"
        || lower.starts_with("/etc/nixos/")
        || lower == "/var/lib/sbctl"
        || lower.starts_with("/var/lib/sbctl/")
        || lower == "/dev/sdd"
        || lower.starts_with("/dev/sdd")
        || lower.starts_with("/tmp")
        || lower.starts_with("/var/tmp")
    {
        return true;
    }
    for seg in lower.split('/') {
        if seg == ".." || seg == ".zfs" {
            return true;
        }
    }
    false
}

/// Parses a `vendor:device` hex string (accepting optional `0x` prefixes) and
/// evaluates it against [`is_pci_device_allowed_in_l1`].
#[must_use]
pub fn check_pci_id_str_allowed(id: &str, explicit_opt_in: bool) -> bool {
    let trimmed = id.trim();
    let Some((v_raw, d_raw)) = trimmed.split_once(':') else {
        return false;
    };
    let v_str = v_raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| v_raw.trim().strip_prefix("0X"))
        .unwrap_or(v_raw.trim());
    let d_str = d_raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| d_raw.trim().strip_prefix("0X"))
        .unwrap_or(d_raw.trim());
    if v_str.is_empty() || d_str.is_empty() || v_str.len() > 4 || d_str.len() > 4 {
        return false;
    }
    let (Ok(vendor), Ok(device)) = (
        u16::from_str_radix(v_str, 16),
        u16::from_str_radix(d_str, 16),
    ) else {
        return false;
    };
    is_pci_device_allowed_in_l1(vendor, device, explicit_opt_in)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denylist_blocks_host_nvme_gpu_and_paths() {
        assert!(!check_pci_id_str_allowed("144d:a80a", false));
        assert!(!check_pci_id_str_allowed("144d:a80a", true));
        assert!(!check_pci_id_str_allowed("0x144D:0xA80C", true));
        assert!(!check_pci_id_str_allowed("10de:2684", false));
        assert!(check_pci_id_str_allowed("10de:2684", true));
        assert!(check_pci_id_str_allowed("0x1af4:0x105a", false));
        assert!(check_pci_id_str_allowed("0x1b36:0x0010", false));
        assert!(!check_pci_id_str_allowed("0000:0000", true));
        assert!(!check_pci_id_str_allowed("ffff:ffff", true));
        assert!(!check_pci_id_str_allowed("144d:a80a:extra", false));

        assert!(is_protected_host_path("rpool"));
        assert!(is_protected_host_path("rpool/root"));
        assert!(is_protected_host_path("/RPOOL/home"));
        assert!(is_protected_host_path("/boot/EFI"));
        assert!(is_protected_host_path("/etc/nixos/flake.nix"));
        assert!(is_protected_host_path("/var/lib/sbctl/keys"));
        assert!(is_protected_host_path("/dev/sdd1"));
        assert!(is_protected_host_path("/agents/elysian/vms/../rpool"));
        assert!(is_protected_host_path("/agents/elysian/vms/.zfs/snap"));
        assert!(is_protected_host_path("/agents/elysian/%2e%2e/boot"));
        assert!(is_protected_host_path("/tmp/disk.raw"));
        assert!(!is_protected_host_path(
            "/agents/elysian/vms/subhost-l1/l1-root.raw"
        ));
    }
}
