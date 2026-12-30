//! Symlink-safe `/dev` node and `/dev/disk/by-{label,uuid}/*` planner.

use std::collections::{BTreeMap, BTreeSet};

use crate::UdevError;
use crate::uevent::MAX_DEVPATH_BYTES;

/// Permission bit mask allowed for device nodes (`0o0777`, no setuid/setgid/sticky).
pub const DEVNODE_MODE_MASK: u32 = 0o0777;
/// Maximum device nodes tracked in one `DevnodePlan`.
pub const MAX_DEV_NODES: usize = 1_024;
/// Maximum symlinks tracked in one `DevnodePlan`.
pub const MAX_SYMLINKS: usize = 4_096;

/// Encodes a Linux-compatible `dev_t` from `(major, minor)`.
pub const fn makedev(major: u32, minor: u32) -> u64 {
    let maj = major as u64;
    let min = minor as u64;
    (min & 0xff) | ((maj & 0xfff) << 8) | ((min & !0xff) << 12) | ((maj & !0xfff) << 32)
}

/// Extracts the major device number from a Linux-compatible `dev_t`.
pub const fn major(dev: u64) -> u32 {
    (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)) as u32
}

/// Extracts the minor device number from a Linux-compatible `dev_t`.
pub const fn minor(dev: u64) -> u32 {
    ((dev & 0xff) | ((dev >> 12) & !0xff)) as u32
}

/// Validates a `/dev`-relative node or symlink path (rejects leading `/`,
/// `..`, `.`, `//`, backslashes, trailing `/`, NUL, and control bytes).
pub fn validate_devnode_path(rel_path: &str) -> Result<(), UdevError> {
    if rel_path.is_empty() || rel_path.len() > MAX_DEVPATH_BYTES {
        return Err(UdevError::InvalidPath("devnode path length out of bounds"));
    }
    if rel_path.starts_with('/') || rel_path.ends_with('/') {
        return Err(UdevError::InvalidPath(
            "devnode path must be relative without trailing '/'",
        ));
    }
    if rel_path
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\')
    {
        return Err(UdevError::InvalidPath(
            "devnode path contains forbidden byte",
        ));
    }
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(UdevError::InvalidPath(
                "devnode path contains traversal segment",
            ));
        }
    }
    Ok(())
}

/// Escapes unsafe bytes in disk labels and UUIDs into safe `%xx` single-segment
/// tokens that remain free of path separators and backslashes.
pub fn escape_disk_token(raw: &str) -> Result<String, UdevError> {
    if raw.is_empty() || raw.len() > 255 {
        return Err(UdevError::InvalidPath("disk token length out of bounds"));
    }
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        let safe =
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b':' | b'@');
        if safe {
            out.push(b as char);
        } else {
            use core::fmt::Write;
            let _ = write!(&mut out, "%{b:02x}");
        }
    }
    if out == "." || out == ".." {
        return Err(UdevError::InvalidPath("disk token resolves to traversal"));
    }
    Ok(out)
}

/// Planned `/dev` device node specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceNodeSpec {
    /// Relative path under `/dev` (for example `nvme0n1p1`).
    pub rel_path: String,
    /// Encoded `major:minor` device number.
    pub devnum: u64,
    /// True for block device, false for character device.
    pub is_block: bool,
    /// Octal mode constrained to `0o0000..=0o0777`.
    pub mode: u32,
    /// Optional owner name.
    pub owner: Option<String>,
    /// Optional group name.
    pub group: Option<String>,
}

/// Planned `/dev` symlink specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymlinkSpec {
    /// Relative symlink path under `/dev` (for example `disk/by-label/root`).
    pub link_rel: String,
    /// Relative target path under `/dev` (for example `nvme0n1p1`).
    pub target_rel: String,
}

/// Conflict-checked, cycle-free `/dev` node and symlink plan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DevnodePlan {
    nodes: BTreeMap<String, DeviceNodeSpec>,
    symlinks: BTreeMap<String, SymlinkSpec>,
}

impl DevnodePlan {
    /// Creates an empty `/dev` plan.
    pub const fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
            symlinks: BTreeMap::new(),
        }
    }

    /// Registers a validated device node, failing closed on invalid mode or conflicts.
    pub fn add_node(&mut self, spec: DeviceNodeSpec) -> Result<(), UdevError> {
        validate_devnode_path(&spec.rel_path)?;
        if spec.mode > DEVNODE_MODE_MASK {
            return Err(UdevError::InvalidMode(spec.mode));
        }
        if self.symlinks.contains_key(&spec.rel_path) {
            return Err(UdevError::Conflict("node collides with existing symlink"));
        }
        if !self.nodes.contains_key(&spec.rel_path) && self.nodes.len() >= MAX_DEV_NODES {
            return Err(UdevError::LimitExceeded("too many device nodes"));
        }
        self.nodes.insert(spec.rel_path.clone(), spec);
        Ok(())
    }

    /// Registers a validated symlink confined under `/dev` and rejects cycles or
    /// node collisions.
    pub fn add_symlink(
        &mut self,
        link_rel: impl Into<String>,
        target_rel: impl Into<String>,
    ) -> Result<(), UdevError> {
        let link_rel = link_rel.into();
        let target_rel = target_rel.into();
        validate_devnode_path(&link_rel)?;
        validate_devnode_path(&target_rel)?;
        if link_rel == target_rel {
            return Err(UdevError::SymlinkCycle);
        }
        if self.nodes.contains_key(&link_rel) {
            return Err(UdevError::Conflict("symlink collides with existing node"));
        }
        if let Some(existing) = self.symlinks.get(&link_rel) {
            if existing.target_rel != target_rel {
                return Err(UdevError::Conflict("symlink target mismatch"));
            }
            return Ok(());
        }
        if self.symlinks.len() >= MAX_SYMLINKS {
            return Err(UdevError::LimitExceeded("too many symlinks"));
        }
        // Detect cycles induced by adding `link_rel -> target_rel`.
        let mut seen = BTreeSet::new();
        seen.insert(link_rel.as_str());
        let mut cur = target_rel.as_str();
        let mut terminated = false;
        for _ in 0..crate::sysfs::MAX_SYMLINK_DEPTH {
            if !seen.insert(cur) {
                return Err(UdevError::SymlinkCycle);
            }
            if let Some(next) = self.symlinks.get(cur) {
                cur = next.target_rel.as_str();
            } else {
                terminated = true;
                break;
            }
        }
        if !terminated {
            return Err(UdevError::SymlinkCycle);
        }
        self.symlinks.insert(
            link_rel.clone(),
            SymlinkSpec {
                link_rel,
                target_rel,
            },
        );
        Ok(())
    }

    /// Adds a safe `/dev/disk/by-label/<escaped>` symlink targeting `devnode_rel`.
    pub fn add_disk_by_label(
        &mut self,
        label: &str,
        devnode_rel: &str,
    ) -> Result<String, UdevError> {
        let escaped = escape_disk_token(label)?;
        let link = format!("disk/by-label/{escaped}");
        self.add_symlink(link.clone(), devnode_rel)?;
        Ok(link)
    }

    /// Adds a safe `/dev/disk/by-uuid/<escaped>` symlink targeting `devnode_rel`.
    pub fn add_disk_by_uuid(&mut self, uuid: &str, devnode_rel: &str) -> Result<String, UdevError> {
        let escaped = escape_disk_token(uuid)?;
        let link = format!("disk/by-uuid/{escaped}");
        self.add_symlink(link.clone(), devnode_rel)?;
        Ok(link)
    }

    /// Looks up a planned node by `/dev`-relative path.
    pub fn get_node(&self, rel_path: &str) -> Option<&DeviceNodeSpec> {
        self.nodes.get(rel_path)
    }

    /// Looks up a planned symlink by `/dev`-relative path.
    pub fn get_symlink(&self, link_rel: &str) -> Option<&SymlinkSpec> {
        self.symlinks.get(link_rel)
    }

    /// Number of planned device nodes.
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Number of planned symlinks.
    pub fn symlink_count(&self) -> usize {
        self.symlinks.len()
    }
}
