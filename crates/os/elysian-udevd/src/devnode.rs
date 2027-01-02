//! Symlink-safe `/dev` node and `/dev/disk/by-{label,uuid}/*` planner.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::path::Path;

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

    /// Iterates over all planned device nodes in deterministic path order.
    pub fn nodes(&self) -> impl Iterator<Item = &DeviceNodeSpec> {
        self.nodes.values()
    }

    /// Iterates over all planned symlinks in deterministic path order.
    pub fn symlinks(&self) -> impl Iterator<Item = &SymlinkSpec> {
        self.symlinks.values()
    }
}

/// Computes the relative symlink target from `link_rel`'s parent directory to
/// `target_rel` under the same `/dev` root (for example
/// `("disk/by-label/root", "nvme0n1p1")` -> `"../../nvme0n1p1"`).
pub fn relative_dev_symlink_target(link_rel: &str, target_rel: &str) -> Result<String, UdevError> {
    validate_devnode_path(link_rel)?;
    validate_devnode_path(target_rel)?;
    let parent_depth = link_rel.bytes().filter(|&b| b == b'/').count();
    let mut out = String::with_capacity(parent_depth * 3 + target_rel.len());
    for _ in 0..parent_depth {
        out.push_str("../");
    }
    out.push_str(target_rel);
    Ok(out)
}

/// Materializes all symlinks in `plan` strictly beneath `dev_root` without
/// following symlink ancestors or overwriting non-symlink entries.
///
/// Returns the number of symlinks created or updated.
#[cfg(unix)]
pub fn apply_symlinks_under(plan: &DevnodePlan, dev_root: &Path) -> Result<usize, UdevError> {
    use std::os::unix::fs::{DirBuilderExt, symlink};

    let root_meta = fs::symlink_metadata(dev_root).map_err(|e| UdevError::Io(e.to_string()))?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(UdevError::InvalidPath(
            "dev root must be a real directory (not a symlink)",
        ));
    }

    let mut updated = 0usize;
    let pid = std::process::id();
    for spec in plan.symlinks() {
        let rel_target = relative_dev_symlink_target(&spec.link_rel, &spec.target_rel)?;
        let segments: Vec<&str> = spec.link_rel.split('/').collect();
        let mut cur = dev_root.to_path_buf();
        for &seg in &segments[..segments.len().saturating_sub(1)] {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(UdevError::InvalidPath(
                            "refusing to traverse symlink ancestor under dev root",
                        ));
                    }
                    if !meta.file_type().is_dir() {
                        return Err(UdevError::Conflict(
                            "symlink parent path collides with non-directory",
                        ));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    fs::DirBuilder::new()
                        .mode(0o755)
                        .create(&cur)
                        .map_err(|e| UdevError::Io(e.to_string()))?;
                }
                Err(err) => return Err(UdevError::Io(err.to_string())),
            }
        }

        let leaf = segments[segments.len() - 1];
        let link_path = cur.join(leaf);
        match fs::symlink_metadata(&link_path) {
            Ok(meta) => {
                if !meta.file_type().is_symlink() {
                    return Err(UdevError::Conflict(
                        "refusing to overwrite non-symlink under dev root",
                    ));
                }
                if let Ok(existing_target) = fs::read_link(&link_path)
                    && existing_target == Path::new(&rel_target)
                {
                    continue;
                }
                let tmp_name = format!(".elysian-udevd-tmp-{pid}-{updated}");
                let tmp_path = cur.join(tmp_name);
                if fs::symlink_metadata(&tmp_path).is_ok() {
                    let _ = fs::remove_file(&tmp_path);
                }
                symlink(&rel_target, &tmp_path).map_err(|e| UdevError::Io(e.to_string()))?;
                if let Err(err) = fs::rename(&tmp_path, &link_path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(UdevError::Io(err.to_string()));
                }
                updated += 1;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                symlink(&rel_target, &link_path).map_err(|e| UdevError::Io(e.to_string()))?;
                updated += 1;
            }
            Err(err) => return Err(UdevError::Io(err.to_string())),
        }
    }
    Ok(updated)
}
