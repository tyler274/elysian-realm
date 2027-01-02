//! Bounded `/sys` path confinement and deterministic coldplug enumeration.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::UdevError;
use crate::uevent::{
    MAX_DEVPATH_BYTES, Uevent, UeventAction, validate_devpath, validate_prop_key,
    validate_prop_value,
};

/// Maximum number of devices accepted in one coldplug enumeration pass.
pub const MAX_COLDPLUG_DEVICES: usize = 1_024;
/// Maximum number of sysfs attributes tracked per device.
pub const MAX_SYSATTRS: usize = 64;
/// Maximum byte length of a single sysfs attribute value.
pub const MAX_SYSATTR_BYTES: usize = 4_096;
/// Maximum symlink recursion depth during sysfs scanning.
pub const MAX_SYMLINK_DEPTH: usize = 16;

/// Validates that `syspath` is strictly confined under `/sys` with no
/// traversal, backslash, duplicate slash, or control bytes.
pub fn validate_syspath(syspath: &str) -> Result<(), UdevError> {
    if syspath == "/sys" {
        return Ok(());
    }
    if syspath.len() > MAX_DEVPATH_BYTES + 4 {
        return Err(UdevError::InvalidPath("syspath exceeds maximum length"));
    }
    let Some(rest) = syspath.strip_prefix("/sys/") else {
        return Err(UdevError::InvalidPath("syspath must start with /sys/"));
    };
    validate_devpath(&format!("/{rest}"))
}

/// Snapshot of one sysfs device node discovered during coldplug enumeration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysfsDevice {
    /// Device path relative to `/sys` (for example `/devices/pci0000:00/...`).
    pub devpath: String,
    /// Subsystem name (for example `block`, `net`, `pci`).
    pub subsystem: String,
    /// Optional device type (for example `disk`, `partition`).
    pub devtype: Option<String>,
    /// Optional bound kernel driver name.
    pub driver: Option<String>,
    /// Optional `/dev`-relative node path (for example `nvme0n1p1`).
    pub devnode: Option<String>,
    /// Encoded `major:minor` device number (`0` when none).
    pub devnum: u64,
    /// Whether device initialization rules have completed.
    pub initialized: bool,
    /// Extra uevent properties.
    pub properties: BTreeMap<String, String>,
    /// Sysfs attributes (`uevent`, `dev`, `modalias`, ...).
    pub sysattrs: BTreeMap<String, String>,
    /// Device tags.
    pub tags: Vec<String>,
    /// `/dev`-relative symlink paths.
    pub devlinks: Vec<String>,
}

impl SysfsDevice {
    /// Creates a validated `SysfsDevice`.
    pub fn new(
        devpath: impl Into<String>,
        subsystem: impl Into<String>,
    ) -> Result<Self, UdevError> {
        let devpath = devpath.into();
        let subsystem = subsystem.into();
        validate_devpath(&devpath)?;
        validate_prop_value(&subsystem)?;
        if subsystem.is_empty() {
            return Err(UdevError::MalformedFrame("empty subsystem"));
        }
        Ok(Self {
            devpath,
            subsystem,
            devtype: None,
            driver: None,
            devnode: None,
            devnum: 0,
            initialized: false,
            properties: BTreeMap::new(),
            sysattrs: BTreeMap::new(),
            tags: Vec::new(),
            devlinks: Vec::new(),
        })
    }

    /// Returns the full `/sys`-prefixed path.
    pub fn syspath(&self) -> String {
        format!("/sys{}", self.devpath)
    }

    /// Returns the final path component (`sysname`).
    pub fn sysname(&self) -> &str {
        self.devpath.rsplit('/').next().unwrap_or("")
    }

    /// Returns the trailing ASCII digit suffix (`sysnum`), if any.
    pub fn sysnum(&self) -> Option<&str> {
        let name = self.sysname();
        let idx = name
            .rfind(|c: char| !c.is_ascii_digit())
            .map(|i| i + 1)
            .unwrap_or(0);
        if idx < name.len() {
            Some(&name[idx..])
        } else {
            None
        }
    }

    /// Returns the immediate parent devpath, if not at top level.
    pub fn parent_devpath(&self) -> Option<&str> {
        let idx = self.devpath.rfind('/')?;
        if idx == 0 {
            None
        } else {
            Some(&self.devpath[..idx])
        }
    }

    /// Inserts or updates a bounded sysfs attribute.
    pub fn set_sysattr(
        &mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), UdevError> {
        let key = key.into();
        let value = value.into();
        validate_prop_key(&key)?;
        if value.len() > MAX_SYSATTR_BYTES {
            return Err(UdevError::LimitExceeded("sysfs attribute value too large"));
        }
        if value.bytes().any(|b| b == 0) {
            return Err(UdevError::MalformedFrame("sysfs attribute contains NUL"));
        }
        if !self.sysattrs.contains_key(&key) && self.sysattrs.len() >= MAX_SYSATTRS {
            return Err(UdevError::LimitExceeded("too many sysfs attributes"));
        }
        self.sysattrs.insert(key, value);
        Ok(())
    }

    /// Synthesizes a validated `add` uevent for coldplug replay.
    pub fn to_add_uevent(&self, seqnum: u64) -> Result<Uevent, UdevError> {
        let mut ev = Uevent::new(UeventAction::Add, &self.devpath, &self.subsystem, seqnum)?;
        if let Some(dt) = &self.devtype {
            ev.set_property("DEVTYPE", dt)?;
        }
        if let Some(drv) = &self.driver {
            ev.set_property("DRIVER", drv)?;
        }
        if let Some(node) = &self.devnode {
            ev.set_property("DEVNAME", node)?;
        }
        for (k, v) in &self.properties {
            ev.set_property(k, v)?;
        }
        for tag in &self.tags {
            ev.add_tag(tag)?;
        }
        Ok(ev)
    }
}

/// Deterministic coldplug enumerator storing validated sysfs devices.
#[derive(Clone, Debug, Default)]
pub struct ColdplugEnumerator {
    devices: BTreeMap<String, SysfsDevice>,
}

impl ColdplugEnumerator {
    /// Creates an empty coldplug enumerator.
    pub const fn new() -> Self {
        Self {
            devices: BTreeMap::new(),
        }
    }

    /// Registers a validated device, failing closed at `MAX_COLDPLUG_DEVICES`.
    pub fn insert(&mut self, device: SysfsDevice) -> Result<(), UdevError> {
        if !self.devices.contains_key(&device.devpath) && self.devices.len() >= MAX_COLDPLUG_DEVICES
        {
            return Err(UdevError::LimitExceeded("too many coldplug devices"));
        }
        self.devices.insert(device.devpath.clone(), device);
        Ok(())
    }

    /// Returns the number of registered devices.
    pub fn len(&self) -> usize {
        self.devices.len()
    }

    /// Returns `true` when no devices are registered.
    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }

    /// Looks up a device by devpath.
    pub fn get(&self, devpath: &str) -> Option<&SysfsDevice> {
        self.devices.get(devpath)
    }

    /// Iterates over all registered devices in deterministic devpath order.
    pub fn devices(&self) -> impl Iterator<Item = &SysfsDevice> {
        self.devices.values()
    }

    /// Emits synthetic `add` uevents ordered deterministically by parent depth
    /// ascending, then lexicographic `devpath`.
    pub fn synthesize_coldplug(&self, start_seq: u64) -> Result<Vec<Uevent>, UdevError> {
        let mut refs: Vec<&SysfsDevice> = self.devices.values().collect();
        refs.sort_by(|a, b| {
            let da = a.devpath.bytes().filter(|&x| x == b'/').count();
            let db = b.devpath.bytes().filter(|&x| x == b'/').count();
            da.cmp(&db).then_with(|| a.devpath.cmp(&b.devpath))
        });
        let mut out = Vec::with_capacity(refs.len());
        for (idx, dev) in refs.into_iter().enumerate() {
            let seq = start_seq.saturating_add(idx as u64);
            out.push(dev.to_add_uevent(seq)?);
        }
        Ok(out)
    }
}

/// Scans a bounded sysfs-shaped directory tree (for example `/sys/devices` or a
/// fixture root) without following symlinks into cycles.
pub fn scan_sysfs_tree(root: &Path, subsystem_hint: &str) -> Result<ColdplugEnumerator, UdevError> {
    if subsystem_hint.is_empty() {
        return Err(UdevError::MalformedFrame("empty subsystem hint"));
    }
    let mut enumerator = ColdplugEnumerator::new();
    let mut stack: Vec<(std::path::PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut visited = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_SYMLINK_DEPTH {
            return Err(UdevError::SymlinkCycle);
        }
        visited += 1;
        if visited > MAX_COLDPLUG_DEVICES * 4 {
            return Err(UdevError::LimitExceeded(
                "sysfs scan traversal limit reached",
            ));
        }
        let entries = fs::read_dir(&dir).map_err(|e| UdevError::Io(e.to_string()))?;
        let mut child_dirs = Vec::new();
        let mut has_uevent = false;
        for entry in entries {
            let entry = entry.map_err(|e| UdevError::Io(e.to_string()))?;
            let meta =
                fs::symlink_metadata(entry.path()).map_err(|e| UdevError::Io(e.to_string()))?;
            let name = entry.file_name();
            if name == "uevent" && meta.file_type().is_file() {
                has_uevent = true;
            } else if meta.file_type().is_dir() {
                child_dirs.push(entry.path());
            }
        }
        if has_uevent && dir != root {
            let rel = dir
                .strip_prefix(root)
                .map_err(|_| UdevError::InvalidPath("sysfs entry escaped root"))?;
            let rel_str = rel
                .to_str()
                .ok_or(UdevError::InvalidPath("non-utf8 sysfs path"))?;
            let devpath = format!("/{}", rel_str.replace('\\', "/"));
            let mut dev = SysfsDevice::new(devpath, subsystem_hint)?;
            let uevent_path = dir.join("uevent");
            if let Ok(content) = fs::read_to_string(uevent_path) {
                let capped = if content.len() > MAX_SYSATTR_BYTES {
                    let mut end = MAX_SYSATTR_BYTES;
                    while end > 0 && !content.is_char_boundary(end) {
                        end -= 1;
                    }
                    &content[..end]
                } else {
                    &content
                };
                for line in capped.lines() {
                    if let Some((k, v)) = line.split_once('=')
                        && validate_prop_key(k).is_ok()
                        && validate_prop_value(v).is_ok()
                    {
                        if k == "DEVTYPE" {
                            dev.devtype = Some(v.to_string());
                        } else if k == "DRIVER" {
                            dev.driver = Some(v.to_string());
                        } else if k == "DEVNAME" {
                            dev.devnode = Some(v.to_string());
                        } else if k == "SUBSYSTEM" && !v.is_empty() {
                            dev.subsystem = v.to_string();
                        }
                        let _ = dev.properties.insert(k.to_string(), v.to_string());
                    }
                }
            }
            enumerator.insert(dev)?;
        }
        child_dirs.sort();
        for cd in child_dirs.into_iter().rev() {
            stack.push((cd, depth + 1));
        }
    }
    Ok(enumerator)
}
