//! Clean-room pure-safe device event daemon core (`DAB-2003`, Milestone M47.3).
//!
//! Provides bounded `NETLINK_KOBJECT_UEVENT` framing, `/sys` coldplug
//! enumeration, declarative `.rules` parsing and evaluation, symlink-safe
//! `/dev` and `/dev/disk/by-{label,uuid}/*` planning, bounded monitor fan-out
//! with an absorbing lock-free fault latch, and an in-memory HWDB matcher.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod devnode;
pub mod hwdb;
pub mod monitor;
pub mod rules;
pub mod sysfs;
pub mod uevent;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

#[cfg(unix)]
pub use devnode::apply_symlinks_under;
pub use devnode::{
    DEVNODE_MODE_MASK, DeviceNodeSpec, DevnodePlan, SymlinkSpec, escape_disk_token, major, makedev,
    minor, relative_dev_symlink_target, validate_devnode_path,
};
pub use hwdb::{
    HwdbEntry, HwdbStore, MAX_HWDB_ENTRIES, MAX_HWDB_FILE_BYTES, MAX_HWDB_PROPS, load_hwdb_file,
    parse_hwdb_text,
};
pub use monitor::{
    AtomicUdevLatch, LATCH_FAULT_BIT, LATCH_RUNNING_BIT, LATCH_SEQ_MASK, MAX_SUBSCRIBER_QUEUE,
    MAX_SUBSCRIBERS, MonitorFilter, MonitorSubscription, UdevMonitorHub,
};
pub use rules::{
    AssignOp, MAX_DEVLINKS, MAX_ENV_OVERRIDES, MAX_GLOB_STEPS, MAX_RULE_TOKENS, MAX_RULES,
    MAX_RULES_BYTES, MAX_TAGS, MatchOp, Rule, RuleAssign, RuleMatch, RuleOutcome, RuleSet,
    glob_match_bounded, load_rules_dir,
};
pub use sysfs::{
    ColdplugEnumerator, MAX_COLDPLUG_DEVICES, MAX_SYMLINK_DEPTH, MAX_SYSATTR_BYTES, MAX_SYSATTRS,
    SysfsDevice, scan_sysfs_tree, validate_syspath,
};
pub use uevent::{
    LIBUDEV_MONITOR_HEADER_SIZE, LIBUDEV_MONITOR_MAGIC, MAX_DEVPATH_BYTES, MAX_PROP_KEY_BYTES,
    MAX_PROP_VAL_BYTES, MAX_UEVENT_BYTES, MAX_UEVENT_PROPS, MonitorPacketHeader, Uevent,
    UeventAction, libudev_tag_bloom, murmur2_32,
};

/// Errors produced by `elysian-udevd` validation, parsing, planning, or fan-out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UdevError {
    /// Input exceeded a configured byte, entry, or step bound.
    LimitExceeded(&'static str),
    /// Frame header, magic, or wire field layout was invalid.
    MalformedFrame(&'static str),
    /// Uevent action verb was unrecognized.
    InvalidAction,
    /// Path escaped confinement or contained forbidden characters.
    InvalidPath(&'static str),
    /// Rule syntax or value was invalid.
    InvalidRule(&'static str),
    /// Rule attempted a disallowed execution directive (`RUN`, `PROGRAM`, `IMPORT`).
    DisallowedDirective(&'static str),
    /// Device node mode contained disallowed bits (for example setuid/setgid).
    InvalidMode(u32),
    /// Duplicate or conflicting `/dev` node or symlink target.
    Conflict(&'static str),
    /// Symlink graph contained a cycle or exceeded depth limits.
    SymlinkCycle,
    /// Monitor subscriber handle was unknown or already dropped.
    InvalidSubscriber,
    /// Latch is permanently faulted.
    Faulted,
    /// Underlying filesystem error message.
    Io(String),
}

impl core::fmt::Display for UdevError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::LimitExceeded(what) => write!(f, "limit exceeded: {what}"),
            Self::MalformedFrame(what) => write!(f, "malformed frame: {what}"),
            Self::InvalidAction => write!(f, "invalid uevent action"),
            Self::InvalidPath(what) => write!(f, "invalid path: {what}"),
            Self::InvalidRule(what) => write!(f, "invalid rule: {what}"),
            Self::DisallowedDirective(what) => write!(f, "disallowed rule directive: {what}"),
            Self::InvalidMode(mode) => write!(f, "invalid device mode: {mode:#o}"),
            Self::Conflict(what) => write!(f, "device plan conflict: {what}"),
            Self::SymlinkCycle => write!(f, "symlink cycle detected"),
            Self::InvalidSubscriber => write!(f, "invalid monitor subscriber"),
            Self::Faulted => write!(f, "udevd latch is faulted"),
            Self::Io(msg) => write!(f, "io error: {msg}"),
        }
    }
}

impl std::error::Error for UdevError {}
