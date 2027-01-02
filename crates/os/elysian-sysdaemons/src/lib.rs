//! Clean-room pure-safe core logic for `tmpfiles`, `sysusers`, `hostnamed`,
//! `timedated`, and `resolved`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Execution, IPC, and DNS stub responder backends for `elysian-sysdaemons`.
pub mod exec;

#[cfg(kani)]
mod kani_proofs;

/// Maximum number of `tmpfiles` rules parsed from one configuration.
pub const MAX_TMPFILES_RULES: usize = 1_024;

/// Maximum number of `sysusers` entries parsed from one configuration.
pub const MAX_SYSUSERS_ENTRIES: usize = 512;

/// Inclusive lower bound for automatic system UID/GID allocation.
pub const SYS_ID_MIN: u32 = 100;

/// Inclusive upper bound for automatic system UID/GID allocation.
pub const SYS_ID_MAX: u32 = 999;

/// Maximum number of cached DNS records in [`DnsCache`].
pub const MAX_DNS_CACHE_ENTRIES: usize = 1_024;

/// Maximum byte length of an RFC-1035/1123 hostname or DNS name.
pub const MAX_DNS_NAME_BYTES: usize = 253;

/// Errors returned by `elysian-sysdaemons` helpers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SysDaemonError {
    /// Syntax error on a configuration line.
    SyntaxError(&'static str),
    /// Unsafe or traversal path rejected.
    UnsafePath,
    /// Invalid POSIX user or group name.
    InvalidAccountName,
    /// Bounded table or cache capacity exceeded.
    LimitExceeded(&'static str),
    /// System UID/GID allocation range exhausted.
    IdRangeExhausted,
    /// Invalid RFC-1123 hostname.
    InvalidHostname,
    /// Invalid IANA timezone string.
    InvalidTimezone,
    /// Invalid RFC-1035 DNS domain name.
    InvalidDnsName,
}

impl fmt::Display for SysDaemonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SyntaxError(r) => write!(f, "syntax error: {r}"),
            Self::UnsafePath => f.write_str("unsafe path"),
            Self::InvalidAccountName => f.write_str("invalid account name"),
            Self::LimitExceeded(w) => write!(f, "limit exceeded: {w}"),
            Self::IdRangeExhausted => f.write_str("system UID/GID range exhausted"),
            Self::InvalidHostname => f.write_str("invalid hostname"),
            Self::InvalidTimezone => f.write_str("invalid timezone"),
            Self::InvalidDnsName => f.write_str("invalid DNS name"),
        }
    }
}

impl std::error::Error for SysDaemonError {}

/// Validate a safe absolute path (no `..`, `//`, `/./`, trailing `/.`, `\`,
/// control bytes, or protected system roots).
#[must_use]
pub fn is_safe_abs_path(path: &str) -> bool {
    if path == "/" || !path.starts_with('/') || path.len() > 4_096 {
        return false;
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) || path.contains('\\') {
        return false;
    }
    if path.contains("//") || path.contains("/./") || path.ends_with("/.") {
        return false;
    }
    if path.split('/').any(|seg| seg == "..") {
        return false;
    }
    let low = path.to_ascii_lowercase();
    for denied in [
        "/boot",
        "/dev",
        "/etc",
        "/proc",
        "/sys",
        "/rpool",
        "/var/lib/sbctl",
    ] {
        if low == denied
            || low
                .strip_prefix(denied)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return false;
        }
    }
    true
}

/// Supported `tmpfiles` rule actions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TmpfileKind {
    /// Create directory (`d`).
    Dir,
    /// Create or empty directory (`D`).
    CleanDir,
    /// Create file (`f`).
    File,
    /// Write file contents (`w`).
    Write,
    /// Create symlink (`L`).
    Symlink,
    /// Remove file/dir (`r`).
    Remove,
    /// Adjust mode/owner (`z`).
    Relabel,
}

/// One validated `tmpfiles` rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TmpfileRule {
    /// Rule action.
    pub kind: TmpfileKind,
    /// Validated absolute target path.
    pub path: String,
    /// Octal mode string or `-`.
    pub mode: String,
    /// Owner username or `-`.
    pub user: String,
    /// Group name or `-`.
    pub group: String,
    /// Optional argument (e.g. symlink target or file content).
    pub argument: Option<String>,
}

/// Parse bounded `tmpfiles` rules strictly rejecting unsafe paths.
pub fn parse_tmpfiles(text: &str) -> Result<Vec<TmpfileRule>, SysDaemonError> {
    let mut rules = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if rules.len() >= MAX_TMPFILES_RULES {
            return Err(SysDaemonError::LimitExceeded("tmpfiles rules"));
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            return Err(SysDaemonError::SyntaxError(
                "tmpfiles requires type and path",
            ));
        }
        let kind = match parts[0] {
            "d" => TmpfileKind::Dir,
            "D" => TmpfileKind::CleanDir,
            "f" => TmpfileKind::File,
            "w" => TmpfileKind::Write,
            "L" => TmpfileKind::Symlink,
            "r" => TmpfileKind::Remove,
            "z" => TmpfileKind::Relabel,
            _ => return Err(SysDaemonError::SyntaxError("unsupported tmpfiles type")),
        };
        if !is_safe_abs_path(parts[1]) {
            return Err(SysDaemonError::UnsafePath);
        }
        let mode = parts.get(2).copied().unwrap_or("-").to_string();
        if mode != "-" {
            let parsed = u32::from_str_radix(&mode, 8)
                .map_err(|_| SysDaemonError::SyntaxError("invalid octal tmpfiles mode"))?;
            if parsed > 0o0777 {
                return Err(SysDaemonError::SyntaxError(
                    "tmpfiles mode must not include special bits",
                ));
            }
        }
        let user = parts.get(3).copied().unwrap_or("-").to_string();
        let group = parts.get(4).copied().unwrap_or("-").to_string();
        let argument = parts.get(6).map(|s| (*s).to_string());
        if kind == TmpfileKind::Symlink
            && let Some(target) = argument.as_deref()
            && !is_safe_abs_path(target)
        {
            return Err(SysDaemonError::UnsafePath);
        }
        rules.push(TmpfileRule {
            kind,
            path: parts[1].to_string(),
            mode,
            user,
            group,
            argument,
        });
    }
    Ok(rules)
}

/// Validate a POSIX user or group name (`[a-z_][a-z0-9_-]{0,31}`).
#[must_use]
pub fn is_valid_account_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Deterministic system UID/GID allocator for `sysusers` entries.
#[derive(Clone, Debug, Default)]
pub struct SysusersAllocator {
    users: BTreeMap<String, u32>,
    groups: BTreeMap<String, u32>,
    used_uids: BTreeSet<u32>,
    used_gids: BTreeSet<u32>,
    memberships: BTreeMap<String, BTreeSet<String>>,
}

impl SysusersAllocator {
    /// Create an empty allocator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Allocate or return an existing system UID inside [`SYS_ID_MIN`]..=[`SYS_ID_MAX`].
    pub fn ensure_user(&mut self, name: &str) -> Result<u32, SysDaemonError> {
        if !is_valid_account_name(name) {
            return Err(SysDaemonError::InvalidAccountName);
        }
        if let Some(&uid) = self.users.get(name) {
            return Ok(uid);
        }
        if self.users.len() >= MAX_SYSUSERS_ENTRIES {
            return Err(SysDaemonError::LimitExceeded("sysusers users"));
        }
        let uid = (SYS_ID_MIN..=SYS_ID_MAX)
            .find(|id| !self.used_uids.contains(id))
            .ok_or(SysDaemonError::IdRangeExhausted)?;
        self.used_uids.insert(uid);
        self.users.insert(name.to_string(), uid);
        Ok(uid)
    }

    /// Allocate or return an existing system GID inside [`SYS_ID_MIN`]..=[`SYS_ID_MAX`].
    pub fn ensure_group(&mut self, name: &str) -> Result<u32, SysDaemonError> {
        if !is_valid_account_name(name) {
            return Err(SysDaemonError::InvalidAccountName);
        }
        if let Some(&gid) = self.groups.get(name) {
            return Ok(gid);
        }
        if self.groups.len() >= MAX_SYSUSERS_ENTRIES {
            return Err(SysDaemonError::LimitExceeded("sysusers groups"));
        }
        let gid = (SYS_ID_MIN..=SYS_ID_MAX)
            .find(|id| !self.used_gids.contains(id))
            .ok_or(SysDaemonError::IdRangeExhausted)?;
        self.used_gids.insert(gid);
        self.groups.insert(name.to_string(), gid);
        Ok(gid)
    }

    /// Add `user` to `group`.
    pub fn add_member(&mut self, user: &str, group: &str) -> Result<(), SysDaemonError> {
        self.ensure_user(user)?;
        self.ensure_group(group)?;
        self.memberships
            .entry(group.to_string())
            .or_default()
            .insert(user.to_string());
        Ok(())
    }

    /// Look up UID by username.
    #[must_use]
    pub fn uid(&self, name: &str) -> Option<u32> {
        self.users.get(name).copied()
    }
}

/// Pure helper checking whether an allocated ID sits inside the system range.
#[must_use]
pub const fn is_system_id(id: u32) -> bool {
    id >= SYS_ID_MIN && id <= SYS_ID_MAX
}

/// Validate an RFC-1123 hostname (also used for RFC-1035 DNS names).
#[must_use]
pub fn is_valid_hostname(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_DNS_NAME_BYTES {
        return false;
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

/// Hardware chassis classification for `hostnamed`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChassisKind {
    /// Desktop workstation.
    Desktop,
    /// Portable laptop.
    Laptop,
    /// Rack or tower server.
    Server,
    /// Virtual machine guest.
    Vm,
    /// Container instance.
    Container,
}

/// Pure `hostnamed` metadata state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostnameState {
    /// Configured static hostname.
    pub static_name: String,
    /// Active transient hostname.
    pub transient_name: String,
    /// Human-readable display hostname.
    pub pretty_name: String,
    /// Hardware chassis type.
    pub chassis: ChassisKind,
}

impl HostnameState {
    /// Construct validated hostname metadata.
    pub fn new(
        static_name: &str,
        pretty_name: &str,
        chassis: ChassisKind,
    ) -> Result<Self, SysDaemonError> {
        if !is_valid_hostname(static_name) {
            return Err(SysDaemonError::InvalidHostname);
        }
        Ok(Self {
            static_name: static_name.to_string(),
            transient_name: static_name.to_string(),
            pretty_name: pretty_name
                .chars()
                .filter(|&c| (c as u32) >= 0x20 && (c as u32) != 0x7f)
                .take(64)
                .collect(),
            chassis,
        })
    }
}

/// Validate an IANA timezone string (e.g. `"UTC"`, `"America/Denver"`).
#[must_use]
pub fn is_valid_timezone(tz: &str) -> bool {
    if tz.is_empty() || tz.len() > 64 || tz.starts_with('/') || tz.ends_with('/') {
        return false;
    }
    for seg in tz.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'+')
        {
            return false;
        }
    }
    true
}

/// Pure `timedated` policy state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimedateState {
    /// Active IANA timezone.
    pub timezone: String,
    /// Whether NTP synchronization is enabled.
    pub ntp_enabled: bool,
    /// Whether RTC stores local time (false = UTC recommended).
    pub rtc_local: bool,
}

impl TimedateState {
    /// Create a validated `timedated` state.
    pub fn new(timezone: &str, ntp_enabled: bool, rtc_local: bool) -> Result<Self, SysDaemonError> {
        if !is_valid_timezone(timezone) {
            return Err(SysDaemonError::InvalidTimezone);
        }
        Ok(Self {
            timezone: timezone.to_string(),
            ntp_enabled,
            rtc_local,
        })
    }
}

/// Match a split-DNS routing domain (`suffix` matches exact or subdomain).
#[must_use]
pub fn matches_domain_suffix(name: &str, suffix: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let s = suffix.to_ascii_lowercase();
    if n == s {
        return true;
    }
    n.len() > s.len() && n.ends_with(&s) && n.as_bytes()[n.len() - s.len() - 1] == b'.'
}

/// One cached DNS answer entry with monotonic expiration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsCacheEntry {
    /// Resolved IP or target text.
    pub value: String,
    /// Monotonic expiry timestamp in milliseconds.
    pub expires_at_ms: u64,
}

/// Bounded DNS cache for `resolved` core logic with checked TTL expiry.
#[derive(Clone, Debug, Default)]
pub struct DnsCache {
    entries: BTreeMap<String, DnsCacheEntry>,
}

impl DnsCache {
    /// Create an empty DNS cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a record with TTL in milliseconds (bounded by [`MAX_DNS_CACHE_ENTRIES`]).
    pub fn insert(
        &mut self,
        name: &str,
        value: &str,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<(), SysDaemonError> {
        if !is_valid_hostname(name) {
            return Err(SysDaemonError::InvalidDnsName);
        }
        let key = name.to_ascii_lowercase();
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_DNS_CACHE_ENTRIES {
            self.evict_expired(now_ms);
            if self.entries.len() >= MAX_DNS_CACHE_ENTRIES {
                return Err(SysDaemonError::LimitExceeded("dns cache entries"));
            }
        }
        self.entries.insert(
            key,
            DnsCacheEntry {
                value: value.to_string(),
                expires_at_ms: now_ms.saturating_add(ttl_ms),
            },
        );
        Ok(())
    }

    /// Look up a live (unexpired) DNS record at `now_ms`.
    #[must_use]
    pub fn get(&self, name: &str, now_ms: u64) -> Option<&str> {
        let key = name.to_ascii_lowercase();
        let entry = self.entries.get(&key)?;
        if now_ms < entry.expires_at_ms {
            Some(entry.value.as_str())
        } else {
            None
        }
    }

    /// Remove all entries expired at or before `now_ms`.
    pub fn evict_expired(&mut self, now_ms: u64) {
        self.entries.retain(|_, v| now_ms < v.expires_at_ms);
    }

    /// Current entry count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
