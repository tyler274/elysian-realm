//! Runtime execution, Unix IPC, and bounded DNS stub responder backends.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::io::{BufRead, BufReader, Read};
use std::net::{Ipv4Addr, Ipv6Addr, UdpSocket};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, PermissionsExt, symlink as unix_symlink};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::{
    ChassisKind, DnsCache, HostnameState, MAX_DNS_NAME_BYTES, MAX_SYSUSERS_ENTRIES, SYS_ID_MAX,
    SYS_ID_MIN, SysDaemonError, TimedateState, TmpfileKind, TmpfileRule, is_safe_abs_path,
    is_valid_account_name, is_valid_hostname, is_valid_timezone,
};

/// Maximum accepted byte length of a single line-oriented Unix IPC request.
pub const MAX_IPC_LINE_BYTES: usize = 4_096;

/// Maximum classic RFC-1035 UDP DNS packet size in bytes.
pub const MAX_DNS_PACKET_BYTES: usize = 512;

/// Maximum number of DNS labels accepted in one query name.
pub const MAX_DNS_LABELS: usize = 127;

/// DNS record type `A` (IPv4 address).
pub const DNS_TYPE_A: u16 = 1;

/// DNS record type `AAAA` (IPv6 address).
pub const DNS_TYPE_AAAA: u16 = 28;

/// DNS class `IN` (Internet).
pub const DNS_CLASS_IN: u16 = 1;

/// DNS `NOERROR` response code.
pub const DNS_RCODE_OK: u8 = 0;

/// DNS `FORMERR` response code.
pub const DNS_RCODE_FORMAT_ERROR: u8 = 1;

/// DNS `NXDOMAIN` response code.
pub const DNS_RCODE_NXDOMAIN: u8 = 3;

/// DNS `NOTIMP` response code.
pub const DNS_RCODE_NOT_IMPLEMENTED: u8 = 4;

/// Default TTL in seconds emitted on DNS cache-hit answers.
pub const DEFAULT_DNS_ANSWER_TTL_SECS: u32 = 60;

/// Safe maximum Unix socket path length fitting in `sockaddr_un.sun_path`.
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 107;

/// Default read/write timeout applied to IPC and DNS sockets.
pub const DEFAULT_SOCKET_TIMEOUT_SECS: u64 = 5;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Execution mode for `systemd-tmpfiles`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TmpfilesAction {
    /// Apply `d`, `D`, `f`, `w`, `L`, and `z` rules.
    Create,
    /// Clear contents of `D` directories.
    Clean,
    /// Remove targets declared by `r` and `D` rules.
    Remove,
}

/// Summary counts returned by [`execute_tmpfiles`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TmpfilesReport {
    /// Number of rules that created, updated, or relabeled filesystem entries.
    pub applied: usize,
    /// Number of entries removed during `clean` or `remove`.
    pub removed: usize,
    /// Number of rules skipped for the requested action.
    pub skipped: usize,
}

/// Parse an optional octal mode string (`"-"` yields `None`).
pub fn parse_octal_mode(mode: &str) -> Result<Option<u32>, SysDaemonError> {
    if mode == "-" {
        return Ok(None);
    }
    let parsed = u32::from_str_radix(mode, 8)
        .map_err(|_| SysDaemonError::SyntaxError("invalid octal tmpfiles mode"))?;
    if parsed > 0o0777 {
        return Err(SysDaemonError::SyntaxError(
            "tmpfiles mode must not include special bits",
        ));
    }
    Ok(Some(parsed))
}

fn join_rel_checked(root: &Path, abs_path: &str) -> Result<(PathBuf, Vec<String>), String> {
    if !is_safe_abs_path(abs_path) {
        return Err(format!("unsafe tmpfiles path: {abs_path}"));
    }
    let stripped = abs_path
        .strip_prefix('/')
        .ok_or_else(|| format!("path must be absolute: {abs_path}"))?;
    let mut segs = Vec::new();
    let mut full = root.to_path_buf();
    for comp in Path::new(stripped).components() {
        match comp {
            Component::Normal(s) => {
                let s_str = s
                    .to_str()
                    .ok_or_else(|| format!("non-UTF-8 path segment in {abs_path}"))?;
                full.push(s_str);
                segs.push(s_str.to_string());
            }
            _ => return Err(format!("unsafe path component in {abs_path}")),
        }
    }
    if segs.is_empty() {
        return Err(format!("empty relative path: {abs_path}"));
    }
    Ok((full, segs))
}

fn check_ancestors_no_symlink(root: &Path, segs: &[String]) -> Result<(), String> {
    if segs.len() <= 1 {
        return Ok(());
    }
    let mut cur = root.to_path_buf();
    for seg in &segs[..segs.len() - 1] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!("symlink ancestor rejected: {}", cur.display()));
                }
                if !meta.file_type().is_dir() {
                    return Err(format!(
                        "non-directory ancestor rejected: {}",
                        cur.display()
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(format!("stat ancestor {}: {err}", cur.display())),
        }
    }
    Ok(())
}

fn ensure_dirs_no_symlink(root: &Path, dir_segs: &[String]) -> Result<PathBuf, String> {
    let mut cur = root.to_path_buf();
    for seg in dir_segs {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!("symlink directory rejected: {}", cur.display()));
                }
                if !meta.file_type().is_dir() {
                    return Err(format!("non-directory path rejected: {}", cur.display()));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur).map_err(|e| format!("create_dir {}: {e}", cur.display()))?;
            }
            Err(err) => return Err(format!("stat {}: {err}", cur.display())),
        }
    }
    Ok(cur)
}

fn apply_mode_no_follow(path: &Path, mode: Option<u32>) -> Result<(), String> {
    let Some(bits) = mode else {
        return Ok(());
    };
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing chmod on symlink: {}", path.display()));
    }
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(bits))
            .map_err(|e| format!("chmod {}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = bits;
    }
    Ok(())
}

fn atomic_write_file(path: &Path, data: &[u8], mode: Option<u32>) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || meta.file_type().is_dir())
    {
        return Err(format!(
            "refusing atomic write over non-regular path: {}",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("missing parent directory for {}", path.display()))?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid file name for {}", path.display()))?;
    let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!(".{name}.tmp.{pid}.{seq}"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("open temp {}: {e}", tmp_path.display()))?;
    let write_res = (|| -> Result<(), String> {
        file.write_all(data)
            .map_err(|e| format!("write temp {}: {e}", tmp_path.display()))?;
        #[cfg(unix)]
        if let Some(bits) = mode {
            file.set_permissions(fs::Permissions::from_mode(bits))
                .map_err(|e| format!("chmod temp {}: {e}", tmp_path.display()))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        file.sync_all()
            .map_err(|e| format!("sync temp {}: {e}", tmp_path.display()))?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "rename {} -> {}: {err}",
            tmp_path.display(),
            path.display()
        ));
    }
    Ok(())
}

fn clear_dir_contents(dir: &Path) -> Result<usize, String> {
    let meta = fs::symlink_metadata(dir).map_err(|e| format!("stat {}: {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "refusing to clean non-directory: {}",
            dir.display()
        ));
    }
    let mut removed = 0usize;
    for entry in fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("read_dir entry {}: {e}", dir.display()))?;
        let p = entry.path();
        let em = fs::symlink_metadata(&p).map_err(|e| format!("stat {}: {e}", p.display()))?;
        if em.file_type().is_dir() {
            fs::remove_dir_all(&p).map_err(|e| format!("remove_dir_all {}: {e}", p.display()))?;
        } else {
            fs::remove_file(&p).map_err(|e| format!("remove_file {}: {e}", p.display()))?;
        }
        removed += 1;
    }
    Ok(removed)
}

fn remove_path_no_follow(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_dir() {
                fs::remove_dir_all(path)
                    .map_err(|e| format!("remove_dir_all {}: {e}", path.display()))?;
            } else {
                fs::remove_file(path)
                    .map_err(|e| format!("remove_file {}: {e}", path.display()))?;
            }
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("stat {}: {err}", path.display())),
    }
}

/// Execute validated `tmpfiles` rules strictly beneath `root`.
pub fn execute_tmpfiles(
    root: &Path,
    rules: &[TmpfileRule],
    action: TmpfilesAction,
) -> Result<TmpfilesReport, String> {
    if action == TmpfilesAction::Create && !root.exists() {
        fs::create_dir_all(root).map_err(|e| format!("create root {}: {e}", root.display()))?;
    }
    let mut report = TmpfilesReport::default();
    for rule in rules {
        let (target, segs) = join_rel_checked(root, &rule.path)?;
        let mode = parse_octal_mode(&rule.mode).map_err(|e| e.to_string())?;
        check_ancestors_no_symlink(root, &segs)?;
        match action {
            TmpfilesAction::Create => match rule.kind {
                TmpfileKind::Dir => {
                    ensure_dirs_no_symlink(root, &segs)?;
                    apply_mode_no_follow(&target, mode)?;
                    report.applied += 1;
                }
                TmpfileKind::CleanDir => {
                    ensure_dirs_no_symlink(root, &segs)?;
                    report.removed += clear_dir_contents(&target)?;
                    apply_mode_no_follow(&target, mode)?;
                    report.applied += 1;
                }
                TmpfileKind::File => {
                    if segs.len() > 1 {
                        ensure_dirs_no_symlink(root, &segs[..segs.len() - 1])?;
                    }
                    match fs::symlink_metadata(&target) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                                return Err(format!(
                                    "refusing to treat non-file as regular file: {}",
                                    target.display()
                                ));
                            }
                            apply_mode_no_follow(&target, mode)?;
                        }
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            let body = rule.argument.as_deref().unwrap_or("");
                            atomic_write_file(&target, body.as_bytes(), mode)?;
                        }
                        Err(err) => return Err(format!("stat {}: {err}", target.display())),
                    }
                    report.applied += 1;
                }
                TmpfileKind::Write => {
                    if segs.len() > 1 {
                        ensure_dirs_no_symlink(root, &segs[..segs.len() - 1])?;
                    }
                    let body = rule.argument.as_deref().unwrap_or("");
                    atomic_write_file(&target, body.as_bytes(), mode)?;
                    report.applied += 1;
                }
                TmpfileKind::Symlink => {
                    let link_target = rule
                        .argument
                        .as_deref()
                        .ok_or_else(|| format!("symlink rule missing target: {}", rule.path))?;
                    if !is_safe_abs_path(link_target) {
                        return Err(format!("unsafe symlink target: {link_target}"));
                    }
                    if segs.len() > 1 {
                        ensure_dirs_no_symlink(root, &segs[..segs.len() - 1])?;
                    }
                    if let Ok(meta) = fs::symlink_metadata(&target) {
                        if !meta.file_type().is_symlink() {
                            return Err(format!(
                                "refusing to replace non-symlink: {}",
                                target.display()
                            ));
                        }
                        fs::remove_file(&target)
                            .map_err(|e| format!("remove old symlink {}: {e}", target.display()))?;
                    }
                    #[cfg(unix)]
                    {
                        unix_symlink(link_target, &target).map_err(|e| {
                            format!("symlink {} -> {link_target}: {e}", target.display())
                        })?;
                        report.applied += 1;
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = link_target;
                        return Err("symlink creation requires Unix".to_string());
                    }
                }
                TmpfileKind::Relabel => {
                    apply_mode_no_follow(&target, mode)?;
                    report.applied += 1;
                }
                TmpfileKind::Remove => {
                    report.skipped += 1;
                }
            },
            TmpfilesAction::Clean => match rule.kind {
                TmpfileKind::CleanDir => {
                    if target.exists() {
                        report.removed += clear_dir_contents(&target)?;
                    } else {
                        report.skipped += 1;
                    }
                }
                _ => {
                    report.skipped += 1;
                }
            },
            TmpfilesAction::Remove => match rule.kind {
                TmpfileKind::Remove | TmpfileKind::CleanDir => {
                    if remove_path_no_follow(&target)? {
                        report.removed += 1;
                    } else {
                        report.skipped += 1;
                    }
                }
                _ => {
                    report.skipped += 1;
                }
            },
        }
    }
    Ok(report)
}

/// Declarative `sysusers.d` entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SysuserSpec {
    /// Create a system user (`u`).
    User {
        /// POSIX account name.
        name: String,
        /// Free-form GECOS description without `:` or control bytes.
        gecos: String,
        /// Home directory path.
        home: String,
    },
    /// Create a system group (`g`).
    Group {
        /// POSIX group name.
        name: String,
    },
    /// Add an existing or declared user to a group (`m`).
    Member {
        /// POSIX user name.
        user: String,
        /// POSIX group name.
        group: String,
    },
}

fn sanitize_gecos(raw: &str) -> Result<String, SysDaemonError> {
    if raw.contains(':') || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(SysDaemonError::SyntaxError(
            "sysusers gecos contains forbidden character",
        ));
    }
    Ok(raw.to_string())
}

/// Parse bounded `sysusers.d` declarations (`u`, `g`, `m`).
pub fn parse_sysusers(text: &str) -> Result<Vec<SysuserSpec>, SysDaemonError> {
    let mut specs = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if specs.len() >= MAX_SYSUSERS_ENTRIES {
            return Err(SysDaemonError::LimitExceeded("sysusers entries"));
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            return Err(SysDaemonError::SyntaxError(
                "sysusers line requires type and name",
            ));
        }
        match parts[0] {
            "u" => {
                if !is_valid_account_name(parts[1]) {
                    return Err(SysDaemonError::InvalidAccountName);
                }
                let gecos_raw = parts
                    .get(3)
                    .copied()
                    .filter(|s| *s != "-")
                    .unwrap_or(parts[1]);
                let gecos = sanitize_gecos(gecos_raw.trim_matches('"'))?;
                let home = parts
                    .get(4)
                    .copied()
                    .filter(|s| *s != "-")
                    .unwrap_or("/nonexistent");
                if home.contains(':') || !is_safe_abs_path(home) {
                    return Err(SysDaemonError::UnsafePath);
                }
                specs.push(SysuserSpec::User {
                    name: parts[1].to_string(),
                    gecos,
                    home: home.to_string(),
                });
            }
            "g" => {
                if !is_valid_account_name(parts[1]) {
                    return Err(SysDaemonError::InvalidAccountName);
                }
                specs.push(SysuserSpec::Group {
                    name: parts[1].to_string(),
                });
            }
            "m" => {
                if parts.len() < 3 {
                    return Err(SysDaemonError::SyntaxError(
                        "sysusers membership requires user and group",
                    ));
                }
                if !is_valid_account_name(parts[1]) || !is_valid_account_name(parts[2]) {
                    return Err(SysDaemonError::InvalidAccountName);
                }
                specs.push(SysuserSpec::Member {
                    user: parts[1].to_string(),
                    group: parts[2].to_string(),
                });
            }
            _ => return Err(SysDaemonError::SyntaxError("unsupported sysusers type")),
        }
    }
    Ok(specs)
}

/// Result summary returned by [`apply_sysusers`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SysusersReport {
    /// Allocated or existing `(username, uid)` entries.
    pub users: Vec<(String, u32)>,
    /// Allocated or existing `(groupname, gid)` entries.
    pub groups: Vec<(String, u32)>,
    /// Applied `(username, groupname)` memberships.
    pub members: Vec<(String, String)>,
    /// Whether filesystem writes were skipped.
    pub dry_run: bool,
}

fn read_existing_db_lines(path: &Path) -> Result<Vec<String>, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "refusing non-regular account database: {}",
                    path.display()
                ));
            }
            let text =
                fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
            Ok(text
                .lines()
                .filter(|l| !l.is_empty())
                .map(ToString::to_string)
                .collect())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(format!("stat {}: {err}", path.display())),
    }
}

fn alloc_next_sys_id(used: &mut BTreeSet<u32>, count: usize) -> Result<u32, SysDaemonError> {
    if count >= MAX_SYSUSERS_ENTRIES {
        return Err(SysDaemonError::LimitExceeded("sysusers entries"));
    }
    let id = (SYS_ID_MIN..=SYS_ID_MAX)
        .find(|candidate| !used.contains(candidate))
        .ok_or(SysDaemonError::IdRangeExhausted)?;
    used.insert(id);
    Ok(id)
}

/// Apply `sysusers` declarations to `<root>/etc/passwd` and `<root>/etc/group`.
pub fn apply_sysusers(
    root: &Path,
    specs: &[SysuserSpec],
    dry_run: bool,
) -> Result<SysusersReport, String> {
    let etc_dir = root.join("etc");
    if let Ok(meta) = fs::symlink_metadata(&etc_dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(format!("refusing unsafe etc dir: {}", etc_dir.display()));
    }
    let passwd_path = etc_dir.join("passwd");
    let group_path = etc_dir.join("group");

    let mut passwd_lines = read_existing_db_lines(&passwd_path)?;
    let mut group_lines = read_existing_db_lines(&group_path)?;

    let mut existing_users: BTreeMap<String, u32> = BTreeMap::new();
    let mut used_uids: BTreeSet<u32> = BTreeSet::new();
    for line in &passwd_lines {
        let mut fields = line.split(':');
        if let (Some(name), Some(_), Some(uid_s)) = (fields.next(), fields.next(), fields.next())
            && let Ok(uid) = uid_s.parse::<u32>()
        {
            used_uids.insert(uid);
            existing_users.insert(name.to_string(), uid);
        }
    }

    let mut existing_groups: BTreeMap<String, (usize, u32, BTreeSet<String>)> = BTreeMap::new();
    let mut used_gids: BTreeSet<u32> = BTreeSet::new();
    for (idx, line) in group_lines.iter().enumerate() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 4
            && let Ok(gid) = fields[2].parse::<u32>()
        {
            used_gids.insert(gid);
            let members: BTreeSet<String> = fields[3]
                .split(',')
                .filter(|m| !m.is_empty())
                .map(ToString::to_string)
                .collect();
            existing_groups.insert(fields[0].to_string(), (idx, gid, members));
        }
    }

    let mut report = SysusersReport {
        dry_run,
        ..SysusersReport::default()
    };

    for spec in specs {
        match spec {
            SysuserSpec::User { name, gecos, home } => {
                if !is_valid_account_name(name) {
                    return Err(SysDaemonError::InvalidAccountName.to_string());
                }
                let uid = match existing_users.get(name).copied() {
                    Some(u) => u,
                    None => {
                        let u = alloc_next_sys_id(&mut used_uids, existing_users.len())
                            .map_err(|e| e.to_string())?;
                        let gid = match existing_groups.get(name) {
                            Some((_, g, _)) => *g,
                            None => {
                                let g = alloc_next_sys_id(&mut used_gids, existing_groups.len())
                                    .map_err(|e| e.to_string())?;
                                let idx = group_lines.len();
                                group_lines.push(format!("{name}:x:{g}:"));
                                existing_groups.insert(name.clone(), (idx, g, BTreeSet::new()));
                                report.groups.push((name.clone(), g));
                                g
                            }
                        };
                        passwd_lines
                            .push(format!("{name}:x:{u}:{gid}:{gecos}:{home}:/sbin/nologin"));
                        existing_users.insert(name.clone(), u);
                        u
                    }
                };
                report.users.push((name.clone(), uid));
            }
            SysuserSpec::Group { name } => {
                if !is_valid_account_name(name) {
                    return Err(SysDaemonError::InvalidAccountName.to_string());
                }
                let gid = match existing_groups.get(name) {
                    Some((_, g, _)) => *g,
                    None => {
                        let g = alloc_next_sys_id(&mut used_gids, existing_groups.len())
                            .map_err(|e| e.to_string())?;
                        let idx = group_lines.len();
                        group_lines.push(format!("{name}:x:{g}:"));
                        existing_groups.insert(name.clone(), (idx, g, BTreeSet::new()));
                        g
                    }
                };
                report.groups.push((name.clone(), gid));
            }
            SysuserSpec::Member { user, group } => {
                if !is_valid_account_name(user) || !is_valid_account_name(group) {
                    return Err(SysDaemonError::InvalidAccountName.to_string());
                }
                if !existing_users.contains_key(user) {
                    let u = alloc_next_sys_id(&mut used_uids, existing_users.len())
                        .map_err(|e| e.to_string())?;
                    let gid = match existing_groups.get(user) {
                        Some((_, g, _)) => *g,
                        None => {
                            let g = alloc_next_sys_id(&mut used_gids, existing_groups.len())
                                .map_err(|e| e.to_string())?;
                            let idx = group_lines.len();
                            group_lines.push(format!("{user}:x:{g}:"));
                            existing_groups.insert(user.clone(), (idx, g, BTreeSet::new()));
                            g
                        }
                    };
                    passwd_lines.push(format!(
                        "{user}:x:{u}:{gid}:{user}:/nonexistent:/sbin/nologin"
                    ));
                    existing_users.insert(user.clone(), u);
                }
                if !existing_groups.contains_key(group) {
                    let g = alloc_next_sys_id(&mut used_gids, existing_groups.len())
                        .map_err(|e| e.to_string())?;
                    let idx = group_lines.len();
                    group_lines.push(format!("{group}:x:{g}:"));
                    existing_groups.insert(group.clone(), (idx, g, BTreeSet::new()));
                }
                let entry = existing_groups
                    .get_mut(group)
                    .ok_or_else(|| "missing group entry after insert".to_string())?;
                entry.2.insert(user.clone());
                let csv: Vec<&str> = entry.2.iter().map(String::as_str).collect();
                group_lines[entry.0] = format!("{group}:x:{}:{}", entry.1, csv.join(","));
                report.members.push((user.clone(), group.clone()));
            }
        }
    }

    if !dry_run {
        if !etc_dir.exists() {
            fs::create_dir_all(&etc_dir)
                .map_err(|e| format!("create {}: {e}", etc_dir.display()))?;
        }
        let mut passwd_out = passwd_lines.join("\n");
        if !passwd_out.is_empty() {
            passwd_out.push('\n');
        }
        let mut group_out = group_lines.join("\n");
        if !group_out.is_empty() {
            group_out.push('\n');
        }
        atomic_write_file(&passwd_path, passwd_out.as_bytes(), Some(0o644))?;
        atomic_write_file(&group_path, group_out.as_bytes(), Some(0o644))?;
    }
    Ok(report)
}

fn chassis_label(chassis: ChassisKind) -> &'static str {
    match chassis {
        ChassisKind::Desktop => "desktop",
        ChassisKind::Laptop => "laptop",
        ChassisKind::Server => "server",
        ChassisKind::Vm => "vm",
        ChassisKind::Container => "container",
    }
}

/// Handle one line-oriented IPC command for `elysian-hostnamed`.
pub fn handle_hostnamed_command(state: &mut HostnameState, line: &str) -> String {
    let trimmed = line.trim();
    if trimmed == "PING" {
        return "PONG".to_string();
    }
    if trimmed == "GET" || trimmed == "STATUS" {
        return format!(
            "OK static={} transient={} pretty={} chassis={}",
            state.static_name,
            state.transient_name,
            state.pretty_name,
            chassis_label(state.chassis)
        );
    }
    if let Some(name) = trimmed.strip_prefix("SET-STATIC ") {
        let name = name.trim();
        if !is_valid_hostname(name) {
            return "ERR invalid hostname".to_string();
        }
        state.static_name = name.to_string();
        return "OK".to_string();
    }
    if let Some(name) = trimmed.strip_prefix("SET-TRANSIENT ") {
        let name = name.trim();
        if !is_valid_hostname(name) {
            return "ERR invalid hostname".to_string();
        }
        state.transient_name = name.to_string();
        return "OK".to_string();
    }
    if let Some(pretty) = trimmed.strip_prefix("SET-PRETTY ") {
        state.pretty_name = pretty
            .trim()
            .chars()
            .filter(|&c| (c as u32) >= 0x20 && (c as u32) != 0x7f)
            .take(64)
            .collect();
        return "OK".to_string();
    }
    "ERR unknown command".to_string()
}

fn parse_bool_token(s: &str) -> Option<bool> {
    match s {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

/// Handle one line-oriented IPC command for `elysian-timedated`.
pub fn handle_timedated_command(state: &mut TimedateState, line: &str) -> String {
    let trimmed = line.trim();
    if trimmed == "PING" {
        return "PONG".to_string();
    }
    if trimmed == "GET" || trimmed == "STATUS" {
        return format!(
            "OK timezone={} ntp={} rtc_local={}",
            state.timezone, state.ntp_enabled, state.rtc_local
        );
    }
    if let Some(tz) = trimmed.strip_prefix("SET-TIMEZONE ") {
        let tz = tz.trim();
        if !is_valid_timezone(tz) {
            return "ERR invalid timezone".to_string();
        }
        state.timezone = tz.to_string();
        return "OK".to_string();
    }
    if let Some(val) = trimmed.strip_prefix("SET-NTP ") {
        return match parse_bool_token(val.trim()) {
            Some(b) => {
                state.ntp_enabled = b;
                "OK".to_string()
            }
            None => "ERR invalid boolean".to_string(),
        };
    }
    if let Some(val) = trimmed.strip_prefix("SET-LOCAL-RTC ") {
        return match parse_bool_token(val.trim()) {
            Some(b) => {
                state.rtc_local = b;
                "OK".to_string()
            }
            None => "ERR invalid boolean".to_string(),
        };
    }
    "ERR unknown command".to_string()
}

/// Handle one line-oriented control IPC command for `elysian-resolved`.
pub fn handle_resolved_ipc_command(cache: &mut DnsCache, line: &str, now_ms: u64) -> String {
    let trimmed = line.trim();
    if trimmed == "PING" {
        return "PONG".to_string();
    }
    if trimmed == "EVICT" {
        cache.evict_expired(now_ms);
        return format!("OK entries={}", cache.len());
    }
    if trimmed == "STATS" {
        return format!("OK entries={}", cache.len());
    }
    if let Some(name) = trimmed.strip_prefix("QUERY ") {
        let name = name.trim();
        if !is_valid_hostname(name) {
            return "ERR invalid dns name".to_string();
        }
        return match cache.get(name, now_ms) {
            Some(val) => format!("OK {val}"),
            None => "ERR nxdomain".to_string(),
        };
    }
    if let Some(rest) = trimmed.strip_prefix("INSERT ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 3 {
            return "ERR syntax".to_string();
        }
        let Ok(ttl_ms) = parts[2].parse::<u64>() else {
            return "ERR invalid ttl".to_string();
        };
        return match cache.insert(parts[0], parts[1], now_ms, ttl_ms) {
            Ok(()) => "OK".to_string(),
            Err(e) => format!("ERR {e}"),
        };
    }
    "ERR unknown command".to_string()
}

/// Validate a Unix domain socket path for length and symlink safety.
pub fn validate_unix_socket_path(path: &Path) -> Result<(), String> {
    let len = path.as_os_str().len();
    if len == 0 || len > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(format!("invalid unix socket path length: {len}"));
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("symlink socket path rejected: {}", path.display()));
        }
        #[cfg(unix)]
        if !meta.file_type().is_socket() {
            return Err(format!(
                "non-socket file exists at socket path: {}",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Bind a Unix stream listener after validating path length and symlink safety.
#[cfg(unix)]
pub fn bind_safe_unix_listener(path: &Path) -> Result<UnixListener, String> {
    validate_unix_socket_path(path)?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_socket()
    {
        fs::remove_file(path)
            .map_err(|e| format!("remove stale socket {}: {e}", path.display()))?;
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        if let Ok(pm) = fs::symlink_metadata(parent) {
            if pm.file_type().is_symlink() || !pm.file_type().is_dir() {
                return Err(format!(
                    "unsafe socket parent directory: {}",
                    parent.display()
                ));
            }
        } else {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create socket parent {}: {e}", parent.display()))?;
        }
    }
    UnixListener::bind(path).map_err(|e| format!("bind {}: {e}", path.display()))
}

#[cfg(unix)]
fn handle_ipc_stream<F>(stream: UnixStream, mut handler: F)
where
    F: FnMut(&str) -> String,
{
    let timeout = Some(Duration::from_secs(DEFAULT_SOCKET_TIMEOUT_SECS));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    let mut writer = match stream.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let max_read = (MAX_IPC_LINE_BYTES + 1) as u64;
    let Ok(n) = (&mut reader).take(max_read).read_line(&mut line) else {
        return;
    };
    if n == 0 {
        return;
    }
    let reply = if line.len() > MAX_IPC_LINE_BYTES {
        "ERR line too long".to_string()
    } else {
        handler(&line)
    };
    let _ = writer.write_all(reply.as_bytes());
    let _ = writer.write_all(b"\n");
    let _ = writer.flush();
}

/// Serve `elysian-hostnamed` IPC requests on an already-bound listener.
#[cfg(unix)]
pub fn serve_hostnamed_listener(
    listener: &UnixListener,
    state: &mut HostnameState,
    max_requests: Option<usize>,
) -> Result<usize, String> {
    let mut handled = 0usize;
    for conn in listener.incoming() {
        let stream = conn.map_err(|e| format!("accept hostnamed: {e}"))?;
        handle_ipc_stream(stream, |line| handle_hostnamed_command(state, line));
        handled += 1;
        if max_requests.is_some_and(|limit| handled >= limit) {
            break;
        }
    }
    Ok(handled)
}

/// Serve `elysian-timedated` IPC requests on an already-bound listener.
#[cfg(unix)]
pub fn serve_timedated_listener(
    listener: &UnixListener,
    state: &mut TimedateState,
    max_requests: Option<usize>,
) -> Result<usize, String> {
    let mut handled = 0usize;
    for conn in listener.incoming() {
        let stream = conn.map_err(|e| format!("accept timedated: {e}"))?;
        handle_ipc_stream(stream, |line| handle_timedated_command(state, line));
        handled += 1;
        if max_requests.is_some_and(|limit| handled >= limit) {
            break;
        }
    }
    Ok(handled)
}

/// Serve `elysian-resolved` control IPC requests on an already-bound listener.
#[cfg(unix)]
pub fn serve_resolved_unix(
    listener: &UnixListener,
    cache: &mut DnsCache,
    max_requests: Option<usize>,
) -> Result<usize, String> {
    let start = Instant::now();
    let mut handled = 0usize;
    for conn in listener.incoming() {
        let stream = conn.map_err(|e| format!("accept resolved ipc: {e}"))?;
        let now_ms = start.elapsed().as_millis() as u64;
        handle_ipc_stream(stream, |line| {
            handle_resolved_ipc_command(cache, line, now_ms)
        });
        handled += 1;
        if max_requests.is_some_and(|limit| handled >= limit) {
            break;
        }
    }
    Ok(handled)
}

/// Parsed single-question RFC-1035 DNS query.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsQuery {
    /// Transaction identifier echoed in the response.
    pub id: u16,
    /// Recursion Desired flag from the request header.
    pub rd: bool,
    /// Validated ASCII domain name.
    pub qname: String,
    /// DNS query type (`A = 1`, `AAAA = 28`, ...).
    pub qtype: u16,
    /// DNS query class (`IN = 1`).
    pub qclass: u16,
    /// Byte offset immediately after the question section.
    pub question_end: usize,
}

/// Parse and strictly validate a single-question RFC-1035 DNS query packet.
pub fn parse_dns_query(packet: &[u8]) -> Result<DnsQuery, SysDaemonError> {
    if packet.len() < 12 || packet.len() > MAX_DNS_PACKET_BYTES {
        return Err(SysDaemonError::InvalidDnsName);
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let is_response = (flags & 0x8000) != 0;
    let rd = (flags & 0x0100) != 0;
    if is_response || qdcount != 1 {
        return Err(SysDaemonError::SyntaxError("expected single DNS query"));
    }

    let mut pos = 12usize;
    let mut labels: Vec<&str> = Vec::new();
    loop {
        let &len_byte = packet.get(pos).ok_or(SysDaemonError::InvalidDnsName)?;
        pos += 1;
        if len_byte == 0 {
            break;
        }
        if len_byte >= 0xC0 || len_byte > 63 {
            return Err(SysDaemonError::InvalidDnsName);
        }
        if labels.len() >= MAX_DNS_LABELS {
            return Err(SysDaemonError::LimitExceeded("dns labels"));
        }
        let end = pos
            .checked_add(len_byte as usize)
            .ok_or(SysDaemonError::InvalidDnsName)?;
        let raw = packet.get(pos..end).ok_or(SysDaemonError::InvalidDnsName)?;
        let label = std::str::from_utf8(raw).map_err(|_| SysDaemonError::InvalidDnsName)?;
        labels.push(label);
        pos = end;
    }

    let qname = labels.join(".");
    if qname.is_empty() || qname.len() > MAX_DNS_NAME_BYTES || !is_valid_hostname(&qname) {
        return Err(SysDaemonError::InvalidDnsName);
    }
    let tail = packet
        .get(pos..pos.checked_add(4).ok_or(SysDaemonError::InvalidDnsName)?)
        .ok_or(SysDaemonError::InvalidDnsName)?;
    let qtype = u16::from_be_bytes([tail[0], tail[1]]);
    let qclass = u16::from_be_bytes([tail[2], tail[3]]);
    Ok(DnsQuery {
        id,
        rd,
        qname,
        qtype,
        qclass,
        question_end: pos + 4,
    })
}

fn header_bytes(id: u16, rd: bool, rcode: u8, qdcount: u16, ancount: u16) -> [u8; 12] {
    let mut flags: u16 = 0x8000 | 0x0080 | u16::from(rcode & 0x0F);
    if rd {
        flags |= 0x0100;
    }
    let mut hdr = [0u8; 12];
    hdr[0..2].copy_from_slice(&id.to_be_bytes());
    hdr[2..4].copy_from_slice(&flags.to_be_bytes());
    hdr[4..6].copy_from_slice(&qdcount.to_be_bytes());
    hdr[6..8].copy_from_slice(&ancount.to_be_bytes());
    hdr
}

/// Build an RFC-1035 DNS wire response backed by [`DnsCache`].
#[must_use]
pub fn build_dns_response(packet: &[u8], cache: &DnsCache, now_ms: u64) -> Vec<u8> {
    let query = match parse_dns_query(packet) {
        Ok(q) => q,
        Err(_) => {
            let id = if packet.len() >= 2 {
                u16::from_be_bytes([packet[0], packet[1]])
            } else {
                0
            };
            return header_bytes(id, false, DNS_RCODE_FORMAT_ERROR, 0, 0).to_vec();
        }
    };
    let question = &packet[12..query.question_end];
    if query.qclass != DNS_CLASS_IN || (query.qtype != DNS_TYPE_A && query.qtype != DNS_TYPE_AAAA) {
        let mut out = Vec::with_capacity(12 + question.len());
        out.extend_from_slice(&header_bytes(
            query.id,
            query.rd,
            DNS_RCODE_NOT_IMPLEMENTED,
            1,
            0,
        ));
        out.extend_from_slice(question);
        return out;
    }
    let Some(val) = cache.get(&query.qname, now_ms) else {
        let mut out = Vec::with_capacity(12 + question.len());
        out.extend_from_slice(&header_bytes(query.id, query.rd, DNS_RCODE_NXDOMAIN, 1, 0));
        out.extend_from_slice(question);
        return out;
    };

    let rdata: Option<Vec<u8>> = match query.qtype {
        DNS_TYPE_A => val.parse::<Ipv4Addr>().ok().map(|ip| ip.octets().to_vec()),
        DNS_TYPE_AAAA => val.parse::<Ipv6Addr>().ok().map(|ip| ip.octets().to_vec()),
        _ => None,
    };

    match rdata {
        Some(bytes) => {
            let mut out = Vec::with_capacity(12 + question.len() + 12 + bytes.len());
            out.extend_from_slice(&header_bytes(query.id, query.rd, DNS_RCODE_OK, 1, 1));
            out.extend_from_slice(question);
            out.extend_from_slice(&[0xC0, 0x0C]);
            out.extend_from_slice(&query.qtype.to_be_bytes());
            out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
            out.extend_from_slice(&DEFAULT_DNS_ANSWER_TTL_SECS.to_be_bytes());
            out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            out.extend_from_slice(&bytes);
            out
        }
        None => {
            let mut out = Vec::with_capacity(12 + question.len());
            out.extend_from_slice(&header_bytes(query.id, query.rd, DNS_RCODE_OK, 1, 0));
            out.extend_from_slice(question);
            out
        }
    }
}

/// Serve bounded RFC-1035 UDP DNS queries on an already-bound socket.
pub fn serve_resolved_udp(
    socket: &UdpSocket,
    cache: &mut DnsCache,
    max_requests: Option<usize>,
) -> Result<usize, String> {
    let timeout = Some(Duration::from_secs(DEFAULT_SOCKET_TIMEOUT_SECS));
    let _ = socket.set_read_timeout(timeout);
    let _ = socket.set_write_timeout(timeout);
    let start = Instant::now();
    let mut buf = [0u8; MAX_DNS_PACKET_BYTES];
    let mut handled = 0usize;
    loop {
        let (n, peer) = socket
            .recv_from(&mut buf)
            .map_err(|e| format!("recv dns udp: {e}"))?;
        let now_ms = start.elapsed().as_millis() as u64;
        let resp = build_dns_response(&buf[..n], cache, now_ms);
        let _ = socket.send_to(&resp, peer);
        handled += 1;
        if max_requests.is_some_and(|limit| handled >= limit) {
            break;
        }
    }
    Ok(handled)
}
