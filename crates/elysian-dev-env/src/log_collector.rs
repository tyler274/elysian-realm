//! Rotating L1 serial console log collector and reader CLI (`M45.8`, `DAB-1889`).
//!
//! Pure-safe (`#![forbid(unsafe_code)]`), zero-`libc` implementation covering:
//! - Path validation for log directories (`/agents/...`), Unix sockets
//!   (`/run/elysian-subhost/...`), and boot filenames.
//! - ANSI CSI/OSC/DCS escape stripping and `\r` sanitization.
//! - Consecutive repeated-line suppression ignoring leading kernel timestamps.
//! - Hard per-boot byte cap (draining socket without stalling QEMU).
//! - Retention pruning across `max_boots` and `max_total_bytes`.
//! - Boot milestone tracking into `boot-<id>.meta.json` and `latest.meta.json`.
//! - `sd_notify` `READY=1\n` via `std::os::unix::net::UnixDatagram`.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt, symlink};
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::policy::{
    PolicyError, contains_legacy_prefix, has_no_control_bytes, has_unsafe_path_tokens,
};

/// Default per-boot log byte cap (16 MiB).
pub const M45_LOG_DEFAULT_MAX_BOOT_BYTES: u64 = 16 * 1024 * 1024;
/// Default aggregate retention byte cap across all retained boots (256 MiB).
pub const M45_LOG_DEFAULT_MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
/// Default maximum number of retained boot logs.
pub const M45_LOG_DEFAULT_MAX_BOOTS: usize = 20;
/// Default number of identical consecutive lines emitted verbatim before suppression.
pub const M45_LOG_DEFAULT_REPEAT_BURST: u64 = 5;
/// Default interval between repeat suppression summary lines (seconds).
pub const M45_LOG_DEFAULT_REPEAT_SUMMARY_SECS: u64 = 10;
/// Maximum single line buffer size before forced flush to bound memory usage.
pub const M45_LOG_MAX_LINE_BYTES: usize = 8192;
/// Required directory prefix for persistent L1 boot logs.
pub const M45_LOG_DIR_PREFIX: &str = "/agents/";
/// Required directory prefix for the collector Unix stream socket.
pub const M45_LOG_SOCKET_PREFIX: &str = "/run/elysian-subhost/";
/// Default persistent L1 boot log directory.
pub const DEFAULT_LOG_DIR: &str = "/agents/elysian/vms/logs";
/// Default serial Unix stream socket path.
pub const DEFAULT_LOG_SOCKET: &str = "/run/elysian-subhost/serial.sock";

/// Configuration for the rotating serial log collector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorConfig {
    /// Unix stream socket path bound by the collector.
    pub socket_path: String,
    /// Persistent directory holding rotated boot logs and metadata JSON files.
    pub log_dir: String,
    /// Maximum bytes written to any single boot log file before draining only.
    pub max_boot_bytes: u64,
    /// Maximum aggregate bytes retained across all boot logs.
    pub max_total_bytes: u64,
    /// Maximum number of boot log files retained.
    pub max_boots: usize,
    /// Number of consecutive identical lines emitted verbatim before suppression.
    pub repeat_burst: u64,
    /// Seconds between periodic repeat suppression summaries.
    pub repeat_summary_secs: u64,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self {
            socket_path: String::from(DEFAULT_LOG_SOCKET),
            log_dir: String::from(DEFAULT_LOG_DIR),
            max_boot_bytes: M45_LOG_DEFAULT_MAX_BOOT_BYTES,
            max_total_bytes: M45_LOG_DEFAULT_MAX_TOTAL_BYTES,
            max_boots: M45_LOG_DEFAULT_MAX_BOOTS,
            repeat_burst: M45_LOG_DEFAULT_REPEAT_BURST,
            repeat_summary_secs: M45_LOG_DEFAULT_REPEAT_SUMMARY_SECS,
        }
    }
}

/// Validates a persistent L1 boot log directory (must live strictly under `/agents/`).
pub fn validate_log_dir(path: &str) -> Result<(), PolicyError> {
    if !path.starts_with(M45_LOG_DIR_PREFIX)
        || path.len() <= M45_LOG_DIR_PREFIX.len()
        || has_unsafe_path_tokens(path)
        || path.contains("//")
        || path.contains("/./")
        || path.ends_with("/.")
    {
        return Err(PolicyError::DeniedHostPath);
    }
    if path.split('/').any(|s| s.eq_ignore_ascii_case("rpool")) {
        return Err(PolicyError::DeniedDataset);
    }
    if contains_legacy_prefix(path) {
        return Err(PolicyError::ForbiddenLegacyName);
    }
    Ok(())
}

/// Validates the serial log collector Unix socket path (strictly under `/run/elysian-subhost/`).
pub fn validate_log_socket_path(path: &str) -> Result<(), PolicyError> {
    if !path.starts_with(M45_LOG_SOCKET_PREFIX)
        || path.len() <= M45_LOG_SOCKET_PREFIX.len()
        || path.ends_with('/')
        || has_unsafe_path_tokens(path)
        || path.contains("//")
        || path.contains("/./")
        || path.ends_with("/.")
        || path.contains(' ')
        || path.contains('\t')
    {
        return Err(PolicyError::InvalidAgentSocket);
    }
    if contains_legacy_prefix(path) {
        return Err(PolicyError::ForbiddenLegacyName);
    }
    Ok(())
}

/// Validates a boot log filename (`boot-<id>.log`) against path traversal.
pub fn validate_boot_filename(name: &str) -> bool {
    if name.len() < 10
        || name.len() > 64
        || !name.starts_with("boot-")
        || !name.ends_with(".log")
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !has_no_control_bytes(name.as_bytes())
    {
        return false;
    }
    let inner = &name[5..name.len() - 4];
    !inner.is_empty()
        && inner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validates collector numeric bounds against zero/overflow values.
pub const fn validate_collector_bounds(
    max_boot_bytes: u64,
    max_total_bytes: u64,
    max_boots: usize,
    repeat_burst: u64,
    repeat_summary_secs: u64,
) -> bool {
    max_boot_bytes >= 1024
        && max_total_bytes >= max_boot_bytes
        && max_boots >= 1
        && max_boots <= 1024
        && repeat_burst >= 1
        && repeat_burst <= 1000
        && repeat_summary_secs >= 1
        && repeat_summary_secs <= 3600
}

/// Pure retention check: returns `true` when the oldest boot must be pruned.
pub const fn should_prune_boots(
    count: usize,
    total_bytes: u64,
    max_boots: usize,
    max_total_bytes: u64,
) -> bool {
    count > max_boots || (count > 1 && total_bytes > max_total_bytes)
}

/// Decision returned by [`BootCapTracker::record_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapDecision {
    /// Line fits inside the boot byte budget and should be written.
    Write,
    /// First overflow: emit the truncation marker once, then enter drain mode.
    EmitMarkerOnce,
    /// Already capped: continue draining socket without writing more bytes.
    DrainOnly,
}

/// Enforces a hard per-boot byte cap without stalling the QEMU serial stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootCapTracker {
    /// Bytes written so far for the current boot.
    pub bytes_written: u64,
    /// Configured per-boot byte limit.
    pub max_boot_bytes: u64,
    /// Whether the truncation marker has already been emitted.
    pub capped: bool,
}

impl BootCapTracker {
    /// Creates a new tracker for a fresh boot log.
    pub const fn new(max_boot_bytes: u64) -> Self {
        Self {
            bytes_written: 0,
            max_boot_bytes,
            capped: false,
        }
    }

    /// Evaluates whether `incoming_len` bytes may be appended to the boot log.
    pub fn record_bytes(&mut self, incoming_len: u64) -> CapDecision {
        if self.capped {
            return CapDecision::DrainOnly;
        }
        match self.bytes_written.checked_add(incoming_len) {
            Some(next) if next <= self.max_boot_bytes => {
                self.bytes_written = next;
                CapDecision::Write
            }
            _ => {
                self.capped = true;
                CapDecision::EmitMarkerOnce
            }
        }
    }
}

/// Strips ANSI CSI/OSC/DCS escape sequences and `\r` / unsafe control bytes.
pub fn strip_ansi_and_cr(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == 0x1b {
            i += 1;
            if i >= bytes.len() {
                break;
            }
            match bytes[i] {
                b'[' => {
                    // CSI: ESC [ params intermediates final (0x40..=0x7e)
                    i += 1;
                    while i < bytes.len() {
                        let c = bytes[i];
                        i += 1;
                        if (0x40..=0x7e).contains(&c) {
                            break;
                        }
                    }
                }
                b']' | b'P' | b'^' | b'_' | b'X' => {
                    // OSC/DCS/PM/APC/SOS: terminated by BEL (0x07) or ST (ESC \)
                    i += 1;
                    while i < bytes.len() {
                        let c = bytes[i];
                        if c == 0x07 {
                            i += 1;
                            break;
                        }
                        if c == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                _ => {
                    // Two-byte escape sequence
                    i += 1;
                }
            }
            continue;
        }
        if b == b'\r' {
            i += 1;
            continue;
        }
        if b == b'\t' || (0x20..0x7f).contains(&b) {
            out.push(b as char);
            i += 1;
            continue;
        }
        if b >= 0x80 {
            if let Ok(rest) = core::str::from_utf8(&bytes[i..])
                && let Some(ch) = rest.chars().next()
            {
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            i += 1;
            continue;
        }
        // Drop remaining ASCII control characters (< 0x20 or 0x7f).
        i += 1;
    }
    out
}

/// Strips a leading kernel monotonic timestamp prefix such as `[  14.321171] `
/// when comparing consecutive lines for repeat suppression.
pub fn canonical_line_for_dedup(line: &str) -> &str {
    let bytes = line.as_bytes();
    if bytes.first() != Some(&b'[') {
        return line;
    }
    let mut i = 1;
    while i < bytes.len() && bytes[i] == b' ' {
        i += 1;
    }
    let digits_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == digits_start {
        return line;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == frac_start {
            return line;
        }
    }
    if i < bytes.len() && bytes[i] == b']' {
        i += 1;
        if i < bytes.len() && bytes[i] == b' ' {
            i += 1;
        }
        return &line[i..];
    }
    line
}

/// Tracks consecutive repeated lines and emits periodic suppression summaries.
#[derive(Debug, Clone)]
pub struct RepeatDeduplicator {
    burst_limit: u64,
    summary_interval: Duration,
    last_canonical: String,
    run_count: u64,
    suppressed_since_summary: u64,
    last_summary_at: Instant,
}

impl RepeatDeduplicator {
    /// Creates a new deduplicator with the given burst and summary interval.
    pub fn new(burst_limit: u64, summary_secs: u64) -> Self {
        Self {
            burst_limit: burst_limit.max(1),
            summary_interval: Duration::from_secs(summary_secs.max(1)),
            last_canonical: String::new(),
            run_count: 0,
            suppressed_since_summary: 0,
            last_summary_at: Instant::now(),
        }
    }

    /// Processes one sanitized line and returns lines to emit verbatim or as summaries.
    pub fn push(&mut self, line: &str, now: Instant) -> Vec<String> {
        let canon = canonical_line_for_dedup(line);
        let mut emitted = Vec::new();
        if self.run_count > 0 && canon == self.last_canonical {
            self.run_count = self.run_count.saturating_add(1);
            if self.run_count <= self.burst_limit {
                emitted.push(line.to_string());
            } else {
                self.suppressed_since_summary = self.suppressed_since_summary.saturating_add(1);
                if now.duration_since(self.last_summary_at) >= self.summary_interval {
                    emitted.push(self.format_summary());
                    self.suppressed_since_summary = 0;
                    self.last_summary_at = now;
                }
            }
            return emitted;
        }
        if self.suppressed_since_summary > 0 {
            emitted.push(self.format_summary());
            self.suppressed_since_summary = 0;
        }
        self.last_canonical.clear();
        self.last_canonical.push_str(canon);
        self.run_count = 1;
        self.last_summary_at = now;
        emitted.push(line.to_string());
        emitted
    }

    /// Flushes any pending suppression summary at EOF.
    pub fn finish(&mut self) -> Option<String> {
        if self.suppressed_since_summary > 0 {
            let msg = self.format_summary();
            self.suppressed_since_summary = 0;
            Some(msg)
        } else {
            None
        }
    }

    fn format_summary(&self) -> String {
        let preview = if self.last_canonical.len() > 160 {
            let mut end = 160;
            while end > 0 && !self.last_canonical.is_char_boundary(end) {
                end -= 1;
            }
            &self.last_canonical[..end]
        } else {
            &self.last_canonical
        };
        format!(
            "[elysian-logd] suppressed {} repeated lines matching: {}",
            self.suppressed_since_summary, preview
        )
    }
}

/// Boot lifecycle milestones observed from the L1 serial console stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BootMilestones {
    /// PhiLia093 bootloader handoff marker seen.
    pub philia093_handoff: bool,
    /// `elysia-uefi` loader banner seen.
    pub elysia_uefi: bool,
    /// `Elysia` kernel main entry seen.
    pub elysia_kmain: bool,
    /// SMP secondary CPUs online marker seen.
    pub smp_online: bool,
    /// Root filesystem mount marker seen.
    pub rootfs_mounted: bool,
    /// NixOS systemd PID 1 banner seen.
    pub systemd_pid1: bool,
    /// `sshd.service` start/ready marker seen.
    pub sshd_started: bool,
    /// Kernel panic, fatal abort, or systemd execution freeze seen.
    pub panic_or_abort: bool,
}

impl BootMilestones {
    /// Updates milestone flags from a sanitized serial log line.
    pub fn observe(&mut self, line: &str) {
        let lower = line.to_ascii_lowercase();
        if lower.contains("philia093")
            && (lower.contains("boot") || lower.contains("handoff") || lower.contains("launching"))
        {
            self.philia093_handoff = true;
        }
        if lower.contains("elysia-uefi") || lower.contains("elysia uefi") {
            self.elysia_uefi = true;
        }
        if lower.contains("elysia") && (lower.contains("kmain") || lower.contains("kernel entry")) {
            self.elysia_kmain = true;
        }
        if lower.contains("smp") && (lower.contains("online") || lower.contains("cpus")) {
            self.smp_online = true;
        }
        if (lower.contains("ext4") || lower.contains("zfs") || lower.contains("rootfs"))
            && lower.contains("mount")
        {
            self.rootfs_mounted = true;
        }
        if lower.contains("welcome to nixos") || lower.contains("systemd 2") {
            self.systemd_pid1 = true;
        }
        if lower.contains("sshd")
            && (lower.contains("started")
                || lower.contains("listening")
                || lower.contains("active"))
        {
            self.sshd_started = true;
        }
        if lower.contains("kernel panic")
            || lower.contains("caught <abrt>")
            || lower.contains("freezing execution")
            || lower.contains("fatal exception")
        {
            self.panic_or_abort = true;
        }
    }

    /// Serializes milestones as a compact JSON object.
    pub fn to_json(self) -> String {
        format!(
            "{{\"philia093_handoff\":{},\"elysia_uefi\":{},\"elysia_kmain\":{},\"smp_online\":{},\"rootfs_mounted\":{},\"systemd_pid1\":{},\"sshd_started\":{},\"panic_or_abort\":{}}}",
            self.philia093_handoff,
            self.elysia_uefi,
            self.elysia_kmain,
            self.smp_online,
            self.rootfs_mounted,
            self.systemd_pid1,
            self.sshd_started,
            self.panic_or_abort,
        )
    }
}

/// Escapes a string value for safe inclusion inside JSON double quotes.
pub fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Formats Unix epoch seconds as UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) without `libc`.
pub fn format_utc_iso8601(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Formats Unix epoch seconds as a compact filename stamp (`YYYYMMDD-HHMMSS`).
pub fn format_boot_stamp(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}{month:02}{day:02}-{hour:02}{min:02}{sec:02}")
}

/// Howard Hinnant's civil-from-days algorithm converting days since 1970-01-01.
const fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_file_atomic_0640(path: &Path, content: &str) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("missing parent for '{}'", path.display()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid filename '{}'", path.display()))?;
    let tmp = parent.join(format!(".{name}.tmp.{}", std::process::id()));
    if fs::symlink_metadata(&tmp).is_ok() {
        let _ = fs::remove_file(&tmp);
    }
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp)
        .map_err(|e| format!("create '{}': {e}", tmp.display()))?;
    f.write_all(content.as_bytes())
        .map_err(|e| format!("write '{}': {e}", tmp.display()))?;
    f.flush()
        .map_err(|e| format!("flush '{}': {e}", tmp.display()))?;
    drop(f);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o640))
        .map_err(|e| format!("chmod '{}': {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("rename '{}': {e}", path.display()))?;
    Ok(())
}

fn update_current_symlink(log_dir: &Path, boot_filename: &str) -> Result<(), String> {
    let tmp = log_dir.join(format!(".current.log.tmp.{}", std::process::id()));
    let target = log_dir.join("current.log");
    let _ = fs::remove_file(&tmp);
    symlink(boot_filename, &tmp).map_err(|e| format!("symlink '{}': {e}", tmp.display()))?;
    fs::rename(&tmp, &target).map_err(|e| format!("rename '{}': {e}", target.display()))?;
    Ok(())
}

struct BootMeta<'a> {
    boot_file: &'a str,
    started_iso: &'a str,
    ended_iso: Option<&'a str>,
    bytes_written: u64,
    lines_emitted: u64,
    capped: bool,
    milestones: BootMilestones,
}

fn write_boot_meta(log_dir: &Path, meta: &BootMeta<'_>) -> Result<(), String> {
    let meta_name = meta.boot_file.replace(".log", ".meta.json");
    let ended_json = match meta.ended_iso {
        Some(ts) => format!("\"{}\"", json_escape(ts)),
        None => String::from("null"),
    };
    let json = format!(
        "{{\"file\":\"{}\",\"started_at\":\"{}\",\"ended_at\":{},\"bytes\":{},\"lines\":{},\"capped\":{},\"milestones\":{}}}\n",
        json_escape(meta.boot_file),
        json_escape(meta.started_iso),
        ended_json,
        meta.bytes_written,
        meta.lines_emitted,
        meta.capped,
        meta.milestones.to_json(),
    );
    write_file_atomic_0640(&log_dir.join(&meta_name), &json)?;
    write_file_atomic_0640(&log_dir.join("latest.meta.json"), &json)?;
    Ok(())
}

/// Lists retained boot log files in chronological (ascending name) order.
pub fn list_boot_logs(log_dir: &Path) -> Result<Vec<(String, u64)>, String> {
    let mut entries = Vec::new();
    let rd = match fs::read_dir(log_dir) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(entries),
        Err(e) => return Err(format!("read_dir '{}': {e}", log_dir.display())),
    };
    for item in rd {
        let entry = item.map_err(|e| format!("dir entry: {e}"))?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !validate_boot_filename(name_str) {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path())
            .map_err(|e| format!("stat '{}': {e}", entry.path().display()))?;
        if meta.file_type().is_file() {
            entries.push((name_str.to_string(), meta.len()));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

/// Prunes oldest boot logs (and matching `.meta.json` files) until retention caps hold.
pub fn prune_old_boots(
    log_dir: &Path,
    max_boots: usize,
    max_total_bytes: u64,
) -> Result<usize, String> {
    let mut entries = list_boot_logs(log_dir)?;
    let mut total_bytes: u64 = entries.iter().map(|(_, sz)| *sz).sum();
    let mut removed = 0usize;
    while should_prune_boots(entries.len(), total_bytes, max_boots, max_total_bytes) {
        let (oldest_name, oldest_sz) = entries.remove(0);
        total_bytes = total_bytes.saturating_sub(oldest_sz);
        let _ = fs::remove_file(log_dir.join(&oldest_name));
        let meta_name = oldest_name.replace(".log", ".meta.json");
        let _ = fs::remove_file(log_dir.join(meta_name));
        removed += 1;
    }
    Ok(removed)
}

/// Sends `READY=1\n` to systemd `$NOTIFY_SOCKET` via safe `UnixDatagram`.
pub fn sd_notify_ready() {
    let Ok(sock_env) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    if sock_env.is_empty() {
        return;
    }
    let Ok(datagram) = UnixDatagram::unbound() else {
        return;
    };
    if let Some(abstract_name) = sock_env.strip_prefix('@') {
        #[cfg(target_os = "linux")]
        if let Ok(addr) = SocketAddr::from_abstract_name(abstract_name.as_bytes()) {
            let _ = datagram.send_to_addr(b"READY=1\n", &addr);
        }
    } else if sock_env.starts_with('/') {
        let _ = datagram.send_to(b"READY=1\n", &sock_env);
    }
}

/// Safely binds the Unix stream listener, refusing to unlink non-socket files.
pub fn bind_serial_socket(socket_path: &Path) -> Result<UnixListener, String> {
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir '{}': {e}", parent.display()))?;
    }
    match fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(format!(
                    "refusing to unlink non-socket path '{}'",
                    socket_path.display()
                ));
            }
            fs::remove_file(socket_path)
                .map_err(|e| format!("remove stale socket '{}': {e}", socket_path.display()))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("stat '{}': {e}", socket_path.display()));
        }
    }
    let listener = UnixListener::bind(socket_path)
        .map_err(|e| format!("bind '{}': {e}", socket_path.display()))?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660))
        .map_err(|e| format!("chmod '{}': {e}", socket_path.display()))?;
    Ok(listener)
}

/// Processes a single accepted QEMU serial connection into a rotated boot log.
pub fn handle_boot_connection(
    stream: UnixStream,
    cfg: &CollectorConfig,
    seq: u64,
) -> Result<PathBuf, String> {
    let log_dir = Path::new(&cfg.log_dir);
    fs::create_dir_all(log_dir).map_err(|e| format!("mkdir '{}': {e}", log_dir.display()))?;
    let started_secs = now_unix_secs();
    let started_iso = format_utc_iso8601(started_secs);
    let boot_file = format!("boot-{}-{seq:04}.log", format_boot_stamp(started_secs));
    let boot_path = log_dir.join(&boot_file);

    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&boot_path)
        .map_err(|e| format!("open '{}': {e}", boot_path.display()))?;
    fs::set_permissions(&boot_path, fs::Permissions::from_mode(0o640))
        .map_err(|e| format!("chmod '{}': {e}", boot_path.display()))?;
    update_current_symlink(log_dir, &boot_file)?;

    let mut cap = BootCapTracker::new(cfg.max_boot_bytes);
    let mut dedup = RepeatDeduplicator::new(cfg.repeat_burst, cfg.repeat_summary_secs);
    let mut milestones = BootMilestones::default();
    let mut lines_emitted = 0u64;
    let mut last_meta_flush = Instant::now();

    write_boot_meta(
        log_dir,
        &BootMeta {
            boot_file: &boot_file,
            started_iso: &started_iso,
            ended_iso: None,
            bytes_written: 0,
            lines_emitted: 0,
            capped: false,
            milestones,
        },
    )?;
    let _ = prune_old_boots(log_dir, cfg.max_boots, cfg.max_total_bytes);

    let mut reader = BufReader::new(stream);
    let mut raw_buf = Vec::with_capacity(1024);
    let mut drain_buf = [0u8; 4096];

    loop {
        if cap.capped {
            // Continue draining socket until EOF so QEMU never blocks.
            match reader.read(&mut drain_buf) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        raw_buf.clear();
        let n = read_bounded_line(&mut reader, &mut raw_buf, M45_LOG_MAX_LINE_BYTES)
            .map_err(|e| format!("read serial line: {e}"))?;
        if n == 0 {
            break;
        }
        let lossy = String::from_utf8_lossy(&raw_buf);
        let trimmed = lossy.trim_end_matches('\n');
        let sanitized = strip_ansi_and_cr(trimmed);
        if sanitized.is_empty() {
            continue;
        }
        let now = Instant::now();
        for out_line in dedup.push(&sanitized, now) {
            milestones.observe(&out_line);
            let ts = format_utc_iso8601(now_unix_secs());
            let formatted = format!("{ts} {out_line}\n");
            match cap.record_bytes(formatted.len() as u64) {
                CapDecision::Write => {
                    file.write_all(formatted.as_bytes())
                        .map_err(|e| format!("write '{}': {e}", boot_path.display()))?;
                    lines_emitted = lines_emitted.saturating_add(1);
                }
                CapDecision::EmitMarkerOnce => {
                    let marker = format!(
                        "{ts} [elysian-logd] boot log byte cap reached ({} bytes); draining remaining stream\n",
                        cfg.max_boot_bytes
                    );
                    let _ = file.write_all(marker.as_bytes());
                    lines_emitted = lines_emitted.saturating_add(1);
                    break;
                }
                CapDecision::DrainOnly => break,
            }
        }
        if now.duration_since(last_meta_flush) >= Duration::from_secs(2) {
            let _ = file.flush();
            let _ = write_boot_meta(
                log_dir,
                &BootMeta {
                    boot_file: &boot_file,
                    started_iso: &started_iso,
                    ended_iso: None,
                    bytes_written: cap.bytes_written,
                    lines_emitted,
                    capped: cap.capped,
                    milestones,
                },
            );
            last_meta_flush = now;
        }
    }

    if !cap.capped
        && let Some(summary) = dedup.finish()
    {
        let ts = format_utc_iso8601(now_unix_secs());
        let formatted = format!("{ts} {summary}\n");
        if cap.record_bytes(formatted.len() as u64) == CapDecision::Write {
            let _ = file.write_all(formatted.as_bytes());
            lines_emitted = lines_emitted.saturating_add(1);
        }
    }
    let _ = file.flush();
    let ended_iso = format_utc_iso8601(now_unix_secs());
    write_boot_meta(
        log_dir,
        &BootMeta {
            boot_file: &boot_file,
            started_iso: &started_iso,
            ended_iso: Some(&ended_iso),
            bytes_written: cap.bytes_written,
            lines_emitted,
            capped: cap.capped,
            milestones,
        },
    )?;
    let _ = prune_old_boots(log_dir, cfg.max_boots, cfg.max_total_bytes);
    Ok(boot_path)
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_len: usize,
) -> std::io::Result<usize> {
    let mut total = 0usize;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            return Ok(total);
        }
        let remaining = max_len.saturating_sub(total);
        let search_len = avail.len().min(remaining);
        if let Some(pos) = avail[..search_len].iter().position(|&b| b == b'\n') {
            buf.extend_from_slice(&avail[..=pos]);
            reader.consume(pos + 1);
            return Ok(total + pos + 1);
        }
        buf.extend_from_slice(&avail[..search_len]);
        reader.consume(search_len);
        total += search_len;
        if total >= max_len {
            return Ok(total);
        }
    }
}

/// Runs the rotating serial log collector daemon loop.
pub fn run_collector(cfg: &CollectorConfig) -> Result<(), String> {
    validate_log_dir(&cfg.log_dir).map_err(|e| format!("policy violation: {e:?}"))?;
    validate_log_socket_path(&cfg.socket_path).map_err(|e| format!("policy violation: {e:?}"))?;
    if !validate_collector_bounds(
        cfg.max_boot_bytes,
        cfg.max_total_bytes,
        cfg.max_boots,
        cfg.repeat_burst,
        cfg.repeat_summary_secs,
    ) {
        return Err(String::from("invalid collector bounds"));
    }
    fs::create_dir_all(&cfg.log_dir).map_err(|e| format!("mkdir '{}': {e}", cfg.log_dir))?;
    let listener = bind_serial_socket(Path::new(&cfg.socket_path))?;
    sd_notify_ready();
    let mut seq = 1u64;
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                if let Err(err) = handle_boot_connection(stream, cfg, seq) {
                    eprintln!("elysian-logd: connection error: {err}");
                }
                seq = seq.saturating_add(1);
            }
            Err(err) => {
                eprintln!("elysian-logd: accept error: {err}");
            }
        }
    }
    Ok(())
}

/// Resolves a `--boot` selector (`latest`, `-1`, `-2`, or explicit filename).
pub fn resolve_boot_selection(log_dir: &Path, selector: &str) -> Result<PathBuf, String> {
    let entries = list_boot_logs(log_dir)?;
    if entries.is_empty() {
        return Err(format!("no boot logs found in '{}'", log_dir.display()));
    }
    if selector == "latest" {
        let current = log_dir.join("current.log");
        if current.exists() {
            return Ok(current);
        }
        return Ok(log_dir.join(&entries[entries.len() - 1].0));
    }
    if let Some(neg) = selector.strip_prefix('-') {
        let idx: usize = neg
            .parse()
            .map_err(|_| format!("invalid relative boot selector: {selector}"))?;
        if idx == 0 || idx > entries.len() {
            return Err(format!(
                "boot selector {selector} out of range (retained={})",
                entries.len()
            ));
        }
        return Ok(log_dir.join(&entries[entries.len() - idx].0));
    }
    if !validate_boot_filename(selector) {
        return Err(format!("invalid boot log filename: {selector}"));
    }
    let path = log_dir.join(selector);
    if !path.is_file() {
        return Err(format!("boot log not found: '{}'", path.display()));
    }
    Ok(path)
}

/// Options for the `elysian-dev-env logs` reader CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogsQuery {
    /// Directory containing rotated boot logs.
    pub log_dir: String,
    /// Number of trailing lines to display when `show_all` is false.
    pub tail: usize,
    /// Display the entire file rather than trailing lines.
    pub show_all: bool,
    /// Continue following newly appended lines (`--follow` / `-f`).
    pub follow: bool,
    /// Boot selector (`list`, `latest`, `-1`, `-2`, or filename).
    pub boot: String,
    /// Optional substring filter applied to each output line.
    pub grep: Option<String>,
    /// Emit structured JSON metadata/lines instead of plain text.
    pub json: bool,
    /// Print only the resolved file path.
    pub print_path: bool,
}

/// Executes the `elysian-dev-env logs` query against `log_dir`.
pub fn run_logs_query(query: &LogsQuery) -> Result<(), String> {
    let dir = Path::new(&query.log_dir);
    if query.boot == "list" {
        let entries = list_boot_logs(dir)?;
        if query.json {
            let items: Vec<String> = entries
                .iter()
                .map(|(n, sz)| format!("{{\"file\":\"{}\",\"bytes\":{sz}}}", json_escape(n)))
                .collect();
            println!("[{}]", items.join(","));
        } else {
            for (name, size) in entries {
                println!("{name}\t{size}");
            }
        }
        return Ok(());
    }
    let path = resolve_boot_selection(dir, &query.boot)?;
    if query.print_path {
        println!("{}", path.display());
        return Ok(());
    }
    let file = File::open(&path).map_err(|e| format!("open '{}': {e}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut matched = Vec::new();
    let mut line = String::new();
    while reader
        .read_line(&mut line)
        .map_err(|e| format!("read '{}': {e}", path.display()))?
        > 0
    {
        let trimmed = line.trim_end_matches('\n');
        let keep = match &query.grep {
            Some(pat) => trimmed.contains(pat.as_str()),
            None => true,
        };
        if keep {
            matched.push(trimmed.to_string());
        }
        line.clear();
    }
    let start = if query.show_all || matched.len() <= query.tail {
        0
    } else {
        matched.len() - query.tail
    };
    for out in &matched[start..] {
        if query.json {
            println!("{{\"line\":\"{}\"}}", json_escape(out));
        } else {
            println!("{out}");
        }
    }
    if query.follow {
        loop {
            line.clear();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| format!("follow '{}': {e}", path.display()))?;
            if n == 0 {
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
            let trimmed = line.trim_end_matches('\n');
            if query
                .grep
                .as_deref()
                .is_none_or(|pat| trimmed.contains(pat))
            {
                if query.json {
                    println!("{{\"line\":\"{}\"}}", json_escape(trimmed));
                } else {
                    println!("{trimmed}");
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_test_dir(tag: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(format!(
            "/agents/elysian/host/tmp/m45-8-test-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn path_and_filename_validation_fail_closed() {
        assert!(validate_log_dir("/agents/elysian/vms/logs").is_ok());
        assert_eq!(
            validate_log_dir("/tmp/logs"),
            Err(PolicyError::DeniedHostPath)
        );
        assert_eq!(
            validate_log_dir("/agents/elysian/../escape"),
            Err(PolicyError::DeniedHostPath)
        );
        assert!(validate_log_socket_path("/run/elysian-subhost/serial.sock").is_ok());
        assert_eq!(
            validate_log_socket_path("/tmp/serial.sock"),
            Err(PolicyError::InvalidAgentSocket)
        );
        assert!(validate_boot_filename("boot-20261226-224000-0001.log"));
        assert!(!validate_boot_filename("../evil.log"));
        assert!(!validate_boot_filename("boot-bad/name.log"));
        assert!(!validate_boot_filename("not-a-boot.txt"));
    }

    #[test]
    fn ansi_csi_osc_dcs_and_cr_are_stripped() {
        let raw = "\x1b[1;32mWelcome\x1b[0m\r\n\x1b]0;title\x07OK\x1bPignored\x1b\\!\r";
        assert_eq!(strip_ansi_and_cr(raw), "WelcomeOK!");
    }

    #[test]
    fn dedup_ignores_kernel_timestamp_and_collapses_10k_lines() {
        let mut dedup = RepeatDeduplicator::new(5, 10);
        let t0 = Instant::now();
        let total_lines: u32 = if cfg!(miri) { 64 } else { 10_000 };
        let mut emitted = Vec::new();
        for i in 0..total_lines {
            let line = format!(
                "[  {}.{:06}] Unhandled x86_64 syscall nr=34",
                i / 1000,
                i % 1000
            );
            emitted.extend(dedup.push(&line, t0));
        }
        if let Some(summary) = dedup.finish() {
            emitted.push(summary);
        }
        // First 5 verbatim + 1 EOF suppression summary for all remaining lines.
        let expected_suppressed = total_lines - 5;
        let expected_msg = format!(
            "suppressed {expected_suppressed} repeated lines matching: Unhandled x86_64 syscall nr=34"
        );
        assert_eq!(emitted.len(), 6);
        assert!(emitted[5].contains(&expected_msg));
    }

    #[test]
    fn milestones_and_utc_formatting() {
        let mut ms = BootMilestones::default();
        ms.observe("PhiLia093 launching UEFI target");
        ms.observe("elysia-uefi handoff ok");
        ms.observe("Elysia kmain entry");
        ms.observe("SMP: 8 CPUs online");
        ms.observe("ext4fs rootfs mounted");
        ms.observe("Welcome to NixOS 27.05 (Axolotl)!");
        ms.observe("Started sshd.service");
        ms.observe("Caught <ABRT>, from our own process.");
        assert!(ms.philia093_handoff);
        assert!(ms.elysia_uefi);
        assert!(ms.elysia_kmain);
        assert!(ms.smp_online);
        assert!(ms.rootfs_mounted);
        assert!(ms.systemd_pid1);
        assert!(ms.sshd_started);
        assert!(ms.panic_or_abort);
        assert_eq!(format_utc_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_boot_stamp(0), "19700101-000000");
    }

    #[test]
    fn byte_cap_emits_marker_once_then_drains() {
        let mut cap = BootCapTracker::new(32);
        assert_eq!(cap.record_bytes(20), CapDecision::Write);
        assert_eq!(cap.record_bytes(20), CapDecision::EmitMarkerOnce);
        assert_eq!(cap.record_bytes(1), CapDecision::DrainOnly);
        assert!(cap.capped);
    }

    #[test]
    fn unix_socket_integration_cap_and_retention() {
        let dir = temp_test_dir("sock");
        let log_dir = dir.join("logs");
        let sock_path = dir.join("serial.sock");
        let cfg = CollectorConfig {
            socket_path: sock_path.to_string_lossy().into_owned(),
            log_dir: log_dir.to_string_lossy().into_owned(),
            max_boot_bytes: 2048,
            max_total_bytes: 4096,
            max_boots: 2,
            repeat_burst: 5,
            repeat_summary_secs: 10,
        };
        let listener = bind_serial_socket(&sock_path).expect("bind socket");
        let handle = std::thread::spawn(move || {
            for seq in 1..=3u64 {
                let (stream, _) = listener.accept().expect("accept");
                handle_boot_connection(stream, &cfg, seq).expect("handle boot");
            }
        });
        for boot in 1..=3u32 {
            let mut client = UnixStream::connect(&sock_path).expect("connect");
            writeln!(client, "\x1b[32mWelcome to NixOS 27.05 boot {boot}\x1b[0m").expect("write");
            for i in 0..200u32 {
                writeln!(client, "[  {i}.000001] Unhandled x86_64 syscall nr=34").expect("write");
            }
            drop(client);
        }
        handle.join().expect("collector thread");

        let retained = list_boot_logs(&log_dir).expect("list logs");
        assert_eq!(retained.len(), 2);
        let latest = resolve_boot_selection(&log_dir, "latest").expect("resolve latest");
        let text = fs::read_to_string(latest).expect("read latest");
        assert!(text.contains("Welcome to NixOS 27.05 boot 3"));
        assert!(!text.contains("\x1b["));
        assert!(text.contains("suppressed 195 repeated lines"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_unlinking_non_socket_file() {
        let dir = temp_test_dir("nonsock");
        let regular = dir.join("not-a-socket");
        fs::write(&regular, b"keep-me").expect("write regular file");
        let err = bind_serial_socket(&regular).expect_err("must refuse regular file");
        assert!(err.contains("non-socket"));
        assert_eq!(fs::read(&regular).expect("read back"), b"keep-me");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_old_boots_enforces_count_and_bytes() {
        let dir = temp_test_dir("prune");
        for i in 1..=4u32 {
            let name = format!("boot-20261226-22000{i}-000{i}.log");
            let meta = format!("boot-20261226-22000{i}-000{i}.meta.json");
            fs::write(dir.join(&name), vec![b'x'; 100]).expect("write boot");
            fs::write(dir.join(&meta), b"{}").expect("write meta");
        }
        let removed = prune_old_boots(&dir, 2, 1024).expect("prune by count");
        assert_eq!(removed, 2);
        let left = list_boot_logs(&dir).expect("list");
        assert_eq!(left.len(), 2);
        assert!(left[0].0.contains("0003"));
        let removed_bytes = prune_old_boots(&dir, 10, 120).expect("prune by bytes");
        assert_eq!(removed_bytes, 1);
        assert_eq!(list_boot_logs(&dir).expect("list").len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
