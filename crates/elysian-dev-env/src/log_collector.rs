//! Rotating L1 serial console log collector and reader CLI (`M45.8`, `DAB-1889`).
//!
//! Pure-safe (`#![forbid(unsafe_code)]`), zero-`libc` implementation covering:
//! - Path validation for log directories (`/agents/...`), Unix sockets
//!   (`/run/elysian-subhost/...`), and boot filenames.
//! - Plain UTF-8 ANSI/CR stripping (`boot-<id>.log`) for agents and scripts.
//! - Safe SGR-only ANSI companion log (`boot-<id>.ansi.log` + `current.ansi.log`)
//!   preserving only `\x1b[<digits/semicolons>m` color escapes with line-end reset.
//! - Semantic `anstyle` rendering with `--color auto|always|never` and `--raw-ansi`.
//! - Consecutive repeated-line suppression ignoring leading kernel timestamps.
//! - Hard per-boot byte cap (draining socket without stalling QEMU).
//! - Retention pruning across `max_boots` and `max_total_bytes` (including `.ansi.log`).
//! - Boot milestone tracking into `boot-<id>.meta.json` and `latest.meta.json`.
//! - `sd_notify` `READY=1\n` via `std::os::unix::net::UnixDatagram`.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt, symlink};
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anstyle::{AnsiColor, Effects, Style};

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

/// Terminal colorization policy for `elysian-dev-env logs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorMode {
    /// Emit color when stdout is a TTY (respecting `NO_COLOR` and `CLICOLOR_FORCE`).
    Auto,
    /// Always emit ANSI SGR styling.
    Always,
    /// Never emit ANSI SGR styling.
    Never,
}

impl ColorMode {
    /// Parses `--color` values strictly.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "auto" => Ok(Self::Auto),
            "always" => Ok(Self::Always),
            "never" => Ok(Self::Never),
            _ => Err(format!(
                "invalid --color value '{raw}' (expected auto|always|never)"
            )),
        }
    }
}

/// Pure color-enablement decision matching the standalone Verus specification.
pub const fn resolve_color_enabled(
    mode: ColorMode,
    is_tty: bool,
    no_color_set: bool,
    clicolor_force_set: bool,
) -> bool {
    match mode {
        ColorMode::Always => true,
        ColorMode::Never => false,
        ColorMode::Auto => {
            if no_color_set {
                false
            } else if clicolor_force_set {
                true
            } else {
                is_tty
            }
        }
    }
}

/// Returns `true` if `b` is permitted inside a safe CSI SGR parameter sequence.
pub const fn is_safe_sgr_byte(b: u8) -> bool {
    (b >= b'0' && b <= b'9') || b == b';'
}

/// Returns `true` if every byte in `params` is a digit or semicolon.
pub fn is_safe_sgr_params(params: &[u8]) -> bool {
    params.iter().all(|&b| is_safe_sgr_byte(b))
}

/// Configuration for the rotating serial log collector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorConfig {
    /// Unix stream socket path bound by the collector.
    pub socket_path: String,
    /// Persistent directory holding rotated boot logs and metadata JSON files.
    pub log_dir: String,
    /// Maximum bytes written to any single boot (plain + companion ANSI) before draining only.
    pub max_boot_bytes: u64,
    /// Maximum aggregate bytes retained across all boot logs (including `.ansi.log`).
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
        || name.ends_with(".ansi.log")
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

fn push_utf8_char(bytes: &[u8], i: &mut usize, out: &mut String) {
    let end = (*i + 4).min(bytes.len());
    let mut len = 1;
    while len <= end - *i {
        if let Ok(s) = core::str::from_utf8(&bytes[*i..*i + len]) {
            out.push_str(s);
            *i += len;
            return;
        }
        len += 1;
    }
    *i += 1;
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
            push_utf8_char(bytes, &mut i, &mut out);
            continue;
        }
        i += 1;
    }
    out
}

/// Strips all terminal-control/OSC/DCS/cursor sequences while preserving only
/// safe CSI SGR (`\x1b[<digits/semicolons>m`) color escapes.
///
/// Whenever any SGR sequence is preserved, appends `\x1b[0m` at line end so
/// incomplete guest color codes never bleed across lines.
pub fn strip_non_sgr_ansi(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(bytes.len() + 4);
    let mut saw_sgr = false;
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
                    i += 1;
                    let param_start = i;
                    let mut final_byte = 0u8;
                    while i < bytes.len() {
                        let c = bytes[i];
                        i += 1;
                        if (0x40..=0x7e).contains(&c) {
                            final_byte = c;
                            break;
                        }
                    }
                    if final_byte == b'm' {
                        let params = &bytes[param_start..i - 1];
                        if is_safe_sgr_params(params) {
                            out.push('\x1b');
                            out.push('[');
                            if let Ok(s) = core::str::from_utf8(params) {
                                out.push_str(s);
                            }
                            out.push('m');
                            saw_sgr = true;
                        }
                    }
                }
                b']' | b'P' | b'^' | b'_' | b'X' => {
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
            push_utf8_char(bytes, &mut i, &mut out);
            continue;
        }
        i += 1;
    }
    if saw_sgr {
        out.push_str("\x1b[0m");
    }
    out
}

fn kernel_timestamp_prefix_len(line: &str) -> usize {
    let bytes = line.as_bytes();
    if bytes.first() != Some(&b'[') {
        return 0;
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
        return 0;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == frac_start {
            return 0;
        }
    }
    if i < bytes.len() && bytes[i] == b']' {
        i += 1;
        if i < bytes.len() && bytes[i] == b' ' {
            i += 1;
        }
        return i;
    }
    0
}

fn iso8601_prefix_len(line: &str) -> usize {
    let b = line.as_bytes();
    if b.len() >= 21
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z'
        && b[20] == b' '
    {
        21
    } else {
        0
    }
}

/// Strips a leading kernel monotonic timestamp prefix such as `[  14.321171] `
/// when comparing consecutive lines for repeat suppression.
pub fn canonical_line_for_dedup(line: &str) -> &str {
    let off = kernel_timestamp_prefix_len(line);
    &line[off..]
}

fn highlight_grep(text: &str, grep: Option<&str>, base_style: Style) -> String {
    let Some(pat) = grep.filter(|p| !p.is_empty()) else {
        return format!("{base_style}{text}{base_style:#}");
    };
    let hl_style = Style::new()
        .fg_color(Some(AnsiColor::Yellow.into()))
        .effects(Effects::BOLD | Effects::INVERT);
    let mut out = String::with_capacity(text.len() + 32);
    let mut rest = text;
    while let Some(pos) = rest.find(pat) {
        if pos > 0 {
            out.push_str(&format!("{base_style}{}{base_style:#}", &rest[..pos]));
        }
        out.push_str(&format!("{hl_style}{pat}{hl_style:#}"));
        rest = &rest[pos + pat.len()..];
    }
    if !rest.is_empty() {
        out.push_str(&format!("{base_style}{rest}{base_style:#}"));
    }
    out
}

fn classify_line_style(body: &str) -> Style {
    if body.contains("[ERROR]")
        || body.contains("PANIC")
        || body.contains("BACKTRACE")
        || body.contains("Caught <ABRT>")
        || body.contains("Freezing execution")
        || body.contains("ELYSIA_EXIT=1")
        || body.contains("[FAILED]")
    {
        Style::new()
            .fg_color(Some(AnsiColor::BrightRed.into()))
            .effects(Effects::BOLD)
    } else if body.contains("[WARN]")
        || body.contains("Unhandled x86_64 syscall")
        || body.contains("Failed to")
        || body.contains("[elysian-logd] suppressed ")
    {
        Style::new()
            .fg_color(Some(AnsiColor::Yellow.into()))
            .effects(Effects::BOLD)
    } else if body.contains("Elysia")
        || body.contains("PhiLia093")
        || body.contains("elysia-uefi")
        || body.contains("Miss Pink Elf")
    {
        Style::new()
            .fg_color(Some(AnsiColor::Magenta.into()))
            .effects(Effects::BOLD)
    } else if body.contains("Welcome to NixOS")
        || body.contains("[  OK  ]")
        || body.contains("PASSED")
        || body.contains("Mounted")
        || body.contains("Started")
        || body.contains("online")
    {
        Style::new()
            .fg_color(Some(AnsiColor::Green.into()))
            .effects(Effects::BOLD)
    } else {
        Style::new()
    }
}

/// Renders one log line with semantic `anstyle` styling when `color` is enabled.
pub fn render_log_line(line: &str, grep: Option<&str>, color: bool) -> String {
    if !color {
        return line.to_string();
    }
    let dim = Style::new()
        .fg_color(Some(AnsiColor::BrightBlack.into()))
        .effects(Effects::DIMMED);
    let iso_len = iso8601_prefix_len(line);
    let (host_ts, after_host) = line.split_at(iso_len);
    let k_len = kernel_timestamp_prefix_len(after_host);
    let (k_ts, body) = after_host.split_at(k_len);
    let body_style = classify_line_style(body);
    let mut out = String::with_capacity(line.len() + 32);
    if !host_ts.is_empty() {
        out.push_str(&format!("{dim}{host_ts}{dim:#}"));
    }
    if !k_ts.is_empty() {
        out.push_str(&format!("{dim}{k_ts}{dim:#}"));
    }
    out.push_str(&highlight_grep(body, grep, body_style));
    out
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

fn update_symlink_atomic(log_dir: &Path, link_name: &str, target_name: &str) -> Result<(), String> {
    let tmp = log_dir.join(format!(".{link_name}.tmp.{}", std::process::id()));
    let target = log_dir.join(link_name);
    let _ = fs::remove_file(&tmp);
    symlink(target_name, &tmp).map_err(|e| format!("symlink '{}': {e}", tmp.display()))?;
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

fn companion_ansi_name(boot_file: &str) -> String {
    boot_file.replace(".log", ".ansi.log")
}

/// Lists retained boot log files in chronological order, counting `.ansi.log` companion bytes.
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
            let ansi_sz = fs::symlink_metadata(log_dir.join(companion_ansi_name(name_str)))
                .ok()
                .filter(|m| m.file_type().is_file())
                .map(|m| m.len())
                .unwrap_or(0);
            entries.push((name_str.to_string(), meta.len().saturating_add(ansi_sz)));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

/// Prunes oldest boot logs (and matching `.ansi.log` + `.meta.json` files) until caps hold.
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
        let _ = fs::remove_file(log_dir.join(companion_ansi_name(&oldest_name)));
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

fn open_unique_boot_files(
    log_dir: &Path,
    stamp: &str,
    start_seq: u64,
) -> Result<(String, String, File, File), String> {
    let mut seq = start_seq;
    for _ in 0..1024 {
        let boot_file = format!("boot-{stamp}-{seq:04}.log");
        let ansi_file = companion_ansi_name(&boot_file);
        let boot_path = log_dir.join(&boot_file);
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&boot_path)
        {
            Ok(plain_f) => {
                let ansi_path = log_dir.join(&ansi_file);
                let ansi_f = match OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(&ansi_path)
                {
                    Ok(f) => f,
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        let _ = fs::remove_file(&boot_path);
                        seq = seq.saturating_add(1);
                        continue;
                    }
                    Err(e) => {
                        let _ = fs::remove_file(&boot_path);
                        return Err(format!("open '{}': {e}", ansi_path.display()));
                    }
                };
                fs::set_permissions(&boot_path, fs::Permissions::from_mode(0o640))
                    .map_err(|e| format!("chmod '{}': {e}", boot_path.display()))?;
                fs::set_permissions(&ansi_path, fs::Permissions::from_mode(0o640))
                    .map_err(|e| format!("chmod '{}': {e}", ansi_path.display()))?;
                return Ok((boot_file, ansi_file, plain_f, ansi_f));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                seq = seq.saturating_add(1);
                continue;
            }
            Err(e) => return Err(format!("open '{}': {e}", boot_path.display())),
        }
    }
    Err(String::from("failed to allocate unique boot log filename"))
}

/// Processes a single accepted QEMU serial connection into rotated plain and ANSI logs.
pub fn handle_boot_connection(
    stream: UnixStream,
    cfg: &CollectorConfig,
    seq: u64,
) -> Result<PathBuf, String> {
    let log_dir = Path::new(&cfg.log_dir);
    fs::create_dir_all(log_dir).map_err(|e| format!("mkdir '{}': {e}", log_dir.display()))?;
    let started_secs = now_unix_secs();
    let started_iso = format_utc_iso8601(started_secs);
    let stamp = format_boot_stamp(started_secs);
    let (boot_file, ansi_file, mut plain_file, mut ansi_file_h) =
        open_unique_boot_files(log_dir, &stamp, seq)?;
    let boot_path = log_dir.join(&boot_file);
    update_symlink_atomic(log_dir, "current.log", &boot_file)?;
    update_symlink_atomic(log_dir, "current.ansi.log", &ansi_file)?;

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
        let plain_line = strip_ansi_and_cr(trimmed);
        if plain_line.is_empty() {
            continue;
        }
        let sgr_line = strip_non_sgr_ansi(trimmed);
        let now = Instant::now();
        let emitted = dedup.push(&plain_line, now);
        for (idx, out_line) in emitted.iter().enumerate() {
            milestones.observe(out_line);
            let ts = format_utc_iso8601(now_unix_secs());
            let plain_formatted = format!("{ts} {out_line}\n");
            let ansi_body = if idx == emitted.len() - 1 && out_line == &plain_line {
                &sgr_line
            } else {
                out_line
            };
            let ansi_formatted = format!("{ts} {ansi_body}\n");
            let combined_len =
                (plain_formatted.len() as u64).saturating_add(ansi_formatted.len() as u64);
            match cap.record_bytes(combined_len) {
                CapDecision::Write => {
                    plain_file
                        .write_all(plain_formatted.as_bytes())
                        .map_err(|e| format!("write '{}': {e}", boot_path.display()))?;
                    let _ = ansi_file_h.write_all(ansi_formatted.as_bytes());
                    lines_emitted = lines_emitted.saturating_add(1);
                }
                CapDecision::EmitMarkerOnce => {
                    let marker = format!(
                        "{ts} [elysian-logd] boot log byte cap reached ({} bytes); draining remaining stream\n",
                        cfg.max_boot_bytes
                    );
                    let _ = plain_file.write_all(marker.as_bytes());
                    let _ = ansi_file_h.write_all(marker.as_bytes());
                    lines_emitted = lines_emitted.saturating_add(1);
                    break;
                }
                CapDecision::DrainOnly => break,
            }
        }
        if now.duration_since(last_meta_flush) >= Duration::from_secs(2) {
            let _ = plain_file.flush();
            let _ = ansi_file_h.flush();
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
        let combined_len = (formatted.len() as u64).saturating_mul(2);
        if cap.record_bytes(combined_len) == CapDecision::Write {
            let _ = plain_file.write_all(formatted.as_bytes());
            let _ = ansi_file_h.write_all(formatted.as_bytes());
            lines_emitted = lines_emitted.saturating_add(1);
        }
    }
    let _ = plain_file.flush();
    let _ = ansi_file_h.flush();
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
    /// Colorization policy (`auto`, `always`, `never`).
    pub color: ColorMode,
    /// Replay the safe SGR-only guest companion log (`boot-<id>.ansi.log`) when color is active.
    pub raw_ansi: bool,
}

fn color_active(mode: ColorMode, json: bool) -> bool {
    if json {
        return false;
    }
    let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let force = std::env::var_os("CLICOLOR_FORCE").is_some_and(|v| v != "0" && !v.is_empty());
    resolve_color_enabled(mode, std::io::stdout().is_terminal(), no_color, force)
}

fn resolve_ansi_companion(plain_path: &Path) -> Option<PathBuf> {
    let resolved = fs::canonicalize(plain_path).ok()?;
    let name = resolved.file_name()?.to_str()?;
    if !validate_boot_filename(name) {
        return None;
    }
    let ansi_path = resolved.parent()?.join(companion_ansi_name(name));
    if ansi_path.is_file() {
        Some(ansi_path)
    } else {
        None
    }
}

fn print_boot_list_row(dir: &Path, name: &str, size: u64, color: bool) {
    if !color {
        println!("{name}\t{size}");
        return;
    }
    let dim = Style::new()
        .fg_color(Some(AnsiColor::BrightBlack.into()))
        .effects(Effects::DIMMED);
    let ok_style = Style::new()
        .fg_color(Some(AnsiColor::Green.into()))
        .effects(Effects::BOLD);
    let err_style = Style::new()
        .fg_color(Some(AnsiColor::BrightRed.into()))
        .effects(Effects::BOLD);
    let meta_text =
        fs::read_to_string(dir.join(name.replace(".log", ".meta.json"))).unwrap_or_default();
    let badge = if meta_text.contains("\"panic_or_abort\":true") {
        format!("{err_style}PANIC/ABORT{err_style:#}")
    } else if meta_text.contains("\"sshd_started\":true") {
        format!("{ok_style}SSHD_READY{ok_style:#}")
    } else if meta_text.contains("\"systemd_pid1\":true") {
        format!("{ok_style}SYSTEMD_PID1{ok_style:#}")
    } else {
        format!("{dim}LOGGED{dim:#}")
    };
    println!("{name}  {dim}{size}B{dim:#}  {badge}");
}

/// Executes the `elysian-dev-env logs` query against `log_dir`.
pub fn run_logs_query(query: &LogsQuery) -> Result<(), String> {
    let dir = Path::new(&query.log_dir);
    let use_color = color_active(query.color, query.json);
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
                print_boot_list_row(dir, &name, size, use_color);
            }
        }
        return Ok(());
    }
    let plain_path = resolve_boot_selection(dir, &query.boot)?;
    let use_raw_ansi = query.raw_ansi && use_color;
    let path = if use_raw_ansi {
        resolve_ansi_companion(&plain_path).unwrap_or(plain_path)
    } else {
        plain_path
    };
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
        } else if use_raw_ansi {
            println!("{out}");
        } else {
            println!("{}", render_log_line(out, query.grep.as_deref(), use_color));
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
                } else if use_raw_ansi {
                    println!("{trimmed}");
                } else {
                    println!(
                        "{}",
                        render_log_line(trimmed, query.grep.as_deref(), use_color)
                    );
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
        assert!(!validate_boot_filename(
            "boot-20261226-224000-0001.ansi.log"
        ));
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
    fn sgr_only_sanitizer_preserves_colors_and_drops_non_sgr() {
        let raw = "\x1b[1;32mWelcome\x1b[2J\x1b[10;20H\x1b]0;evil\x07\x1bPdcs\x1b\\\x1b[?25l!";
        let out = strip_non_sgr_ansi(raw);
        assert_eq!(out, "\x1b[1;32mWelcome!\x1b[0m");
        assert!(!out.contains("\x1b[2J"));
        assert!(!out.contains("\x1b[10;20H"));
        assert!(!out.contains("\x1b]"));
        assert!(!out.contains("\x1bP"));
        assert!(!out.contains("\x1b[?25l"));
        assert!(strip_non_sgr_ansi("plain text").eq("plain text"));
    }

    #[test]
    fn color_mode_policy_and_semantic_rendering() {
        assert!(resolve_color_enabled(ColorMode::Always, false, true, false));
        assert!(!resolve_color_enabled(ColorMode::Never, true, false, true));
        assert!(!resolve_color_enabled(ColorMode::Auto, true, true, true));
        assert!(resolve_color_enabled(ColorMode::Auto, false, false, true));
        assert!(resolve_color_enabled(ColorMode::Auto, true, false, false));
        assert!(!resolve_color_enabled(ColorMode::Auto, false, false, false));

        let line = "2026-12-26T22:40:00Z [  1.000000] Caught <ABRT>, from our own process.";
        let plain = render_log_line(line, None, false);
        assert_eq!(plain, line);
        let styled = render_log_line(line, Some("ABRT"), true);
        assert!(styled.contains("\x1b["));
        assert!(styled.contains("ABRT"));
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
    fn unix_socket_integration_plain_and_sgr_companion_logs() {
        let dir = temp_test_dir("sock");
        let log_dir = dir.join("logs");
        let sock_path = dir.join("serial.sock");
        let cfg = CollectorConfig {
            socket_path: sock_path.to_string_lossy().into_owned(),
            log_dir: log_dir.to_string_lossy().into_owned(),
            max_boot_bytes: 8192,
            max_total_bytes: 16384,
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
            writeln!(
                client,
                "\x1b[32mWelcome to NixOS 27.05 boot {boot}\x1b[2J\x1b[0m"
            )
            .expect("write");
            for i in 0..200u32 {
                writeln!(client, "[  {i}.000001] Unhandled x86_64 syscall nr=34").expect("write");
            }
            drop(client);
        }
        handle.join().expect("collector thread");

        let retained = list_boot_logs(&log_dir).expect("list logs");
        assert_eq!(retained.len(), 2);
        let latest = resolve_boot_selection(&log_dir, "latest").expect("resolve latest");
        let plain_text = fs::read_to_string(&latest).expect("read plain");
        assert!(plain_text.contains("Welcome to NixOS 27.05 boot 3"));
        assert!(!plain_text.contains("\x1b["));
        assert!(plain_text.contains("suppressed 195 repeated lines"));

        let ansi_latest = log_dir.join("current.ansi.log");
        let ansi_text = fs::read_to_string(ansi_latest).expect("read ansi companion");
        assert!(ansi_text.contains("\x1b[32m"));
        assert!(!ansi_text.contains("\x1b[2J"));
        assert!(ansi_text.contains("\x1b[0m"));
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
    fn prune_old_boots_removes_plain_ansi_and_meta() {
        let dir = temp_test_dir("prune");
        for i in 1..=4u32 {
            let name = format!("boot-20261226-22000{i}-000{i}.log");
            let ansi = format!("boot-20261226-22000{i}-000{i}.ansi.log");
            let meta = format!("boot-20261226-22000{i}-000{i}.meta.json");
            fs::write(dir.join(&name), vec![b'x'; 60]).expect("write boot");
            fs::write(dir.join(&ansi), vec![b'y'; 40]).expect("write ansi");
            fs::write(dir.join(&meta), b"{}").expect("write meta");
        }
        let removed = prune_old_boots(&dir, 2, 1024).expect("prune by count");
        assert_eq!(removed, 2);
        assert!(!dir.join("boot-20261226-220001-0001.ansi.log").exists());
        let left = list_boot_logs(&dir).expect("list");
        assert_eq!(left.len(), 2);
        assert!(left[0].0.contains("0003"));
        let removed_bytes = prune_old_boots(&dir, 10, 120).expect("prune by bytes");
        assert_eq!(removed_bytes, 1);
        assert_eq!(list_boot_logs(&dir).expect("list").len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
