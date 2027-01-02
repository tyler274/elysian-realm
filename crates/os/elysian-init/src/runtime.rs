//! Live runtime supervisor, unit directory loader (with `.d/*.conf` drop-ins),
//! hardened `.socket` pre-binding, per-unit `NOTIFY_SOCKET` tracking, and
//! line-framed JSON/Varlink control IPC loop (`DAB-3661`, `DAB-3463`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};

use elysian_systemd_core::dag::{JobMode, TransactionSolver};
use elysian_systemd_core::parser::{DropInFile, UnitFile, validate_dropin_name};
use elysian_systemd_core::state::{ActiveState, SubState};
use elysian_systemd_core::{
    MAX_DROPIN_FILES, MAX_DROPIN_TOTAL_BYTES, MAX_UNIT_FILE_BYTES, MAX_UNITS, UnitKind,
};

use crate::notify::{MAX_NOTIFY_PAYLOAD_BYTES, NotifyMessage, NotifyTracker, parse_notify_payload};
use crate::supervisor::{
    Pid1Supervisor, ReapOutcome, RestartConfig, RestartPolicy, build_cgroup_v2_path,
};

/// Default hardened Unix control IPC socket path for `elysian-init`.
pub const DEFAULT_CONTROL_SOCKET: &str = "/run/elysian-systemd/control.sock";

/// Default cgroup v2 slice assigned when a unit omits `Slice=`.
pub const DEFAULT_SLICE: &str = "system.slice";

/// Maximum `sun_path` length accepted for Unix domain sockets.
pub const MAX_SUN_PATH_BYTES: usize = 107;

/// Maximum byte length of a single control IPC request line.
pub const MAX_CONTROL_LINE_BYTES: usize = 8_192;

/// Maximum number of `Environment=` entries parsed per service unit.
pub const MAX_UNIT_ENV_VARS: usize = 64;

/// Maximum number of argv tokens parsed from one `Exec*=` directive.
pub const MAX_EXEC_ARGS: usize = 64;

/// Default read/write timeout applied to control IPC connections (ms).
pub const DEFAULT_SOCKET_TIMEOUT_MS: u64 = 1_000;

/// Default graceful shutdown wait before escalating to child kill (ms).
pub const DEFAULT_SHUTDOWN_GRACE_MS: u64 = 2_000;

/// Default startup timeout waiting for `READY=1` on `Type=notify` units (ms).
pub const DEFAULT_NOTIFY_TIMEOUT_MS: u64 = 5_000;

/// Maximum number of notify datagrams drained per unit per supervisor tick.
const MAX_NOTIFY_PER_TICK: usize = 32;

/// Maximum number of control connections accepted per supervisor tick.
const MAX_CONTROL_PER_TICK: usize = 16;

/// Supported `[Service] Type=` startup synchronization modes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceType {
    /// Service is considered active immediately after spawning `ExecStart`.
    Simple,
    /// Same as `Simple` in pure-safe Rust (tracks immediate spawn success).
    Exec,
    /// Runs `ExecStart` to completion before marking active or inactive.
    Oneshot,
    /// Waits for `READY=1` on `NOTIFY_SOCKET` before marking active.
    Notify,
}

impl ServiceType {
    /// Parse a `[Service] Type=` string value.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "simple" => Ok(Self::Simple),
            "exec" => Ok(Self::Exec),
            "oneshot" => Ok(Self::Oneshot),
            "notify" => Ok(Self::Notify),
            other => Err(format!("unsupported service Type={other}")),
        }
    }

    /// Lowercase label matching unit file syntax.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Simple => "simple",
            Self::Exec => "exec",
            Self::Oneshot => "oneshot",
            Self::Notify => "notify",
        }
    }
}

/// Tokenized executable command parsed from `ExecStartPre=`, `ExecStart=`, or `ExecStop=`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommandSpec {
    /// Executable program path or name.
    pub program: String,
    /// Argument vector (argv[1..]).
    pub args: Vec<String>,
    /// True when prefixed with `-` (non-zero exit status ignored).
    pub ignore_failure: bool,
}

/// Parsed `[Service]` runtime execution specification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceSpec {
    /// Service readiness synchronization mode.
    pub service_type: ServiceType,
    /// Pre-start commands executed sequentially before `ExecStart`.
    pub exec_start_pre: Vec<CommandSpec>,
    /// Main service process command.
    pub exec_start: Option<CommandSpec>,
    /// Commands executed sequentially during graceful stop.
    pub exec_stop: Vec<CommandSpec>,
    /// Optional working directory for spawned processes.
    pub working_directory: Option<String>,
    /// Target cgroup v2 slice name (ends with `.slice`).
    pub slice: String,
    /// Restart policy and sliding-window burst limits.
    pub restart: RestartConfig,
    /// Keep unit `active/exited` after clean `oneshot` exit.
    pub remain_after_exit: bool,
    /// Environment variable pairs injected into the child process.
    pub environment: Vec<(String, String)>,
    /// Startup readiness timeout for `Type=notify` and `Type=oneshot` (ms).
    pub notify_timeout_ms: u64,
    /// Optional watchdog interval parsed from `WatchdogSec=` (microseconds).
    pub watchdog_usec: Option<u64>,
}

impl Default for ServiceSpec {
    fn default() -> Self {
        Self {
            service_type: ServiceType::Simple,
            exec_start_pre: Vec::new(),
            exec_start: None,
            exec_stop: Vec::new(),
            working_directory: None,
            slice: DEFAULT_SLICE.to_string(),
            restart: RestartConfig::default(),
            remain_after_exit: false,
            environment: Vec::new(),
            notify_timeout_ms: DEFAULT_NOTIFY_TIMEOUT_MS,
            watchdog_usec: None,
        }
    }
}

/// Parsed `[Socket]` pre-binding specification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SocketSpec {
    /// Optional Unix stream socket path (`ListenStream=`).
    pub listen_stream: Option<String>,
    /// Optional Unix datagram socket path (`ListenDatagram=`).
    pub listen_datagram: Option<String>,
    /// Associated target `.service` unit name.
    pub service: String,
    /// Octal permission bits (masked with `0o770` at bind time).
    pub socket_mode: u32,
}

/// System shutdown action requested over control IPC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShutdownReason {
    /// Clean power-off requested.
    Poweroff,
    /// Clean reboot requested.
    Reboot,
}

impl ShutdownReason {
    /// Short lowercase action name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Poweroff => "poweroff",
            Self::Reboot => "reboot",
        }
    }
}

/// Runtime configuration for [`RuntimeSupervisor`].
#[derive(Clone, Debug)]
pub struct SupervisorConfig {
    /// Directory containing `.service`, `.socket`, `.target`, `.timer`, `.slice` units.
    pub unit_dir: Option<PathBuf>,
    /// Hardened Unix stream socket path for control IPC.
    pub control_socket: Option<PathBuf>,
    /// Optional global hardened Unix datagram `NOTIFY_SOCKET` path.
    pub notify_socket: Option<PathBuf>,
    /// Optional root unit or target activated automatically on startup.
    pub default_target: Option<String>,
    /// Bounded read/write timeout for control IPC streams.
    pub socket_timeout: Duration,
    /// Grace window during stop before escalating to `child.kill()`.
    pub shutdown_grace: Duration,
    /// Optional upper bound on processed control/notify events.
    pub max_events: Option<usize>,
    /// Optional upper bound on event-loop iterations.
    pub max_ticks: Option<usize>,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            unit_dir: None,
            control_socket: Some(PathBuf::from(DEFAULT_CONTROL_SOCKET)),
            notify_socket: None,
            default_target: None,
            socket_timeout: Duration::from_millis(DEFAULT_SOCKET_TIMEOUT_MS),
            shutdown_grace: Duration::from_millis(DEFAULT_SHUTDOWN_GRACE_MS),
            max_events: None,
            max_ticks: None,
        }
    }
}

/// Validate a safe absolute filesystem path (no traversal, backslash, or control chars).
#[must_use]
pub fn is_safe_abs_path(path: &str) -> bool {
    !path.is_empty()
        && path.starts_with('/')
        && !path.contains("..")
        && !path.contains('\\')
        && !path.bytes().any(|b| b < 0x21 || b == 0x7f)
}

/// Validate a Unix domain socket path including the 107-byte `sun_path` bound.
pub fn validate_unix_socket_path(path: &str) -> Result<(), String> {
    if !is_safe_abs_path(path) {
        return Err(format!("unsafe unix socket path: {path}"));
    }
    if path.len() > MAX_SUN_PATH_BYTES {
        return Err(format!(
            "unix socket path exceeds {MAX_SUN_PATH_BYTES} bytes: {path}"
        ));
    }
    Ok(())
}

/// Convert a [`SubState`] into a stable lowercase label.
#[must_use]
pub const fn sub_state_str(sub: SubState) -> &'static str {
    match sub {
        SubState::Dead => "dead",
        SubState::StartPre => "start-pre",
        SubState::Start => "start",
        SubState::Running => "running",
        SubState::Exited => "exited",
        SubState::Reload => "reload",
        SubState::Stop => "stop",
        SubState::StopSigterm => "stop-sigterm",
        SubState::StopSigkill => "stop-sigkill",
        SubState::Failed => "failed",
        SubState::AutoRestart => "auto-restart",
    }
}

/// Convert a [`UnitKind`] into a lowercase label without leading dot.
#[must_use]
pub const fn unit_kind_str(kind: UnitKind) -> &'static str {
    match kind {
        UnitKind::Service => "service",
        UnitKind::Socket => "socket",
        UnitKind::Target => "target",
        UnitKind::Mount => "mount",
        UnitKind::Swap => "swap",
        UnitKind::Timer => "timer",
        UnitKind::Path => "path",
        UnitKind::Slice => "slice",
        UnitKind::Scope => "scope",
    }
}

/// Return true if `name` is one of the five runtime unit kinds managed by the supervisor.
#[must_use]
pub fn is_supported_unit_file(name: &str) -> bool {
    matches!(
        UnitKind::from_unit_name(name),
        Some(
            UnitKind::Service
                | UnitKind::Socket
                | UnitKind::Target
                | UnitKind::Timer
                | UnitKind::Slice
        )
    )
}

/// Parse an `Exec*=` command line into argv tokens without invoking a shell.
pub fn parse_exec_line(raw: &str) -> Result<CommandSpec, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty Exec directive".to_string());
    }
    if trimmed.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err("control character in Exec directive".to_string());
    }
    let (ignore_failure, body) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, trimmed),
    };
    if body.is_empty() {
        return Err("empty executable after '-' prefix".to_string());
    }

    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut token_started = false;

    for ch in body.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            token_started = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == '\\' && q == '"' {
                escaped = true;
            } else if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '\\' => {
                escaped = true;
                token_started = true;
            }
            '"' | '\'' => {
                quote = Some(ch);
                token_started = true;
            }
            c if c.is_ascii_whitespace() => {
                if token_started {
                    if tokens.len() >= MAX_EXEC_ARGS {
                        return Err("Exec argument count exceeds MAX_EXEC_ARGS".to_string());
                    }
                    tokens.push(std::mem::take(&mut cur));
                    token_started = false;
                }
            }
            other => {
                cur.push(other);
                token_started = true;
            }
        }
    }
    if escaped {
        return Err("dangling escape in Exec directive".to_string());
    }
    if quote.is_some() {
        return Err("unterminated quote in Exec directive".to_string());
    }
    if token_started {
        if tokens.len() >= MAX_EXEC_ARGS {
            return Err("Exec argument count exceeds MAX_EXEC_ARGS".to_string());
        }
        tokens.push(cur);
    }
    let Some(first) = tokens.first().cloned() else {
        return Err("empty executable in Exec directive".to_string());
    };
    if first.is_empty() {
        return Err("empty program name in Exec directive".to_string());
    }
    Ok(CommandSpec {
        program: first,
        args: tokens.into_iter().skip(1).collect(),
        ignore_failure,
    })
}

fn parse_bool(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" | "on" => Ok(true),
        "no" | "false" | "0" | "off" => Ok(false),
        other => Err(format!("invalid boolean value: {other}")),
    }
}

fn parse_duration_ms(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if let Some(ms_str) = s.strip_suffix("ms") {
        return ms_str
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("invalid millisecond duration: {s}"));
    }
    let secs_str = s.strip_suffix('s').unwrap_or(s).trim();
    if let Some((whole_s, frac_s)) = secs_str.split_once('.') {
        let whole = if whole_s.is_empty() {
            0u64
        } else {
            whole_s
                .parse::<u64>()
                .map_err(|_| format!("invalid duration: {s}"))?
        };
        let mut frac_ms = 0u64;
        let mut scale = 100u64;
        for b in frac_s.bytes().take(3) {
            if !b.is_ascii_digit() {
                return Err(format!("invalid fractional duration: {s}"));
            }
            frac_ms = frac_ms.saturating_add(u64::from(b - b'0').saturating_mul(scale));
            scale /= 10;
        }
        return Ok(whole.saturating_mul(1_000).saturating_add(frac_ms));
    }
    secs_str
        .parse::<u64>()
        .map(|v| v.saturating_mul(1_000))
        .map_err(|_| format!("invalid duration: {s}"))
}

fn parse_restart_policy(raw: &str) -> Result<RestartPolicy, String> {
    match raw.trim() {
        "no" => Ok(RestartPolicy::No),
        "on-failure" => Ok(RestartPolicy::OnFailure),
        "always" => Ok(RestartPolicy::Always),
        other => Err(format!("unsupported Restart={other}")),
    }
}

/// Extract a [`ServiceSpec`] from a parsed `.service` [`UnitFile`].
pub fn parse_service_spec(unit: &UnitFile) -> Result<ServiceSpec, String> {
    let mut spec = ServiceSpec::default();
    if let Some(t) = unit.get_last("Service", "Type") {
        spec.service_type = ServiceType::parse(t)?;
    }
    for cmd in unit.get_all("Service", "ExecStartPre") {
        spec.exec_start_pre.push(parse_exec_line(cmd)?);
    }
    if let Some(cmd) = unit.get_last("Service", "ExecStart") {
        spec.exec_start = Some(parse_exec_line(cmd)?);
    }
    for cmd in unit.get_all("Service", "ExecStop") {
        spec.exec_stop.push(parse_exec_line(cmd)?);
    }
    if let Some(wd) = unit.get_last("Service", "WorkingDirectory") {
        if !is_safe_abs_path(wd) {
            return Err(format!("unsafe WorkingDirectory={wd}"));
        }
        spec.working_directory = Some(wd.to_string());
    }
    if let Some(slice) = unit.get_last("Service", "Slice") {
        build_cgroup_v2_path(slice, &unit.name).map_err(|err| err.to_string())?;
        spec.slice = slice.to_string();
    }
    if let Some(r) = unit.get_last("Service", "Restart") {
        spec.restart.policy = parse_restart_policy(r)?;
    }
    if let Some(sec) = unit.get_last("Service", "RestartSec") {
        spec.restart.base_delay_ms = parse_duration_ms(sec)?;
    }
    if let Some(burst) = unit
        .get_last("Unit", "StartLimitBurst")
        .or_else(|| unit.get_last("Service", "StartLimitBurst"))
    {
        spec.restart.start_limit_burst = burst
            .trim()
            .parse::<u32>()
            .map_err(|_| format!("invalid StartLimitBurst={burst}"))?;
    }
    if let Some(interval) = unit
        .get_last("Unit", "StartLimitIntervalSec")
        .or_else(|| unit.get_last("Service", "StartLimitIntervalSec"))
    {
        spec.restart.start_limit_interval_ms = parse_duration_ms(interval)?;
    }
    if let Some(rae) = unit.get_last("Service", "RemainAfterExit") {
        spec.remain_after_exit = parse_bool(rae)?;
    }
    if let Some(t) = unit.get_last("Service", "TimeoutStartSec") {
        spec.notify_timeout_ms = parse_duration_ms(t)?.max(100);
    }
    if let Some(wd) = unit.get_last("Service", "WatchdogSec") {
        let ms = parse_duration_ms(wd)?;
        spec.watchdog_usec = if ms == 0 {
            None
        } else {
            Some(ms.saturating_mul(1_000))
        };
    }
    for env_line in unit.get_all("Service", "Environment") {
        for pair in env_line.split_whitespace() {
            let trimmed = pair.trim_matches('"').trim_matches('\'');
            let Some((k, v)) = trimmed.split_once('=') else {
                return Err(format!("invalid Environment entry: {pair}"));
            };
            if k.is_empty()
                || !k
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return Err(format!("invalid Environment key: {k}"));
            }
            if spec.environment.len() >= MAX_UNIT_ENV_VARS {
                return Err("Environment count exceeds MAX_UNIT_ENV_VARS".to_string());
            }
            spec.environment.push((k.to_string(), v.to_string()));
        }
    }
    Ok(spec)
}

/// Extract a [`SocketSpec`] from a parsed `.socket` [`UnitFile`].
pub fn parse_socket_spec(unit: &UnitFile) -> Result<SocketSpec, String> {
    let listen_stream = match unit.get_last("Socket", "ListenStream") {
        Some(p) => {
            validate_unix_socket_path(p)?;
            Some(p.to_string())
        }
        None => None,
    };
    let listen_datagram = match unit.get_last("Socket", "ListenDatagram") {
        Some(p) => {
            validate_unix_socket_path(p)?;
            Some(p.to_string())
        }
        None => None,
    };
    let service = match unit.get_last("Socket", "Service") {
        Some(s) => s.to_string(),
        None => {
            let stem = unit.name.strip_suffix(".socket").unwrap_or(&unit.name);
            format!("{stem}.service")
        }
    };
    let socket_mode = match unit.get_last("Socket", "SocketMode") {
        Some(m) => u32::from_str_radix(m.trim(), 8)
            .map_err(|_| format!("invalid octal SocketMode={m}"))?,
        None => 0o660,
    };
    Ok(SocketSpec {
        listen_stream,
        listen_datagram,
        service,
        socket_mode: socket_mode & 0o770,
    })
}

fn read_bounded_regular_file(path: &Path, max_bytes: usize, label: &str) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| format!("failed to stat {label} {}: {err}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing symlink or non-regular {label}: {}",
            path.display()
        ));
    }
    let file = fs::File::open(path)
        .map_err(|err| format!("failed to open {label} {}: {err}", path.display()))?;
    let mut contents = String::new();
    let mut bounded = file.take((max_bytes as u64).saturating_add(1));
    bounded
        .read_to_string(&mut contents)
        .map_err(|err| format!("failed to read {label} {}: {err}", path.display()))?;
    if contents.len() > max_bytes {
        return Err(format!("{label} exceeds {max_bytes} bytes: {}", path.display()));
    }
    Ok(contents)
}

fn load_dropins_for_unit(dir: &Path, unit_name: &str) -> Result<Vec<DropInFile>, String> {
    let dropin_dir = dir.join(format!("{unit_name}.d"));
    let meta = match fs::symlink_metadata(&dropin_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(format!(
                "failed to stat drop-in dir {}: {err}",
                dropin_dir.display()
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "refusing symlink or non-directory drop-in path: {}",
            dropin_dir.display()
        ));
    }
    let entries = fs::read_dir(&dropin_dir)
        .map_err(|err| format!("failed to read drop-in dir {}: {err}", dropin_dir.display()))?;
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for item in entries {
        let entry = item.map_err(|err| format!("failed to iterate drop-in dir: {err}"))?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if !name.ends_with(".conf") {
            continue;
        }
        validate_dropin_name(name).map_err(|err| err.to_string())?;
        files.push((name.to_string(), entry.path()));
        if files.len() > MAX_DROPIN_FILES {
            return Err(format!("too many drop-ins for {unit_name}"));
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut total_bytes = 0usize;
    let mut out = Vec::with_capacity(files.len());
    for (name, path) in files {
        let contents = read_bounded_regular_file(&path, MAX_DROPIN_TOTAL_BYTES, "drop-in")?;
        total_bytes = total_bytes
            .checked_add(contents.len())
            .ok_or_else(|| format!("drop-in size overflow for {unit_name}"))?;
        if total_bytes > MAX_DROPIN_TOTAL_BYTES {
            return Err(format!(
                "drop-ins for {unit_name} exceed {MAX_DROPIN_TOTAL_BYTES} bytes"
            ));
        }
        out.push(DropInFile { name, contents });
    }
    Ok(out)
}

/// Load `.service`, `.socket`, `.target`, `.timer`, and `.slice` units plus
/// `.d/*.conf` drop-ins from `dir` without following symlinks.
pub fn load_unit_directory(dir: &Path) -> Result<Vec<UnitFile>, String> {
    let dir_meta = fs::symlink_metadata(dir)
        .map_err(|err| format!("failed to stat unit dir {}: {err}", dir.display()))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(format!(
            "refusing symlink or non-directory unit dir: {}",
            dir.display()
        ));
    }
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("failed to read unit directory {}: {err}", dir.display()))?;
    let mut names: Vec<(String, PathBuf)> = Vec::new();
    for item in entries {
        let entry = item
            .map_err(|err| format!("failed to iterate {}: {err}", dir.display()))?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if !is_supported_unit_file(name) {
            continue;
        }
        names.push((name.to_string(), entry.path()));
        if names.len() >= MAX_UNITS {
            break;
        }
    }
    names.sort_by(|a, b| a.0.cmp(&b.0));

    let mut units = Vec::with_capacity(names.len());
    for (name, path) in names {
        let contents = read_bounded_regular_file(&path, MAX_UNIT_FILE_BYTES, "unit")?;
        let dropins = load_dropins_for_unit(dir, &name)?;
        let parsed = if dropins.is_empty() {
            UnitFile::parse(&name, &contents)
        } else {
            UnitFile::parse_with_dropins(&name, &contents, &dropins)
        }
        .map_err(|err| format!("failed to parse unit {name}: {err}"))?;
        units.push(parsed);
    }
    Ok(units)
}

#[cfg(unix)]
fn check_socket_parent(sock_path: &Path) -> Result<(), String> {
    let parent = sock_path
        .parent()
        .ok_or_else(|| format!("socket path has no parent: {}", sock_path.display()))?;
    let meta = fs::symlink_metadata(parent)
        .map_err(|err| format!("failed to stat socket parent {}: {err}", parent.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "refusing symlink or non-directory socket parent: {}",
            parent.display()
        ));
    }
    let mode = meta.permissions().mode();
    if mode & 0o007 != 0 {
        return Err(format!(
            "socket parent directory {} must not grant world access (mode={mode:o})",
            parent.display()
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn remove_stale_socket(sock_path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(sock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(format!(
                    "refusing to replace symlink or non-socket file: {}",
                    sock_path.display()
                ));
            }
            fs::remove_file(sock_path).map_err(|err| {
                format!(
                    "failed to remove stale socket {}: {err}",
                    sock_path.display()
                )
            })?;
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "failed to stat socket {}: {err}",
            sock_path.display()
        )),
    }
}

/// Bind a hardened non-blocking Unix stream listener rejecting symlinks,
/// non-sockets, and world-accessible parent directories.
#[cfg(unix)]
pub fn bind_hardened_unix_listener(path: &Path, mode: u32) -> Result<UnixListener, String> {
    let path_str = path
        .to_str()
        .ok_or_else(|| "socket path is not valid UTF-8".to_string())?;
    validate_unix_socket_path(path_str)?;
    check_socket_parent(path)?;
    remove_stale_socket(path)?;
    let listener = UnixListener::bind(path)
        .map_err(|err| format!("failed to bind stream socket {}: {err}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o770))
        .map_err(|err| format!("failed to chmod socket {}: {err}", path.display()))?;
    listener
        .set_nonblocking(true)
        .map_err(|err| format!("failed to set nonblocking on {}: {err}", path.display()))?;
    Ok(listener)
}

/// Bind a hardened Unix datagram socket with bounded read timeout.
#[cfg(unix)]
pub fn bind_hardened_unix_datagram(
    path: &Path,
    mode: u32,
    read_timeout: Duration,
) -> Result<UnixDatagram, String> {
    let path_str = path
        .to_str()
        .ok_or_else(|| "datagram socket path is not valid UTF-8".to_string())?;
    validate_unix_socket_path(path_str)?;
    check_socket_parent(path)?;
    remove_stale_socket(path)?;
    let sock = UnixDatagram::bind(path)
        .map_err(|err| format!("failed to bind datagram socket {}: {err}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o770))
        .map_err(|err| format!("failed to chmod datagram socket {}: {err}", path.display()))?;
    sock.set_read_timeout(Some(read_timeout))
        .map_err(|err| format!("failed to set timeout on {}: {err}", path.display()))?;
    Ok(sock)
}

/// Owns pre-bound Unix sockets created for a `.socket` unit.
#[cfg(unix)]
struct PreboundSocket {
    stream: Option<(PathBuf, UnixListener)>,
    datagram: Option<(PathBuf, UnixDatagram)>,
}

#[cfg(unix)]
impl Drop for PreboundSocket {
    fn drop(&mut self) {
        if let Some((path, _)) = self.stream.take() {
            let _ = remove_stale_socket(&path);
        }
        if let Some((path, _)) = self.datagram.take() {
            let _ = remove_stale_socket(&path);
        }
    }
}

#[cfg(unix)]
fn prebind_socket_unit(spec: &SocketSpec) -> Result<PreboundSocket, String> {
    let stream = match &spec.listen_stream {
        Some(p) => {
            let path = PathBuf::from(p);
            let listener = bind_hardened_unix_listener(&path, spec.socket_mode)?;
            Some((path, listener))
        }
        None => None,
    };
    let datagram = match &spec.listen_datagram {
        Some(p) => {
            let path = PathBuf::from(p);
            let sock =
                bind_hardened_unix_datagram(&path, spec.socket_mode, Duration::from_millis(50))?;
            Some((path, sock))
        }
        None => None,
    };
    Ok(PreboundSocket { stream, datagram })
}

/// Escape a string for safe inclusion inside a JSON string literal.
#[must_use]
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {}
            other => out.push(other),
        }
    }
    out
}

fn find_json_string_field(json: &str, key: &str) -> Option<String> {
    let pattern = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = json[search_from..].find(&pattern) {
        let after_key = search_from + rel + pattern.len();
        let rest = json[after_key..].trim_start();
        let Some(after_colon) = rest.strip_prefix(':') else {
            search_from = after_key;
            continue;
        };
        let val_start = after_colon.trim_start();
        if let Some(after_quote) = val_start.strip_prefix('"') {
            return parse_json_string_literal(after_quote);
        }
        search_from = after_key;
    }
    None
}

fn parse_json_string_literal(after_open_quote: &str) -> Option<String> {
    let mut out = String::new();
    let mut escaped = false;
    for ch in after_open_quote.chars() {
        if escaped {
            match ch {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                _ => return None,
            }
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' => return Some(out),
            c if (c as u32) < 0x20 => return None,
            other => out.push(other),
        }
    }
    None
}

/// Parsed control IPC command supporting flat JSON and Varlink method envelopes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ControlCommand {
    /// Enumerate all loaded units.
    ListUnits,
    /// Return detailed status for one unit.
    Status(String),
    /// Start a unit and its DAG dependencies.
    Start(String),
    /// Stop a unit in reverse DAG order.
    Stop(String),
    /// Restart a unit (`stop` then `start`).
    Restart(String),
    /// Reload unit files and drop-ins from `--unit-dir`.
    DaemonReload,
    /// Query coarse `active_state` for one unit.
    IsActive(String),
    /// Return aggregate system health (`running`, `degraded`, or `stopping`).
    IsSystemRunning,
    /// Request graceful shutdown and power-off.
    Poweroff,
    /// Request graceful shutdown and reboot.
    Reboot,
}

/// Parse one line-framed JSON or Varlink control IPC request.
pub fn parse_control_command(line: &str) -> Result<ControlCommand, String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err("empty control request".to_string());
    }
    if trimmed.len() > MAX_CONTROL_LINE_BYTES {
        return Err("control request exceeds MAX_CONTROL_LINE_BYTES".to_string());
    }
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err("control request must be a JSON object".to_string());
    }
    let raw_cmd = find_json_string_field(trimmed, "cmd")
        .or_else(|| find_json_string_field(trimmed, "method"))
        .ok_or_else(|| "missing 'cmd' or 'method' field".to_string())?;
    let unit = find_json_string_field(trimmed, "unit");
    match raw_cmd.as_str() {
        "list-units" | "io.elysian.systemd.ListUnits" => Ok(ControlCommand::ListUnits),
        "status" | "io.elysian.systemd.Status" => {
            Ok(ControlCommand::Status(require_unit(unit)?))
        }
        "start" | "io.elysian.systemd.StartUnit" => {
            Ok(ControlCommand::Start(require_unit(unit)?))
        }
        "stop" | "io.elysian.systemd.StopUnit" => Ok(ControlCommand::Stop(require_unit(unit)?)),
        "restart" | "io.elysian.systemd.RestartUnit" => {
            Ok(ControlCommand::Restart(require_unit(unit)?))
        }
        "daemon-reload" | "io.elysian.systemd.Reload" => Ok(ControlCommand::DaemonReload),
        "is-active" | "io.elysian.systemd.IsActive" => {
            Ok(ControlCommand::IsActive(require_unit(unit)?))
        }
        "is-system-running" | "io.elysian.systemd.IsSystemRunning" => {
            Ok(ControlCommand::IsSystemRunning)
        }
        "poweroff" | "io.elysian.systemd.Poweroff" => Ok(ControlCommand::Poweroff),
        "reboot" | "io.elysian.systemd.Reboot" => Ok(ControlCommand::Reboot),
        other => Err(format!("unknown control command: {other}")),
    }
}

fn require_unit(unit: Option<String>) -> Result<String, String> {
    let name = unit.ok_or_else(|| "missing 'unit' field".to_string())?;
    if name.is_empty() || !is_supported_unit_file(&name) {
        return Err(format!("invalid unit name: {name}"));
    }
    Ok(name)
}

fn generate_invocation_id() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = u64::from(std::process::id());
    let hi = (nanos as u64) ^ pid.rotate_left(17);
    let lo = ((nanos >> 64) as u64) ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    format!("{hi:016x}{lo:016x}")
}

struct UnitRuntimeState {
    unit_file: UnitFile,
    service_spec: Option<ServiceSpec>,
    #[cfg_attr(not(unix), allow(dead_code))]
    socket_spec: Option<SocketSpec>,
    tracker: NotifyTracker,
    invocation_id: Option<String>,
    child: Option<Child>,
    pending_restart_at: Option<Instant>,
    notify_deadline: Option<Instant>,
    active_override: Option<(ActiveState, SubState)>,
    last_exit_code: Option<i32>,
    #[cfg(unix)]
    notify_sock_path: Option<PathBuf>,
    #[cfg(unix)]
    notify_sock: Option<UnixDatagram>,
    #[cfg(unix)]
    prebound_socket: Option<PreboundSocket>,
    #[cfg_attr(not(unix), allow(dead_code))]
    notify_index: usize,
}

impl UnitRuntimeState {
    fn new(
        unit_file: UnitFile,
        service_spec: Option<ServiceSpec>,
        #[cfg_attr(not(unix), allow(dead_code))]
    socket_spec: Option<SocketSpec>,
        #[cfg_attr(not(unix), allow(dead_code))]
    notify_index: usize,
        now_ms: u64,
    ) -> Self {
        let watchdog_ms = service_spec
            .as_ref()
            .and_then(|s| s.watchdog_usec)
            .map(|us| us.div_ceil(1_000));
        Self {
            unit_file,
            service_spec,
            socket_spec,
            tracker: NotifyTracker::new(watchdog_ms, now_ms),
            invocation_id: None,
            child: None,
            pending_restart_at: None,
            notify_deadline: None,
            active_override: Some((ActiveState::Inactive, SubState::Dead)),
            last_exit_code: None,
            #[cfg(unix)]
            notify_sock_path: None,
            #[cfg(unix)]
            notify_sock: None,
            #[cfg(unix)]
            prebound_socket: None,
            notify_index,
        }
    }

    #[cfg(unix)]
    fn cleanup_notify_socket(&mut self) {
        self.notify_sock = None;
        if let Some(path) = self.notify_sock_path.take() {
            let _ = remove_stale_socket(&path);
        }
    }
}

/// Live pure-safe runtime supervisor coordinating units, DAG ordering,
/// child processes, hardened `.socket` activation, `NOTIFY_SOCKET`, and
/// control IPC.
pub struct RuntimeSupervisor {
    config: SupervisorConfig,
    supervisor: Pid1Supervisor,
    solver: TransactionSolver,
    units: BTreeMap<String, UnitRuntimeState>,
    boot_instant: Instant,
    next_notify_index: usize,
    shutdown_reason: Option<ShutdownReason>,
    degraded: bool,
    notify_events: usize,
    control_requests: usize,
    #[cfg(unix)]
    control_path: Option<PathBuf>,
    #[cfg(unix)]
    control_listener: Option<UnixListener>,
    #[cfg(unix)]
    global_notify_path: Option<PathBuf>,
    #[cfg(unix)]
    global_notify_sock: Option<UnixDatagram>,
    #[cfg(unix)]
    notify_dir: Option<PathBuf>,
}

impl RuntimeSupervisor {
    /// Construct a new runtime supervisor with the provided configuration.
    #[must_use]
    pub fn new(config: SupervisorConfig) -> Self {
        Self {
            config,
            supervisor: Pid1Supervisor::new(),
            solver: TransactionSolver::new(),
            units: BTreeMap::new(),
            boot_instant: Instant::now(),
            next_notify_index: 0,
            shutdown_reason: None,
            degraded: false,
            notify_events: 0,
            control_requests: 0,
            #[cfg(unix)]
            control_path: None,
            #[cfg(unix)]
            control_listener: None,
            #[cfg(unix)]
            global_notify_path: None,
            #[cfg(unix)]
            global_notify_sock: None,
            #[cfg(unix)]
            notify_dir: None,
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.boot_instant.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Number of loaded units across all supported unit kinds.
    #[must_use]
    pub fn unit_count(&self) -> usize {
        self.units.len()
    }

    /// Total `NOTIFY_SOCKET` datagrams processed so far.
    #[must_use]
    pub fn notify_events(&self) -> usize {
        self.notify_events
    }

    /// Total control IPC requests processed so far.
    #[must_use]
    pub fn control_requests(&self) -> usize {
        self.control_requests
    }

    /// Shutdown action requested via control IPC, if any.
    #[must_use]
    pub fn shutdown_reason(&self) -> Option<ShutdownReason> {
        self.shutdown_reason
    }

    /// Load or reload all supported units and `.d/*.conf` drop-ins from `dir`.
    pub fn load_units_from_dir(&mut self, dir: &Path) -> Result<usize, String> {
        let parsed_units = load_unit_directory(dir)?;
        let mut new_solver = TransactionSolver::new();
        let now_ms = self.now_ms();
        let mut parsed_count = 0usize;

        for unit in parsed_units {
            new_solver
                .insert_unit(&unit)
                .map_err(|err| format!("DAG insert failed for {}: {err}", unit.name))?;
            let service_spec = if unit.kind == UnitKind::Service {
                Some(parse_service_spec(&unit)?)
            } else {
                None
            };
            let socket_spec = if unit.kind == UnitKind::Socket {
                Some(parse_socket_spec(&unit)?)
            } else {
                None
            };

            if let Some(svc) = &service_spec
                && !self.units.contains_key(&unit.name)
            {
                self.supervisor
                    .register_service(&unit.name, &svc.slice, svc.restart)
                    .map_err(|err| format!("failed to register {}: {err}", unit.name))?;
            }

            if let Some(existing) = self.units.get_mut(&unit.name) {
                existing.unit_file = unit;
                existing.service_spec = service_spec;
                existing.socket_spec = socket_spec;
            } else {
                let idx = self.next_notify_index;
                self.next_notify_index = self.next_notify_index.saturating_add(1);
                let name = unit.name.clone();
                self.units.insert(
                    name,
                    UnitRuntimeState::new(unit, service_spec, socket_spec, idx, now_ms),
                );
            }
            parsed_count = parsed_count.saturating_add(1);
        }

        self.solver = new_solver;
        Ok(parsed_count)
    }

    /// Bind configured control IPC socket and optional global `NOTIFY_SOCKET`.
    #[cfg(unix)]
    pub fn bind_sockets(&mut self) -> Result<(), String> {
        if let Some(ctrl) = self.config.control_socket.clone() {
            let listener = bind_hardened_unix_listener(&ctrl, 0o660)?;
            if let Some(parent) = ctrl.parent() {
                self.notify_dir = Some(parent.to_path_buf());
            }
            self.control_path = Some(ctrl);
            self.control_listener = Some(listener);
        }
        if let Some(notify_path) = self.config.notify_socket.clone() {
            let sock =
                bind_hardened_unix_datagram(&notify_path, 0o660, Duration::from_millis(50))?;
            if self.notify_dir.is_none()
                && let Some(parent) = notify_path.parent()
            {
                self.notify_dir = Some(parent.to_path_buf());
            }
            self.global_notify_path = Some(notify_path);
            self.global_notify_sock = Some(sock);
        }
        Ok(())
    }

    /// Platform fallback when Unix domain sockets are unavailable.
    #[cfg(not(unix))]
    pub fn bind_sockets(&mut self) -> Result<(), String> {
        if self.config.control_socket.is_some() || self.config.notify_socket.is_some() {
            return Err("unix sockets are unsupported on this platform".to_string());
        }
        Ok(())
    }

    /// Effective `(ActiveState, SubState)` for one loaded unit.
    #[must_use]
    pub fn effective_state(&self, name: &str) -> Option<(ActiveState, SubState)> {
        let rt = self.units.get(name)?;
        if let Some(ov) = rt.active_override {
            return Some(ov);
        }
        self.supervisor
            .unit(name)
            .map(|u| (u.active_state, u.sub_state))
    }

    /// Start `root` and all transitive `Requires`/`Wants`/`BindsTo` dependencies
    /// in deterministic DAG order.
    pub fn start_unit(&mut self, root: &str) -> Result<Vec<String>, String> {
        let plan = self
            .solver
            .solve(root, JobMode::Start)
            .map_err(|err| err.to_string())?;
        for name in &plan.order {
            self.start_single_unit(name)?;
        }
        Ok(plan.order)
    }

    fn start_single_unit(&mut self, name: &str) -> Result<(), String> {
        let kind = self
            .units
            .get(name)
            .map(|u| u.unit_file.kind)
            .ok_or_else(|| format!("unknown unit: {name}"))?;

        match kind {
            UnitKind::Target | UnitKind::Timer | UnitKind::Slice => {
                if let Some(rt) = self.units.get_mut(name) {
                    rt.active_override = Some((ActiveState::Active, SubState::Exited));
                }
                Ok(())
            }
            UnitKind::Socket => {
                #[cfg(unix)]
                {
                    let spec = self
                        .units
                        .get(name)
                        .and_then(|u| u.socket_spec.clone())
                        .ok_or_else(|| format!("missing socket spec for {name}"))?;
                    if self
                        .units
                        .get(name)
                        .is_some_and(|u| u.prebound_socket.is_some())
                    {
                        return Ok(());
                    }
                    let prebound = prebind_socket_unit(&spec)?;
                    if let Some(rt) = self.units.get_mut(name) {
                        rt.prebound_socket = Some(prebound);
                        rt.active_override = Some((ActiveState::Active, SubState::Running));
                    }
                    Ok(())
                }
                #[cfg(not(unix))]
                {
                    let _ = name;
                    Err("socket activation is unsupported on this platform".to_string())
                }
            }
            UnitKind::Service => self.start_service_unit(name),
            other => Err(format!(
                "unit kind {:?} cannot be started directly",
                unit_kind_str(other)
            )),
        }
    }

    fn start_service_unit(&mut self, name: &str) -> Result<(), String> {
        if let Some((active, _)) = self.effective_state(name)
            && matches!(active, ActiveState::Active | ActiveState::Activating)
        {
            return Ok(());
        }
        let spec = self
            .units
            .get(name)
            .and_then(|u| u.service_spec.clone())
            .ok_or_else(|| format!("missing service spec for {name}"))?;
        let Some(exec_start) = spec.exec_start.clone() else {
            return Err(format!("service {name} missing ExecStart="));
        };

        let invocation_id = generate_invocation_id();
        let notify_path_opt = self.prepare_unit_notify_socket(name)?;

        for pre in &spec.exec_start_pre {
            let status = run_command_bounded(
                pre,
                &spec,
                &invocation_id,
                notify_path_opt.as_deref(),
                Duration::from_millis(spec.notify_timeout_ms),
            )?;
            if !status && !pre.ignore_failure {
                self.cleanup_unit_notify_socket(name);
                if let Some(rt) = self.units.get_mut(name) {
                    rt.active_override = Some((ActiveState::Failed, SubState::Failed));
                }
                self.degraded = true;
                return Err(format!("ExecStartPre failed for {name}"));
            }
        }

        let mut cmd = build_command(&exec_start, &spec, &invocation_id, notify_path_opt.as_deref());
        let mut child = cmd
            .spawn()
            .map_err(|err| {
                self.cleanup_unit_notify_socket(name);
                format!("failed to spawn {name} ({}): {err}", exec_start.program)
            })?;
        let pid = child.id();
        let now_ms = self.now_ms();

        if spec.service_type == ServiceType::Oneshot {
            let deadline = Instant::now() + Duration::from_millis(spec.notify_timeout_ms);
            let exit_code = wait_child_bounded(&mut child, deadline)?;
            self.cleanup_unit_notify_socket(name);
            let mark_degraded = exit_code != 0;
            if let Some(rt) = self.units.get_mut(name) {
                rt.invocation_id = Some(invocation_id);
                rt.last_exit_code = Some(exit_code);
                rt.pending_restart_at = None;
                rt.notify_deadline = None;
                rt.active_override = if exit_code == 0 {
                    if spec.remain_after_exit {
                        Some((ActiveState::Active, SubState::Exited))
                    } else {
                        Some((ActiveState::Inactive, SubState::Dead))
                    }
                } else {
                    Some((ActiveState::Failed, SubState::Failed))
                };
            }
            if mark_degraded {
                self.degraded = true;
            }
            if exit_code != 0 && !exec_start.ignore_failure {
                return Err(format!("oneshot {name} exited with status {exit_code}"));
            }
            return Ok(());
        }

        let admitted = self
            .supervisor
            .record_start(name, pid, now_ms)
            .map_err(|err| {
                let _ = child.kill();
                let _ = child.wait();
                self.cleanup_unit_notify_socket(name);
                err.to_string()
            })?;
        if !admitted {
            let _ = child.kill();
            let _ = child.wait();
            self.cleanup_unit_notify_socket(name);
            self.degraded = true;
            if let Some(rt) = self.units.get_mut(name) {
                rt.active_override = Some((ActiveState::Failed, SubState::Failed));
            }
            return Err(format!("start limit burst exceeded for {name}"));
        }

        if matches!(spec.service_type, ServiceType::Simple | ServiceType::Exec) {
            self.supervisor
                .mark_ready(name)
                .map_err(|err| err.to_string())?;
        }

        let watchdog_ms = spec.watchdog_usec.map(|us| us.div_ceil(1_000));
        if let Some(rt) = self.units.get_mut(name) {
            rt.tracker = NotifyTracker::new(watchdog_ms, now_ms);
            rt.tracker.ready = matches!(spec.service_type, ServiceType::Simple | ServiceType::Exec);
            rt.invocation_id = Some(invocation_id);
            rt.child = Some(child);
            rt.pending_restart_at = None;
            rt.notify_deadline = if spec.service_type == ServiceType::Notify {
                Some(Instant::now() + Duration::from_millis(spec.notify_timeout_ms))
            } else {
                None
            };
            rt.active_override = None;
            rt.last_exit_code = None;
        }
        Ok(())
    }

    #[cfg(unix)]
    fn prepare_unit_notify_socket(&mut self, name: &str) -> Result<Option<PathBuf>, String> {
        let Some(dir) = self.notify_dir.clone() else {
            return Ok(None);
        };
        let idx = self
            .units
            .get(name)
            .map(|u| u.notify_index)
            .ok_or_else(|| format!("unknown unit: {name}"))?;
        let sock_path = dir.join(format!("n{idx}.sock"));
        let sock = bind_hardened_unix_datagram(&sock_path, 0o600, Duration::from_millis(5))?;
        sock.set_nonblocking(true)
            .map_err(|err| format!("failed to set notify socket nonblocking: {err}"))?;
        if let Some(rt) = self.units.get_mut(name) {
            rt.cleanup_notify_socket();
            rt.notify_sock_path = Some(sock_path.clone());
            rt.notify_sock = Some(sock);
        }
        Ok(Some(sock_path))
    }

    #[cfg(not(unix))]
    fn prepare_unit_notify_socket(&mut self, _name: &str) -> Result<Option<PathBuf>, String> {
        Ok(None)
    }

    fn cleanup_unit_notify_socket(&mut self, name: &str) {
        #[cfg(unix)]
        if let Some(rt) = self.units.get_mut(name) {
            rt.cleanup_notify_socket();
        }
        #[cfg(not(unix))]
        let _ = name;
    }

    /// Stop `root` in reverse DAG order with bounded graceful wait before kill.
    pub fn stop_unit(&mut self, root: &str) -> Result<Vec<String>, String> {
        let plan = self
            .solver
            .solve(root, JobMode::Stop)
            .map_err(|err| err.to_string())?;
        for name in &plan.order {
            self.stop_single_unit(name)?;
        }
        Ok(plan.order)
    }

    fn stop_single_unit(&mut self, name: &str) -> Result<(), String> {
        let was_active = self
            .effective_state(name)
            .is_some_and(|(a, _)| a != ActiveState::Inactive);
        let spec_opt = self.units.get(name).and_then(|u| u.service_spec.clone());
        let inv_opt = self.units.get(name).and_then(|u| u.invocation_id.clone());

        if was_active
            && let Some(spec) = &spec_opt
        {
            let inv = inv_opt.as_deref().unwrap_or("0");
            for stop_cmd in &spec.exec_stop {
                let _ = run_command_bounded(
                    stop_cmd,
                    spec,
                    inv,
                    None,
                    self.config.shutdown_grace,
                );
            }
        }

        let mut child_opt = None;
        if let Some(rt) = self.units.get_mut(name) {
            rt.pending_restart_at = None;
            rt.notify_deadline = None;
            child_opt = rt.child.take();
            #[cfg(unix)]
            {
                rt.prebound_socket = None;
            }
        }

        let mut exit_code = None;
        if let Some(mut child) = child_opt {
            let deadline = Instant::now() + self.config.shutdown_grace;
            match wait_child_bounded(&mut child, deadline) {
                Ok(code) => exit_code = Some(code),
                Err(_) => {
                    let _ = child.kill();
                    if let Ok(status) = child.wait() {
                        exit_code = Some(status.code().unwrap_or(-1));
                    }
                }
            }
        }

        self.cleanup_unit_notify_socket(name);
        if let Some(rt) = self.units.get_mut(name) {
            rt.last_exit_code = exit_code;
            rt.active_override = Some((ActiveState::Inactive, SubState::Dead));
        }
        Ok(())
    }

    /// Restart `root` (`stop` followed by `start`).
    pub fn restart_unit(&mut self, root: &str) -> Result<Vec<String>, String> {
        let _ = self.stop_unit(root)?;
        self.start_unit(root)
    }

    /// Run one bounded non-blocking supervisor event-loop tick.
    pub fn tick(&mut self) {
        self.poll_unit_notify_sockets();
        self.poll_global_notify_socket();
        self.reap_exited_children();
        self.check_notify_and_watchdog_deadlines();
        self.run_scheduled_restarts();
        #[cfg(unix)]
        self.accept_control_connections();
    }

    fn poll_unit_notify_sockets(&mut self) {
        #[cfg(unix)]
        {
            let mut drained: Vec<(String, NotifyMessage)> = Vec::new();
            let mut buf = [0u8; MAX_NOTIFY_PAYLOAD_BYTES];
            for (name, rt) in &self.units {
                let Some(sock) = &rt.notify_sock else {
                    continue;
                };
                for _ in 0..MAX_NOTIFY_PER_TICK {
                    match sock.recv(&mut buf) {
                        Ok(n) => {
                            if let Ok(text) = std::str::from_utf8(&buf[..n])
                                && let Ok(msg) = parse_notify_payload(text)
                            {
                                drained.push((name.clone(), msg));
                            }
                        }
                        Err(err)
                            if matches!(
                                err.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) =>
                        {
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
            let now_ms = self.now_ms();
            for (name, msg) in drained {
                self.notify_events = self.notify_events.saturating_add(1);
                if let Some(rt) = self.units.get_mut(&name) {
                    let _ = rt.tracker.apply(&msg, now_ms);
                    if msg.ready {
                        rt.notify_deadline = None;
                        let _ = self.supervisor.mark_ready(&name);
                    }
                    if msg.stopping {
                        rt.active_override =
                            Some((ActiveState::Deactivating, SubState::StopSigterm));
                    }
                }
            }
        }
    }

    fn poll_global_notify_socket(&mut self) {
        #[cfg(unix)]
        {
            let Some(sock) = &self.global_notify_sock else {
                return;
            };
            let mut buf = [0u8; MAX_NOTIFY_PAYLOAD_BYTES];
            let mut drained = Vec::new();
            for _ in 0..MAX_NOTIFY_PER_TICK {
                match sock.recv(&mut buf) {
                    Ok(n) => {
                        if let Ok(text) = std::str::from_utf8(&buf[..n])
                            && let Ok(msg) = parse_notify_payload(text)
                        {
                            drained.push(msg);
                        }
                    }
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        break;
                    }
                    Err(_) => break,
                }
            }
            let now_ms = self.now_ms();
            for msg in drained {
                self.notify_events = self.notify_events.saturating_add(1);
                let target_name = msg.main_pid.and_then(|pid| {
                    self.units
                        .iter()
                        .find(|(_, rt)| rt.child.as_ref().is_some_and(|c| c.id() == pid))
                        .map(|(k, _)| k.clone())
                });
                if let Some(name) = target_name
                    && let Some(rt) = self.units.get_mut(&name)
                {
                    let _ = rt.tracker.apply(&msg, now_ms);
                    if msg.ready {
                        rt.notify_deadline = None;
                        let _ = self.supervisor.mark_ready(&name);
                    }
                }
            }
        }
    }

    fn reap_exited_children(&mut self) {
        let mut exited: Vec<(String, u32, i32)> = Vec::new();
        for (name, rt) in &mut self.units {
            let Some(child) = rt.child.as_mut() else {
                continue;
            };
            if let Ok(Some(status)) = child.try_wait() {
                let pid = child.id();
                let code = status.code().unwrap_or(1);
                rt.child = None;
                rt.last_exit_code = Some(code);
                rt.notify_deadline = None;
                exited.push((name.clone(), pid, code));
            }
        }
        let now_ms = self.now_ms();
        for (name, pid, code) in exited {
            self.cleanup_unit_notify_socket(&name);
            let outcome = self.supervisor.reap_zombie(pid, code, now_ms);
            match outcome {
                ReapOutcome::RestartScheduled { delay_ms, .. } => {
                    if let Some(rt) = self.units.get_mut(&name) {
                        rt.pending_restart_at =
                            Some(Instant::now() + Duration::from_millis(delay_ms));
                        rt.active_override = None;
                    }
                }
                ReapOutcome::MarkedFailed { .. } => {
                    self.degraded = true;
                    if let Some(rt) = self.units.get_mut(&name) {
                        rt.active_override = Some((ActiveState::Failed, SubState::Failed));
                    }
                }
                ReapOutcome::StoppedClean { .. } => {
                    if let Some(rt) = self.units.get_mut(&name) {
                        rt.active_override = Some((ActiveState::Inactive, SubState::Dead));
                    }
                }
                ReapOutcome::OrphanReaped { .. } => {}
            }
        }
    }

    fn check_notify_and_watchdog_deadlines(&mut self) {
        let now = Instant::now();
        let now_ms = self.now_ms();
        let mut timed_out: Vec<String> = Vec::new();
        for (name, rt) in &self.units {
            if rt.child.is_none() {
                continue;
            }
            let notify_expired = rt.notify_deadline.is_some_and(|dl| now >= dl);
            let watchdog_expired = rt.tracker.is_watchdog_expired(now_ms);
            if notify_expired || watchdog_expired {
                timed_out.push(name.clone());
            }
        }
        for name in timed_out {
            let _ = self.stop_single_unit(&name);
            self.degraded = true;
            if let Some(rt) = self.units.get_mut(&name) {
                rt.active_override = Some((ActiveState::Failed, SubState::Failed));
            }
        }
    }

    fn run_scheduled_restarts(&mut self) {
        let now = Instant::now();
        let due: Vec<String> = self
            .units
            .iter()
            .filter_map(|(name, rt)| {
                if rt.pending_restart_at.is_some_and(|at| now >= at) {
                    Some(name.clone())
                } else {
                    None
                }
            })
            .collect();
        for name in due {
            if let Some(rt) = self.units.get_mut(&name) {
                rt.pending_restart_at = None;
            }
            let _ = self.start_service_unit(&name);
        }
    }

    #[cfg(unix)]
    fn accept_control_connections(&mut self) {
        for _ in 0..MAX_CONTROL_PER_TICK {
            let accepted = match &self.control_listener {
                Some(listener) => match listener.accept() {
                    Ok((stream, _)) => Some(stream),
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => None,
                    Err(_) => None,
                },
                None => None,
            };
            let Some(stream) = accepted else {
                break;
            };
            let _ = self.handle_control_stream(stream);
        }
    }

    #[cfg(unix)]
    fn handle_control_stream(&mut self, stream: UnixStream) -> Result<(), String> {
        let timeout = self.config.socket_timeout;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let mut writer = stream
            .try_clone()
            .map_err(|err| format!("failed to clone control stream: {err}"))?;
        let max_bytes = (MAX_CONTROL_LINE_BYTES as u64).saturating_add(2);
        let mut reader = BufReader::new(stream.take(max_bytes));
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|err| format!("control read failed: {err}"))?;
        if n == 0 {
            return Ok(());
        }
        let response = self.dispatch_control_line(&line);
        writer
            .write_all(response.as_bytes())
            .and_then(|()| writer.write_all(b"\n"))
            .and_then(|()| writer.flush())
            .map_err(|err| format!("control write failed: {err}"))
    }

    /// Execute one line-framed JSON/Varlink control command and return a JSON line.
    pub fn dispatch_control_line(&mut self, line: &str) -> String {
        self.control_requests = self.control_requests.saturating_add(1);
        let cmd = match parse_control_command(line) {
            Ok(c) => c,
            Err(err) => return format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
        };
        match cmd {
            ControlCommand::ListUnits => {
                let mut entries = Vec::with_capacity(self.units.len());
                for name in self.units.keys() {
                    entries.push(self.format_unit_json(name));
                }
                format!("{{\"ok\":true,\"units\":[{}]}}", entries.join(","))
            }
            ControlCommand::Status(unit) => {
                if !self.units.contains_key(&unit) {
                    return format!(
                        "{{\"ok\":false,\"error\":\"unknown unit: {}\"}}",
                        json_escape(&unit)
                    );
                }
                format!("{{\"ok\":true,\"unit\":{}}}", self.format_unit_json(&unit))
            }
            ControlCommand::Start(unit) => match self.start_unit(&unit) {
                Ok(order) => format!(
                    "{{\"ok\":true,\"unit\":\"{}\",\"order\":{}}}",
                    json_escape(&unit),
                    format_string_array(&order)
                ),
                Err(err) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
            },
            ControlCommand::Stop(unit) => match self.stop_unit(&unit) {
                Ok(order) => format!(
                    "{{\"ok\":true,\"unit\":\"{}\",\"order\":{}}}",
                    json_escape(&unit),
                    format_string_array(&order)
                ),
                Err(err) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
            },
            ControlCommand::Restart(unit) => match self.restart_unit(&unit) {
                Ok(order) => format!(
                    "{{\"ok\":true,\"unit\":\"{}\",\"order\":{}}}",
                    json_escape(&unit),
                    format_string_array(&order)
                ),
                Err(err) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
            },
            ControlCommand::DaemonReload => match self.config.unit_dir.clone() {
                Some(dir) => match self.load_units_from_dir(&dir) {
                    Ok(count) => format!("{{\"ok\":true,\"units_loaded\":{count}}}"),
                    Err(err) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&err)),
                },
                None => "{\"ok\":false,\"error\":\"no unit_dir configured\"}".to_string(),
            },
            ControlCommand::IsActive(unit) => match self.effective_state(&unit) {
                Some((active, _)) => format!(
                    "{{\"ok\":true,\"unit\":\"{}\",\"active\":\"{}\"}}",
                    json_escape(&unit),
                    active.as_str()
                ),
                None => format!(
                    "{{\"ok\":false,\"error\":\"unknown unit: {}\"}}",
                    json_escape(&unit)
                ),
            },
            ControlCommand::IsSystemRunning => {
                let state = if self.shutdown_reason.is_some() {
                    "stopping"
                } else if self.degraded {
                    "degraded"
                } else {
                    "running"
                };
                format!("{{\"ok\":true,\"state\":\"{state}\"}}")
            }
            ControlCommand::Poweroff => {
                self.shutdown_reason = Some(ShutdownReason::Poweroff);
                "{\"ok\":true,\"action\":\"poweroff\"}".to_string()
            }
            ControlCommand::Reboot => {
                self.shutdown_reason = Some(ShutdownReason::Reboot);
                "{\"ok\":true,\"action\":\"reboot\"}".to_string()
            }
        }
    }

    fn format_unit_json(&self, name: &str) -> String {
        let Some(rt) = self.units.get(name) else {
            return "{}".to_string();
        };
        let (active, sub) = self
            .effective_state(name)
            .unwrap_or((ActiveState::Inactive, SubState::Dead));
        let pid_json = match rt.child.as_ref().map(Child::id) {
            Some(pid) => pid.to_string(),
            None => "null".to_string(),
        };
        let status_json = match rt.tracker.status.as_deref() {
            Some(s) => format!("\"{}\"", json_escape(s)),
            None => "null".to_string(),
        };
        let inv_json = match rt.invocation_id.as_deref() {
            Some(id) => format!("\"{}\"", json_escape(id)),
            None => "null".to_string(),
        };
        let exit_json = match rt.last_exit_code {
            Some(code) => code.to_string(),
            None => "null".to_string(),
        };
        format!(
            "{{\"name\":\"{}\",\"kind\":\"{}\",\"active\":\"{}\",\"sub\":\"{}\",\"main_pid\":{},\"exit_code\":{},\"status\":{},\"invocation_id\":{}}}",
            json_escape(&rt.unit_file.name),
            unit_kind_str(rt.unit_file.kind),
            active.as_str(),
            sub_state_str(sub),
            pid_json,
            exit_json,
            status_json,
            inv_json,
        )
    }

    /// Gracefully stop all running services and tear down all bound sockets.
    pub fn shutdown_all(&mut self) {
        let names: Vec<String> = self.units.keys().rev().cloned().collect();
        for name in names {
            let _ = self.stop_single_unit(&name);
        }
        #[cfg(unix)]
        {
            self.control_listener = None;
            if let Some(path) = self.control_path.take() {
                let _ = remove_stale_socket(&path);
            }
            self.global_notify_sock = None;
            if let Some(path) = self.global_notify_path.take() {
                let _ = remove_stale_socket(&path);
            }
        }
    }

    /// Drive the supervisor loop until shutdown is requested or configured bounds hit.
    pub fn run_loop(&mut self) -> Result<Option<ShutdownReason>, String> {
        if let Some(dir) = self.config.unit_dir.clone() {
            self.load_units_from_dir(&dir)?;
        }
        self.bind_sockets()?;
        if let Some(target) = self.config.default_target.clone() {
            self.start_unit(&target)?;
        }
        let mut ticks = 0usize;
        while self.shutdown_reason.is_none() {
            self.tick();
            ticks = ticks.saturating_add(1);
            if let Some(max_events) = self.config.max_events
                && self.notify_events.saturating_add(self.control_requests) >= max_events
            {
                break;
            }
            if let Some(max_ticks) = self.config.max_ticks
                && ticks >= max_ticks
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let reason = self.shutdown_reason;
        self.shutdown_all();
        Ok(reason)
    }
}

impl Drop for RuntimeSupervisor {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

fn format_string_array(items: &[String]) -> String {
    let inner: Vec<String> = items
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect();
    format!("[{}]", inner.join(","))
}

fn build_command(
    spec: &CommandSpec,
    svc: &ServiceSpec,
    invocation_id: &str,
    notify_socket: Option<&Path>,
) -> Command {
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env("INVOCATION_ID", invocation_id);
    if let Some(path) = notify_socket {
        cmd.env("NOTIFY_SOCKET", path);
    }
    if let Some(wd) = &svc.working_directory {
        cmd.current_dir(wd);
    }
    for (k, v) in &svc.environment {
        cmd.env(k, v);
    }
    cmd
}

fn run_command_bounded(
    spec: &CommandSpec,
    svc: &ServiceSpec,
    invocation_id: &str,
    notify_socket: Option<&Path>,
    timeout: Duration,
) -> Result<bool, String> {
    let mut cmd = build_command(spec, svc, invocation_id, notify_socket);
    let mut child = cmd
        .spawn()
        .map_err(|err| format!("failed to spawn helper {}: {err}", spec.program))?;
    let deadline = Instant::now() + timeout;
    let code = wait_child_bounded(&mut child, deadline)?;
    Ok(code == 0)
}

fn wait_child_bounded(child: &mut Child, deadline: Instant) -> Result<i32, String> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status.code().unwrap_or(1)),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("child process timed out".to_string());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(err) => return Err(format!("wait failed: {err}")),
        }
    }
}
