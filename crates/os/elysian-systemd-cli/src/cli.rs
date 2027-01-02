//! Pure-safe argv, exit-code, and RFC-8259 JSON parity for systemd CLI tools.

use std::collections::BTreeMap;

use elysian_journald::{JournalRing, Priority};
use elysian_logind::{LogindManager, SessionKind, SessionState};
use elysian_sysdaemons::{
    ChassisKind, DnsCache, HostnameState, SysusersAllocator, TimedateState, is_valid_account_name,
    is_valid_hostname, is_valid_timezone, parse_tmpfiles,
};
use elysian_systemd_core::{MAX_UNITS, UnitKind};

use crate::latch::AtomicCliState;
use crate::validate_args;

/// Standard exit code for successful execution.
pub const EXIT_OK: i32 = 0;
/// Standard exit code for runtime or validation failure.
pub const EXIT_FAILURE: i32 = 1;
/// Standard exit code for invalid CLI usage.
pub const EXIT_USAGE: i32 = 2;
/// Exit code indicating an inactive/dead unit (`systemctl is-active`/`status`).
pub const EXIT_INACTIVE: i32 = 3;
/// Exit code indicating an unknown unit (`systemctl is-active`/`status`).
pub const EXIT_NO_SUCH_UNIT: i32 = 4;
/// Maximum line count accepted by `journalctl -n`.
pub const MAX_JOURNAL_QUERY_LINES: usize = 10_000;
/// Maximum tracked transient/static units in [`SystemState`].
pub const MAX_CLI_UNITS: usize = MAX_UNITS;
/// Maximum recorded udev control/trigger events in [`SystemState`].
pub const MAX_UDEV_EVENTS: usize = 256;

/// Supported systemd-compatible command-line tools.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CliTool {
    /// `systemctl`.
    Systemctl,
    /// `journalctl`.
    Journalctl,
    /// `systemd-run`.
    SystemdRun,
    /// `udevadm`.
    Udevadm,
    /// `loginctl`.
    Loginctl,
    /// `hostnamectl`.
    Hostnamectl,
    /// `timedatectl`.
    Timedatectl,
    /// `resolvectl`.
    Resolvectl,
    /// `systemd-tmpfiles`.
    Tmpfiles,
    /// `systemd-sysusers`.
    Sysusers,
    /// `systemd-analyze`.
    Analyze,
    /// `systemd-notify`.
    SystemdNotify,
}

impl CliTool {
    /// Resolve an executable basename (e.g. `"systemctl"`) to a [`CliTool`].
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "systemctl" => Some(Self::Systemctl),
            "journalctl" => Some(Self::Journalctl),
            "systemd-run" => Some(Self::SystemdRun),
            "udevadm" => Some(Self::Udevadm),
            "loginctl" => Some(Self::Loginctl),
            "hostnamectl" => Some(Self::Hostnamectl),
            "timedatectl" => Some(Self::Timedatectl),
            "resolvectl" => Some(Self::Resolvectl),
            "systemd-tmpfiles" => Some(Self::Tmpfiles),
            "systemd-sysusers" => Some(Self::Sysusers),
            "systemd-analyze" => Some(Self::Analyze),
            "systemd-notify" => Some(Self::SystemdNotify),
            _ => None,
        }
    }
}

/// Captured stdout/stderr/exit-code result from a pure CLI invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliOutput {
    /// Standard output payload.
    pub stdout: String,
    /// Standard error payload.
    pub stderr: String,
    /// Process exit status.
    pub exit_code: i32,
}

impl CliOutput {
    fn ok(stdout: String) -> Self {
        Self {
            stdout,
            stderr: String::new(),
            exit_code: EXIT_OK,
        }
    }

    fn err(exit_code: i32, stderr: impl Into<String>) -> Self {
        Self {
            stdout: String::new(),
            stderr: stderr.into(),
            exit_code,
        }
    }
}

/// Tracked service/scope/unit record managed by [`SystemState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitRecord {
    /// Canonical unit name (e.g. `"sshd.service"`).
    pub name: String,
    /// Parsed unit kind.
    pub kind: UnitKind,
    /// Active lifecycle label (`"active"`, `"inactive"`, `"failed"`).
    pub active_state: &'static str,
    /// Enabled boot-target state.
    pub enabled: bool,
    /// Whether this unit was created transiently by `systemd-run`.
    pub transient: bool,
    /// Monotonic reload counter incremented by `reload` / `daemon-reload`.
    pub reloads: u64,
    /// Optional unit description or command summary.
    pub description: String,
}

/// Pure-safe backend state shared across CLI, D-Bus, and Varlink dispatchers.
pub struct SystemState {
    /// Registered units keyed by canonical name.
    pub units: BTreeMap<String, UnitRecord>,
    /// Bounded journal ring.
    pub journal: JournalRing,
    /// Logind seat/session/inhibitor manager.
    pub logind: LogindManager,
    /// Hostname metadata state.
    pub hostname: HostnameState,
    /// Timezone/NTP state.
    pub timedate: TimedateState,
    /// Split-DNS cache.
    pub dns_cache: DnsCache,
    /// Configured upstream DNS servers.
    pub dns_servers: Vec<String>,
    /// Sysusers allocator.
    pub sysusers: SysusersAllocator,
    /// Monotonic daemon-reload generation.
    pub daemon_generation: u64,
    /// Pending/applied udev control notes.
    pub udev_events: Vec<String>,
    /// Caller UID used for ownership-checked `loginctl` operations.
    pub caller_uid: u32,
    /// Whether caller has administrative privilege for `loginctl` mutations.
    pub caller_privileged: bool,
    /// Simulated monotonic clock in milliseconds for DNS cache expiry.
    pub now_ms: u64,
    /// Boot-time duration estimate in milliseconds for `systemd-analyze time`.
    pub boot_ms: u64,
    /// Optional `tmpfiles` configuration payload for `systemd-tmpfiles`.
    pub tmpfiles_config: String,
    /// Optional `sysusers` account list for `systemd-sysusers`.
    pub sysusers_names: Vec<String>,
    /// Lock-free request/epoch/fault latch enforced on every CLI dispatch.
    pub latch: AtomicCliState,
    /// Monotonic transient unit counter.
    next_transient_id: u64,
}

impl SystemState {
    /// Construct a bounded default system state with `seat0` registered.
    #[must_use]
    pub fn new(hostname: &str) -> Self {
        let mut logind = LogindManager::new();
        let _ = logind.add_seat("seat0");
        let safe_host = if is_valid_hostname(hostname) {
            hostname
        } else {
            "elysia"
        };
        let host = HostnameState::new(safe_host, safe_host, ChassisKind::Server)
            .expect("validated hostname");
        let timedate = TimedateState::new("UTC", true, false).expect("valid UTC timezone");
        let journal = JournalRing::new(512, 1024 * 1024, 4).expect("valid journal bounds");
        Self {
            units: BTreeMap::new(),
            journal,
            logind,
            hostname: host,
            timedate,
            dns_cache: DnsCache::new(),
            dns_servers: vec!["127.0.0.53".to_string()],
            sysusers: SysusersAllocator::new(),
            daemon_generation: 1,
            udev_events: Vec::new(),
            caller_uid: 0,
            caller_privileged: true,
            now_ms: 0,
            boot_ms: 1_200,
            tmpfiles_config: String::new(),
            sysusers_names: Vec::new(),
            latch: AtomicCliState::new(),
            next_transient_id: 1,
        }
    }

    /// Register or update a static unit record enforcing [`MAX_CLI_UNITS`].
    pub fn register_unit(&mut self, name: &str, description: &str) -> Result<(), &'static str> {
        let kind = UnitKind::from_unit_name(name).ok_or("invalid unit name")?;
        if !self.units.contains_key(name) && self.units.len() >= MAX_CLI_UNITS {
            return Err("unit table full");
        }
        self.units.insert(
            name.to_string(),
            UnitRecord {
                name: name.to_string(),
                kind,
                active_state: "inactive",
                enabled: false,
                transient: false,
                reloads: 0,
                description: description.to_string(),
            },
        );
        Ok(())
    }

    /// Record a udev control event enforcing [`MAX_UDEV_EVENTS`].
    pub fn push_udev_event(&mut self, event: String) {
        if self.udev_events.len() >= MAX_UDEV_EVENTS {
            self.udev_events.remove(0);
        }
        self.udev_events.push(event);
    }
}

/// Escape `s` for inclusion inside an RFC-8259 JSON double-quoted string.
#[must_use]
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Dispatch one CLI invocation against `state`.
pub fn dispatch(tool: CliTool, args: &[&str], state: &mut SystemState) -> CliOutput {
    if !state.latch.try_enter() {
        return CliOutput::err(EXIT_FAILURE, "dispatcher latch faulted or saturated\n");
    }
    let out = if let Err(err) = validate_args(args) {
        CliOutput::err(EXIT_USAGE, format!("{err}\n"))
    } else {
        match tool {
            CliTool::Systemctl => dispatch_systemctl(args, state),
            CliTool::Journalctl => dispatch_journalctl(args, state),
            CliTool::SystemdRun => dispatch_systemd_run(args, state),
            CliTool::Udevadm => dispatch_udevadm(args, state),
            CliTool::Loginctl => dispatch_loginctl(args, state),
            CliTool::Hostnamectl => dispatch_hostnamectl(args, state),
            CliTool::Timedatectl => dispatch_timedatectl(args, state),
            CliTool::Resolvectl => dispatch_resolvectl(args, state),
            CliTool::Tmpfiles => dispatch_tmpfiles(args, state),
            CliTool::Sysusers => dispatch_sysusers(args, state),
            CliTool::Analyze => dispatch_analyze(args, state),
            CliTool::SystemdNotify => dispatch_systemd_notify(args),
        }
    };
    state.latch.leave();
    out
}

fn require_privileged(state: &SystemState) -> Option<CliOutput> {
    if !state.caller_privileged {
        Some(CliOutput::err(
            EXIT_FAILURE,
            "access denied: privileged caller required\n",
        ))
    } else {
        None
    }
}

fn dispatch_systemctl(args: &[&str], state: &mut SystemState) -> CliOutput {
    let Some((&cmd, rest)) = args.split_first() else {
        return dispatch_list_units(state);
    };
    match cmd {
        "list-units" => dispatch_list_units(state),
        "daemon-reload" => {
            if let Some(err) = require_privileged(state) {
                return err;
            }
            state.daemon_generation = state.daemon_generation.saturating_add(1);
            CliOutput::ok(String::new())
        }
        "start" | "stop" | "restart" | "reload" | "enable" | "disable" => {
            if let Some(err) = require_privileged(state) {
                return err;
            }
            let Some(&unit_name) = rest.first() else {
                return CliOutput::err(EXIT_USAGE, "missing unit name\n");
            };
            if UnitKind::from_unit_name(unit_name).is_none() {
                return CliOutput::err(EXIT_USAGE, "invalid unit name\n");
            }
            let Some(unit) = state.units.get_mut(unit_name) else {
                return CliOutput::err(EXIT_NO_SUCH_UNIT, format!("Unit {unit_name} not found.\n"));
            };
            match cmd {
                "start" => unit.active_state = "active",
                "stop" => unit.active_state = "inactive",
                "restart" => {
                    unit.active_state = "active";
                    unit.reloads = unit.reloads.saturating_add(1);
                }
                "reload" => {
                    if unit.active_state != "active" {
                        return CliOutput::err(
                            EXIT_INACTIVE,
                            format!("Unit {unit_name} is not active.\n"),
                        );
                    }
                    unit.reloads = unit.reloads.saturating_add(1);
                }
                "enable" => unit.enabled = true,
                "disable" => unit.enabled = false,
                _ => {}
            }
            CliOutput::ok(String::new())
        }
        "is-active" => {
            let Some(&unit_name) = rest.first() else {
                return CliOutput::err(EXIT_USAGE, "missing unit name\n");
            };
            let Some(unit) = state.units.get(unit_name) else {
                return CliOutput {
                    stdout: "inactive\n".to_string(),
                    stderr: String::new(),
                    exit_code: EXIT_NO_SUCH_UNIT,
                };
            };
            let code = if unit.active_state == "active" {
                EXIT_OK
            } else {
                EXIT_INACTIVE
            };
            CliOutput {
                stdout: format!("{}\n", unit.active_state),
                stderr: String::new(),
                exit_code: code,
            }
        }
        "status" => {
            let Some(&unit_name) = rest.first() else {
                return dispatch_list_units(state);
            };
            let Some(unit) = state.units.get(unit_name) else {
                return CliOutput::err(
                    EXIT_NO_SUCH_UNIT,
                    format!("Unit {unit_name} could not be found.\n"),
                );
            };
            let code = if unit.active_state == "active" {
                EXIT_OK
            } else {
                EXIT_INACTIVE
            };
            CliOutput {
                stdout: format!(
                    "unit={} active={} enabled={} transient={} description={}\n",
                    unit.name, unit.active_state, unit.enabled, unit.transient, unit.description
                ),
                stderr: String::new(),
                exit_code: code,
            }
        }
        "show" => {
            let Some(&unit_name) = rest.first() else {
                return CliOutput::err(EXIT_USAGE, "missing unit name\n");
            };
            let Some(unit) = state.units.get(unit_name) else {
                return CliOutput::err(EXIT_NO_SUCH_UNIT, format!("Unit {unit_name} not found.\n"));
            };
            CliOutput::ok(format!(
                "Id={}\nActiveState={}\nUnitFileState={}\nTransient={}\nReloads={}\n",
                unit.name,
                unit.active_state,
                if unit.enabled { "enabled" } else { "disabled" },
                if unit.transient { "yes" } else { "no" },
                unit.reloads
            ))
        }
        "cat" => {
            let Some(&unit_name) = rest.first() else {
                return CliOutput::err(EXIT_USAGE, "missing unit name\n");
            };
            let Some(unit) = state.units.get(unit_name) else {
                return CliOutput::err(
                    EXIT_NO_SUCH_UNIT,
                    format!("No files found for {unit_name}.\n"),
                );
            };
            CliOutput::ok(format!(
                "# /run/systemd/system/{}\n[Unit]\nDescription={}\n",
                unit.name, unit.description
            ))
        }
        _ => CliOutput::err(EXIT_USAGE, format!("unknown systemctl command: {cmd}\n")),
    }
}

fn dispatch_list_units(state: &SystemState) -> CliOutput {
    let mut out = String::new();
    for unit in state.units.values() {
        out.push_str(&format!(
            "{} loaded {} {}\n",
            unit.name, unit.active_state, unit.description
        ));
    }
    CliOutput::ok(out)
}

fn dispatch_journalctl(args: &[&str], state: &SystemState) -> CliOutput {
    let mut unit_filter: Option<&str> = None;
    let mut max_priority = Priority::Debug;
    let mut limit: usize = MAX_JOURNAL_QUERY_LINES;
    let mut json_out = false;
    let mut _boot = false;
    let mut _follow = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i] {
            "-u" | "--unit" => {
                i += 1;
                let Some(&u) = args.get(i) else {
                    return CliOutput::err(EXIT_USAGE, "missing value for --unit\n");
                };
                unit_filter = Some(u);
            }
            "-b" | "--boot" => _boot = true,
            "-f" | "--follow" => _follow = true,
            "-n" | "--lines" => {
                i += 1;
                let Some(&raw) = args.get(i) else {
                    return CliOutput::err(EXIT_USAGE, "missing value for --lines\n");
                };
                let Ok(n) = raw.parse::<usize>() else {
                    return CliOutput::err(EXIT_USAGE, "invalid --lines value\n");
                };
                if n == 0 || n > MAX_JOURNAL_QUERY_LINES {
                    return CliOutput::err(EXIT_USAGE, "--lines out of bounds\n");
                }
                limit = n;
            }
            "-p" | "--priority" => {
                i += 1;
                let Some(&raw) = args.get(i) else {
                    return CliOutput::err(EXIT_USAGE, "missing value for --priority\n");
                };
                let Ok(p) = raw.parse::<u8>() else {
                    return CliOutput::err(EXIT_USAGE, "invalid --priority value\n");
                };
                let Some(prio) = Priority::from_u8(p) else {
                    return CliOutput::err(EXIT_USAGE, "priority must be in 0..=7\n");
                };
                max_priority = prio;
            }
            "-o" | "--output" => {
                i += 1;
                let Some(&fmt) = args.get(i) else {
                    return CliOutput::err(EXIT_USAGE, "missing value for --output\n");
                };
                match fmt {
                    "json" => json_out = true,
                    "short" => json_out = false,
                    _ => return CliOutput::err(EXIT_USAGE, "unsupported output format\n"),
                }
            }
            other => {
                return CliOutput::err(EXIT_USAGE, format!("unknown journalctl flag: {other}\n"));
            }
        }
        i += 1;
    }

    let entries = state.journal.query(max_priority, unit_filter);
    let skip = entries.len().saturating_sub(limit);
    let mut out = String::new();
    for entry in &entries[skip..] {
        if json_out {
            out.push_str(&format!(
                "{{\"seq\":{},\"priority\":{},\"unit\":\"{}\",\"message\":\"{}\"}}\n",
                entry.seq,
                entry.priority as u8,
                json_escape(&entry.unit),
                json_escape(&entry.message)
            ));
        } else {
            out.push_str(&format!(
                "{} [{}] {}: {}\n",
                entry.seq, entry.priority as u8, entry.unit, entry.message
            ));
        }
    }
    CliOutput::ok(out)
}

fn dispatch_systemd_run(args: &[&str], state: &mut SystemState) -> CliOutput {
    if let Some(err) = require_privileged(state) {
        return err;
    }
    let mut unit_name: Option<String> = None;
    let mut is_scope = false;
    let mut cmd_start = 0usize;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i];
        if arg == "--scope" {
            is_scope = true;
            i += 1;
            cmd_start = i;
        } else if let Some(val) = arg.strip_prefix("--unit=") {
            unit_name = Some(val.to_string());
            i += 1;
            cmd_start = i;
        } else if arg == "--" {
            cmd_start = i + 1;
            break;
        } else if arg.starts_with('-') {
            return CliOutput::err(EXIT_USAGE, format!("unknown systemd-run flag: {arg}\n"));
        } else {
            cmd_start = i;
            break;
        }
    }
    let cmd = &args[cmd_start..];
    if cmd.is_empty() {
        return CliOutput::err(EXIT_USAGE, "missing command to run\n");
    }
    let suffix = if is_scope { "scope" } else { "service" };
    let name = unit_name.unwrap_or_else(|| {
        let id = state.next_transient_id;
        state.next_transient_id = state.next_transient_id.saturating_add(1);
        format!("run-{id}.{suffix}")
    });
    let Some(kind) = UnitKind::from_unit_name(&name) else {
        return CliOutput::err(EXIT_USAGE, "invalid transient unit name\n");
    };
    if !state.units.contains_key(&name) && state.units.len() >= MAX_CLI_UNITS {
        return CliOutput::err(EXIT_FAILURE, "unit table full\n");
    }
    let desc = cmd.join(" ");
    state.units.insert(
        name.clone(),
        UnitRecord {
            name: name.clone(),
            kind,
            active_state: "active",
            enabled: false,
            transient: true,
            reloads: 0,
            description: desc,
        },
    );
    CliOutput::ok(format!("Running as unit: {name}\n"))
}

fn dispatch_udevadm(args: &[&str], state: &mut SystemState) -> CliOutput {
    let Some((&cmd, rest)) = args.split_first() else {
        return CliOutput::err(EXIT_USAGE, "missing udevadm command\n");
    };
    match cmd {
        "trigger" => {
            if let Some(err) = require_privileged(state) {
                return err;
            }
            state.push_udev_event("trigger".to_string());
            CliOutput::ok(String::new())
        }
        "settle" => CliOutput::ok(String::new()),
        "info" => {
            let target = rest.first().copied().unwrap_or("/sys");
            let in_root = target == "/sys"
                || target.starts_with("/sys/")
                || target == "/dev"
                || target.starts_with("/dev/");
            if !in_root
                || target.contains("..")
                || target.contains('\\')
                || target.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return CliOutput::err(EXIT_USAGE, "invalid sysfs/dev path\n");
            }
            CliOutput::ok(format!("P: {target}\n"))
        }
        "monitor" => CliOutput::ok(format!("events={}\n", state.udev_events.len())),
        "control" => {
            if let Some(err) = require_privileged(state) {
                return err;
            }
            if rest.is_empty() {
                return CliOutput::err(EXIT_USAGE, "missing udevadm control option\n");
            }
            state.push_udev_event(rest.join(" "));
            CliOutput::ok(String::new())
        }
        _ => CliOutput::err(EXIT_USAGE, format!("unknown udevadm command: {cmd}\n")),
    }
}

fn dispatch_loginctl(args: &[&str], state: &mut SystemState) -> CliOutput {
    let Some((&cmd, rest)) = args.split_first() else {
        return CliOutput::ok("SESSION UID SEAT STATE\n".to_string());
    };
    match cmd {
        "list-seats" => CliOutput::ok("SEAT\nseat0\n".to_string()),
        "list-sessions" => {
            let mut out = String::from("SESSION UID SEAT STATE\n");
            for id in 1..=elysian_logind::MAX_SESSIONS as u64 {
                if let Some(s) = state.logind.session(id) {
                    let st = match s.state {
                        SessionState::Opening => "opening",
                        SessionState::Active => "active",
                        SessionState::Online => "online",
                        SessionState::Closing => "closing",
                    };
                    out.push_str(&format!("{} {} {} {}\n", s.id, s.uid, s.seat, st));
                }
            }
            CliOutput::ok(out)
        }
        "session-status" => {
            let Some(id) = rest.first().and_then(|s| s.parse::<u64>().ok()) else {
                return CliOutput::err(EXIT_USAGE, "invalid session id\n");
            };
            let Some(s) = state.logind.session(id) else {
                return CliOutput::err(EXIT_FAILURE, "unknown session\n");
            };
            CliOutput::ok(format!(
                "id={} uid={} seat={} locked={} kind={:?}\n",
                s.id,
                s.uid,
                s.seat,
                s.locked,
                match s.kind {
                    SessionKind::Tty => "tty",
                    SessionKind::Graphical => "graphical",
                    SessionKind::User => "user",
                }
            ))
        }
        "lock-session" | "unlock-session" => {
            let Some(id) = rest.first().and_then(|s| s.parse::<u64>().ok()) else {
                return CliOutput::err(EXIT_USAGE, "invalid session id\n");
            };
            let locked = cmd == "lock-session";
            match state
                .logind
                .set_locked(id, state.caller_uid, state.caller_privileged, locked)
            {
                Ok(()) => CliOutput::ok(String::new()),
                Err(e) => CliOutput::err(EXIT_FAILURE, format!("{e}\n")),
            }
        }
        "terminate-session" => {
            let Some(id) = rest.first().and_then(|s| s.parse::<u64>().ok()) else {
                return CliOutput::err(EXIT_USAGE, "invalid session id\n");
            };
            match state
                .logind
                .terminate_session(id, state.caller_uid, state.caller_privileged)
            {
                Ok(()) => CliOutput::ok(String::new()),
                Err(e) => CliOutput::err(EXIT_FAILURE, format!("{e}\n")),
            }
        }
        _ => CliOutput::err(EXIT_USAGE, format!("unknown loginctl command: {cmd}\n")),
    }
}

fn dispatch_hostnamectl(args: &[&str], state: &mut SystemState) -> CliOutput {
    let Some((&cmd, rest)) = args.split_first() else {
        return CliOutput::ok(format!(
            "Static hostname: {}\nTransient hostname: {}\n",
            state.hostname.static_name, state.hostname.transient_name
        ));
    };
    match cmd {
        "status" => CliOutput::ok(format!(
            "Static hostname: {}\nTransient hostname: {}\n",
            state.hostname.static_name, state.hostname.transient_name
        )),
        "set-hostname" => {
            if let Some(err) = require_privileged(state) {
                return err;
            }
            let Some(&name) = rest.first() else {
                return CliOutput::err(EXIT_USAGE, "missing hostname\n");
            };
            if !is_valid_hostname(name) {
                return CliOutput::err(EXIT_USAGE, "invalid hostname\n");
            }
            state.hostname.static_name = name.to_string();
            state.hostname.transient_name = name.to_string();
            CliOutput::ok(String::new())
        }
        _ => CliOutput::err(EXIT_USAGE, format!("unknown hostnamectl command: {cmd}\n")),
    }
}

fn dispatch_timedatectl(args: &[&str], state: &mut SystemState) -> CliOutput {
    let Some((&cmd, rest)) = args.split_first() else {
        return CliOutput::ok(format!(
            "Time zone: {}\nNTP service: {}\n",
            state.timedate.timezone,
            if state.timedate.ntp_enabled {
                "active"
            } else {
                "inactive"
            }
        ));
    };
    match cmd {
        "status" => CliOutput::ok(format!(
            "Time zone: {}\nNTP service: {}\n",
            state.timedate.timezone,
            if state.timedate.ntp_enabled {
                "active"
            } else {
                "inactive"
            }
        )),
        "set-timezone" => {
            if let Some(err) = require_privileged(state) {
                return err;
            }
            let Some(&tz) = rest.first() else {
                return CliOutput::err(EXIT_USAGE, "missing timezone\n");
            };
            if !is_valid_timezone(tz) {
                return CliOutput::err(EXIT_USAGE, "invalid timezone\n");
            }
            state.timedate.timezone = tz.to_string();
            CliOutput::ok(String::new())
        }
        "set-ntp" => {
            if let Some(err) = require_privileged(state) {
                return err;
            }
            let Some(&val) = rest.first() else {
                return CliOutput::err(EXIT_USAGE, "missing boolean value\n");
            };
            match val {
                "true" | "yes" | "1" => state.timedate.ntp_enabled = true,
                "false" | "no" | "0" => state.timedate.ntp_enabled = false,
                _ => return CliOutput::err(EXIT_USAGE, "invalid boolean value\n"),
            }
            CliOutput::ok(String::new())
        }
        _ => CliOutput::err(EXIT_USAGE, format!("unknown timedatectl command: {cmd}\n")),
    }
}

fn dispatch_resolvectl(args: &[&str], state: &mut SystemState) -> CliOutput {
    let Some((&cmd, rest)) = args.split_first() else {
        return CliOutput::ok(format!(
            "DNS Servers: {}\nCache entries: {}\n",
            state.dns_servers.join(" "),
            state.dns_cache.len()
        ));
    };
    match cmd {
        "status" => CliOutput::ok(format!(
            "DNS Servers: {}\nCache entries: {}\n",
            state.dns_servers.join(" "),
            state.dns_cache.len()
        )),
        "query" => {
            let Some(&name) = rest.first() else {
                return CliOutput::err(EXIT_USAGE, "missing dns name\n");
            };
            if !is_valid_hostname(name) {
                return CliOutput::err(EXIT_USAGE, "invalid dns name\n");
            }
            match state.dns_cache.get(name, state.now_ms) {
                Some(addr) => CliOutput::ok(format!("{name}: {addr}\n")),
                None => CliOutput::err(EXIT_FAILURE, format!("{name}: resolve call failed\n")),
            }
        }
        "dns" => {
            if let Some(err) = require_privileged(state) {
                return err;
            }
            let mut servers = Vec::new();
            for &s in rest {
                if s.is_empty() || s.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                    return CliOutput::err(EXIT_USAGE, "invalid dns server address\n");
                }
                servers.push(s.to_string());
            }
            state.dns_servers = servers;
            CliOutput::ok(String::new())
        }
        "flush-caches" => {
            if let Some(err) = require_privileged(state) {
                return err;
            }
            state.dns_cache = DnsCache::new();
            CliOutput::ok(String::new())
        }
        _ => CliOutput::err(EXIT_USAGE, format!("unknown resolvectl command: {cmd}\n")),
    }
}

fn dispatch_tmpfiles(args: &[&str], state: &SystemState) -> CliOutput {
    let mut has_action = false;
    for &arg in args {
        match arg {
            "--create" | "--clean" | "--remove" | "--dry-run" => has_action = true,
            _ => return CliOutput::err(EXIT_USAGE, format!("unknown tmpfiles flag: {arg}\n")),
        }
    }
    if !has_action {
        return CliOutput::err(EXIT_USAGE, "missing tmpfiles action flag\n");
    }
    if state.tmpfiles_config.is_empty() {
        return CliOutput::ok("rules=0\n".to_string());
    }
    match parse_tmpfiles(&state.tmpfiles_config) {
        Ok(rules) => CliOutput::ok(format!("rules={}\n", rules.len())),
        Err(e) => CliOutput::err(EXIT_FAILURE, format!("{e}\n")),
    }
}

fn dispatch_sysusers(args: &[&str], state: &mut SystemState) -> CliOutput {
    let mut dry_run = false;
    for &arg in args {
        match arg {
            "--dry-run" => dry_run = true,
            _ => return CliOutput::err(EXIT_USAGE, format!("unknown sysusers flag: {arg}\n")),
        }
    }
    if !dry_run && let Some(err) = require_privileged(state) {
        return err;
    }
    let mut created = 0usize;
    let names = state.sysusers_names.clone();
    for name in names {
        if !is_valid_account_name(&name) {
            return CliOutput::err(EXIT_FAILURE, "invalid account name\n");
        }
        if dry_run || state.sysusers.ensure_user(&name).is_ok() {
            created += 1;
        } else {
            return CliOutput::err(EXIT_FAILURE, "sysusers allocation failed\n");
        }
    }
    CliOutput::ok(format!("accounts={created}\n"))
}

fn dispatch_systemd_notify(args: &[&str]) -> CliOutput {
    match crate::ipc_client::build_notify_payload(args) {
        Ok(_) => CliOutput::ok(String::new()),
        Err(err) => CliOutput::err(EXIT_USAGE, format!("{err}\n")),
    }
}

fn dispatch_analyze(args: &[&str], state: &SystemState) -> CliOutput {
    let cmd = args.first().copied().unwrap_or("time");
    match cmd {
        "time" => CliOutput::ok(format!("Startup finished in {}ms\n", state.boot_ms)),
        "blame" => {
            let mut out = String::new();
            for unit in state.units.values() {
                out.push_str(&format!("10ms {}\n", unit.name));
            }
            CliOutput::ok(out)
        }
        "verify" => {
            for &name in &args[1..] {
                if UnitKind::from_unit_name(name).is_none() {
                    return CliOutput::err(EXIT_FAILURE, format!("invalid unit: {name}\n"));
                }
            }
            CliOutput::ok(String::new())
        }
        "security" => CliOutput::ok(format!("units={}\n", state.units.len())),
        _ => CliOutput::err(
            EXIT_USAGE,
            format!("unknown systemd-analyze command: {cmd}\n"),
        ),
    }
}
