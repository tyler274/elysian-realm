//! `elysian-dm` daemon binary entrypoint (`DAB-3663`, Milestone M65.1).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use elysian_dm::config::{DmConfig, MAX_CONFIG_BYTES, parse_dm_config};
use elysian_dm::ipc::{
    DEFAULT_IO_TIMEOUT_MS, DmState, MAX_CONCURRENT_CLIENTS, MAX_IO_TIMEOUT_MS, MIN_IO_TIMEOUT_MS,
    SharedDmServer, SocketCleanupGuard, bind_unix_socket, ensure_dir_no_symlink, serve_listener,
    validate_socket_path,
};
use elysian_dm::seat::{DEFAULT_VT, is_valid_vt};
use elysian_dm::sessions::{SessionKind, is_safe_exec_line, is_valid_session_id, scan_session_dir};
use elysian_dm::{MAX_AUTH_ATTEMPTS, MAX_SESSIONS};

const DEFAULT_RUNTIME_DIR: &str = "/run/elysian-dm";
const DEFAULT_SOCKET_NAME: &str = "dm.sock";
const DEFAULT_THEME: &str = "elysian-realm";

enum CliAction {
    Run(CliOptions),
    ExitMessage(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CliOptions {
    runtime_dir: String,
    socket_name: String,
    vt: u32,
    greeter_bin: Option<String>,
    theme: String,
    compositor: Option<String>,
    session_dirs: Vec<String>,
    default_session: Option<String>,
    wallpaper: Option<String>,
    autologin_user: Option<String>,
    config_path: Option<String>,
    max_clients: usize,
    io_timeout_ms: u64,
    max_accepts: Option<u64>,
    check_config: bool,
}

impl CliOptions {
    fn from_env_and_args<I>(
        env_lookup: impl Fn(&str) -> Option<String>,
        args: I,
    ) -> Result<CliAction, String>
    where
        I: IntoIterator<Item = String>,
    {
        let mut opts = Self {
            runtime_dir: env_lookup("ELYSIAN_DM_RUNTIME_DIR")
                .unwrap_or_else(|| DEFAULT_RUNTIME_DIR.to_owned()),
            socket_name: env_lookup("ELYSIAN_DM_SOCKET_NAME")
                .unwrap_or_else(|| DEFAULT_SOCKET_NAME.to_owned()),
            vt: match env_lookup("ELYSIAN_DM_VT") {
                Some(raw) => raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid ELYSIAN_DM_VT: {raw}"))?,
                None => DEFAULT_VT,
            },
            greeter_bin: None,
            theme: env_lookup("ELYSIAN_GREETER_THEME").unwrap_or_else(|| DEFAULT_THEME.to_owned()),
            compositor: env_lookup("ELYSIAN_GREETER_COMPOSITOR"),
            session_dirs: Vec::new(),
            default_session: None,
            wallpaper: None,
            autologin_user: None,
            config_path: None,
            max_clients: MAX_CONCURRENT_CLIENTS,
            io_timeout_ms: DEFAULT_IO_TIMEOUT_MS,
            max_accepts: None,
            check_config: false,
        };

        let mut iter = args.into_iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--runtime-dir" => {
                    opts.runtime_dir = next_value(&mut iter, "--runtime-dir")?;
                }
                "--socket-name" => {
                    opts.socket_name = next_value(&mut iter, "--socket-name")?;
                }
                "--vt" => {
                    let raw = next_value(&mut iter, "--vt")?;
                    opts.vt = raw
                        .parse::<u32>()
                        .map_err(|_| format!("invalid --vt: {raw}"))?;
                }
                "--greeter-bin" => {
                    opts.greeter_bin = Some(next_value(&mut iter, "--greeter-bin")?);
                }
                "--theme" => {
                    opts.theme = next_value(&mut iter, "--theme")?;
                }
                "--compositor" => {
                    opts.compositor = Some(next_value(&mut iter, "--compositor")?);
                }
                "--session-dir" => {
                    opts.session_dirs
                        .push(next_value(&mut iter, "--session-dir")?);
                }
                "--default-session" => {
                    opts.default_session = Some(next_value(&mut iter, "--default-session")?);
                }
                "--wallpaper" => {
                    opts.wallpaper = Some(next_value(&mut iter, "--wallpaper")?);
                }
                "--autologin-user" => {
                    opts.autologin_user = Some(next_value(&mut iter, "--autologin-user")?);
                }
                "--config" => {
                    opts.config_path = Some(next_value(&mut iter, "--config")?);
                }
                "--max-clients" => {
                    let raw = next_value(&mut iter, "--max-clients")?;
                    opts.max_clients = raw
                        .parse::<usize>()
                        .map_err(|_| format!("invalid --max-clients: {raw}"))?;
                }
                "--io-timeout-ms" => {
                    let raw = next_value(&mut iter, "--io-timeout-ms")?;
                    opts.io_timeout_ms = raw
                        .parse::<u64>()
                        .map_err(|_| format!("invalid --io-timeout-ms: {raw}"))?;
                }
                "--max-accepts" => {
                    let raw = next_value(&mut iter, "--max-accepts")?;
                    let n = raw
                        .parse::<u64>()
                        .map_err(|_| format!("invalid --max-accepts: {raw}"))?;
                    if n == 0 {
                        return Err("--max-accepts must be >= 1".to_owned());
                    }
                    opts.max_accepts = Some(n);
                }
                "--check-config" => {
                    opts.check_config = true;
                }
                "--version" | "-V" => {
                    return Ok(CliAction::ExitMessage(format!(
                        "elysian-dm {}",
                        env!("CARGO_PKG_VERSION")
                    )));
                }
                "--help" | "-h" => {
                    return Ok(CliAction::ExitMessage(
                        "usage: elysian-dm [--runtime-dir DIR] [--socket-name NAME] [--vt N] [--greeter-bin PATH] [--theme NAME] [--compositor CMD] [--session-dir DIR] [--default-session ID] [--wallpaper PATH] [--autologin-user USER] [--config PATH] [--max-clients N] [--io-timeout-ms MS] [--max-accepts N] [--check-config] [--version]".to_owned(),
                    ));
                }
                other => return Err(format!("unknown argument: {other}")),
            }
        }

        opts.validate()?;
        Ok(CliAction::Run(opts))
    }

    fn validate(&self) -> Result<(), String> {
        let _ = validate_socket_path(&self.runtime_dir, &self.socket_name)?;
        if !is_valid_vt(self.vt) {
            return Err(format!("--vt out of range 1..=63: {}", self.vt));
        }
        if self.max_clients == 0 || self.max_clients > MAX_CONCURRENT_CLIENTS {
            return Err(format!(
                "--max-clients must be in 1..={MAX_CONCURRENT_CLIENTS}, got {}",
                self.max_clients
            ));
        }
        if !(MIN_IO_TIMEOUT_MS..=MAX_IO_TIMEOUT_MS).contains(&self.io_timeout_ms) {
            return Err(format!(
                "--io-timeout-ms must be in {MIN_IO_TIMEOUT_MS}..={MAX_IO_TIMEOUT_MS}, got {}",
                self.io_timeout_ms
            ));
        }
        if let Some(comp) = &self.compositor
            && !is_safe_exec_line(comp)
        {
            return Err("unsafe --compositor command line rejected".to_owned());
        }
        if let Some(def_sess) = &self.default_session
            && !is_valid_session_id(def_sess)
        {
            return Err(format!("invalid --default-session: {def_sess}"));
        }
        if let Some(user) = &self.autologin_user {
            if user == "root" {
                return Err("autologin for root is forbidden".to_owned());
            }
            if !elysian_dm::auth::is_valid_username(user) {
                return Err(format!("invalid --autologin-user: {user}"));
            }
        }
        if let Some(wp) = &self.wallpaper
            && !is_safe_wallpaper_path(wp)
        {
            return Err(format!("invalid --wallpaper path: {wp}"));
        }
        Ok(())
    }
}

fn is_safe_wallpaper_path(raw: &str) -> bool {
    raw.starts_with('/')
        && !raw.ends_with('/')
        && !raw.bytes().any(|b| b < 0x20 || b == 0x7f)
        && !raw.contains('\\')
        && !raw.contains("//")
        && !raw.contains("/./")
        && !raw.ends_with("/.")
        && !raw.split('/').any(|seg| seg == "..")
}

fn next_value(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    iter.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn load_config(path: Option<&str>) -> Result<DmConfig, String> {
    let Some(path) = path else {
        return Ok(DmConfig::default());
    };
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("failed to stat config {path}: {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!("config path is not a regular file: {path}"));
    }
    if meta.len() > MAX_CONFIG_BYTES as u64 {
        return Err(format!("config exceeds {MAX_CONFIG_BYTES} bytes: {path}"));
    }
    let text = fs::read_to_string(path).map_err(|e| format!("failed to read {path}: {e}"))?;
    parse_dm_config(&text).map_err(|e| format!("config error: {e}"))
}

fn build_state(opts: &CliOptions, cfg: &DmConfig) -> Result<DmState, String> {
    let mut state = DmState::new(opts.vt, opts.theme.clone());
    state.users_cfg = cfg.users.clone();
    for dir in &opts.session_dirs {
        let p = Path::new(dir);
        if p.exists() {
            let kind = if dir.contains("xsessions") {
                SessionKind::X11
            } else {
                SessionKind::Wayland
            };
            let found = scan_session_dir(p, kind).map_err(|e| e.to_string())?;
            state.sessions.extend(found);
        }
    }
    Ok(state)
}

fn run_daemon(opts: &CliOptions) -> Result<(), String> {
    let socket_path = validate_socket_path(&opts.runtime_dir, &opts.socket_name)?;
    let cfg = load_config(opts.config_path.as_deref())?;
    let state = build_state(opts, &cfg)?;

    if opts.check_config {
        println!(
            "elysian-dm: CONFIG_OK socket={socket_path} vt={} theme={} sessions={} max_clients={} max_sessions={MAX_SESSIONS} max_auth_attempts={MAX_AUTH_ATTEMPTS}",
            opts.vt,
            opts.theme,
            state.sessions.len(),
            opts.max_clients
        );
        return Ok(());
    }

    let runtime_dir = Path::new(&opts.runtime_dir);
    ensure_dir_no_symlink(runtime_dir)?;
    let full_socket = runtime_dir.join(&opts.socket_name);
    let listener = bind_unix_socket(&full_socket)?;
    let _guard = SocketCleanupGuard(&full_socket);
    let shared = Arc::new(SharedDmServer::new(state, opts.max_clients));
    serve_listener(
        listener,
        Duration::from_millis(opts.io_timeout_ms),
        shared,
        opts.max_accepts,
    )
}

fn main() -> ExitCode {
    let opts = match CliOptions::from_env_and_args(|k| env::var(k).ok(), env::args().skip(1)) {
        Ok(CliAction::Run(opts)) => opts,
        Ok(CliAction::ExitMessage(msg)) => {
            println!("{msg}");
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            eprintln!("elysian-dm: {msg}");
            return ExitCode::from(2);
        }
    };
    match run_daemon(&opts) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("elysian-dm: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_accepts_greeter_module_flags_and_rejects_bad_values() {
        let action = CliOptions::from_env_and_args(
            |k| match k {
                "ELYSIAN_DM_VT" => Some("3".to_owned()),
                _ => None,
            },
            [
                "--runtime-dir",
                "/run/elysian-dm",
                "--socket-name",
                "elysian-dm.sock",
                "--vt",
                "2",
                "--theme",
                "elysian-realm",
                "--compositor",
                "/usr/bin/elysian-kwin --wayland",
                "--session-dir",
                "/run/current-system/sw/share/wayland-sessions",
                "--default-session",
                "elysian-kwin",
                "--autologin-user",
                "alice",
                "--check-config",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .expect("valid cli");
        let CliAction::Run(opts) = action else {
            panic!("expected Run");
        };
        assert_eq!(opts.vt, 2);
        assert_eq!(opts.autologin_user.as_deref(), Some("alice"));
        assert!(run_daemon(&opts).is_ok());

        for bad in [
            vec!["--runtime-dir", "/tmp/dm"],
            vec!["--runtime-dir", "/nix/store/x"],
            vec!["--autologin-user", "root"],
            vec!["--compositor", "kwin; id"],
            vec!["--wallpaper", "relative/bg.png"],
            vec!["--wallpaper", "/share//bg.png"],
            vec!["--wallpaper", "/share/./bg.png"],
            vec!["--wallpaper", "/share/bg.png/."],
            vec!["--wallpaper", "/share/..\\bg.png"],
            vec!["--wallpaper", "/share/bad\nname.png"],
            vec!["--vt", "0"],
            vec!["--max-accepts", "0"],
            vec!["--max-clients", "0"],
        ] {
            assert!(
                CliOptions::from_env_and_args(|_| None, bad.into_iter().map(str::to_owned))
                    .is_err()
            );
        }

        let action = CliOptions::from_env_and_args(|_| None, ["--check-config".to_owned()])
            .expect("default cli");
        let CliAction::Run(defaults) = action else {
            panic!("expected Run");
        };
        assert_eq!(defaults.socket_name, "dm.sock");
        assert!(is_safe_wallpaper_path(
            "/run/current-system/sw/share/wallpapers/elysia.png"
        ));
    }
}
