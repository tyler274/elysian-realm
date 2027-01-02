//! `elysian-kwin` compositor daemon binary (`DAB-3669`, Milestone M66.4).
//!
//! Runs a KWin-parity Wayland workspace manager with optional headless mode,
//! declarative window-rules loading, effect ticking, rootless XWayland state
//! tracking, and a hardened Unix control IPC socket.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(unix)]
mod unix_main {
    use std::io::Write;
    use std::path::PathBuf;
    use std::thread;
    use std::time::Duration;

    use elysian_kwin::{
        ControlCommand, KwinError, MAX_IPC_LINE_BYTES, OutputInfo, Rect, RuleSet, Workspace,
        bind_hardened_unix_socket, execute_command_with_rules_dir, load_rules_file,
        read_bounded_line, validate_socket_path,
    };

    const POLL_INTERVAL: Duration = Duration::from_millis(16);
    const IO_TIMEOUT: Duration = Duration::from_secs(2);
    const ENV_WINDOW_RULES: &str = "ELYSIAN_KWIN_WINDOW_RULES";
    const ENV_WAYLAND_SOCKET: &str = "ELYSIAN_KWIN_WAYLAND_SOCKET";
    const ENV_CONTROL_SOCKET: &str = "ELYSIAN_KWIN_CONTROL_SOCKET";

    #[derive(Clone, Debug)]
    struct Config {
        wayland_socket: PathBuf,
        wayland_socket_explicit: bool,
        control_socket: PathBuf,
        control_socket_explicit: bool,
        rules_path: Option<PathBuf>,
        rules_dir: Option<PathBuf>,
        output_size: (u32, u32),
        headless: bool,
        check_config: bool,
        max_frames: Option<u64>,
    }

    impl Default for Config {
        fn default() -> Self {
            Self {
                wayland_socket: PathBuf::from("/run/elysian-kwin/wayland-0"),
                wayland_socket_explicit: false,
                control_socket: PathBuf::from("/run/elysian-kwin/control.sock"),
                control_socket_explicit: false,
                rules_path: None,
                rules_dir: None,
                output_size: (1920, 1080),
                headless: false,
                check_config: false,
                max_frames: None,
            }
        }
    }

    fn print_usage() {
        eprintln!(
            "usage: elysian-kwin [options]\n\
             options:\n\
               --wayland-socket <path>  Wayland listener Unix socket path\n\
               --control-socket <path>  control IPC Unix socket path\n\
               --rules <path>           declarative window rules file (INI or JSON)\n\
               --rules-dir <path>       directory confining reload-rules overrides\n\
               --outputs <WxH>          primary output logical size (default: 1920x1080)\n\
               --headless               run without binding a display backend\n\
               --check-config           validate configuration and rules, exit\n\
               --max-frames <N>         stop frame loop after N frames\n\
               -h, --help               show this help text"
        );
    }

    fn next_arg(args: &[String], idx: &mut usize, flag: &str) -> Result<String, KwinError> {
        *idx += 1;
        let val = args
            .get(*idx)
            .ok_or(KwinError::InvalidConfig("missing value for CLI flag"))?;
        if val.is_empty() || val.bytes().any(|b| b < 0x20 || b == 0x7f) {
            eprintln!("error: invalid value for {flag}");
            return Err(KwinError::InvalidConfig("CLI flag value rejected"));
        }
        Ok(val.clone())
    }

    fn parse_output_size(raw: &str) -> Result<(u32, u32), KwinError> {
        let (w_raw, h_raw) = raw
            .split_once('x')
            .or_else(|| raw.split_once('X'))
            .ok_or(KwinError::InvalidGeometry("output size must be WxH"))?;
        let w = w_raw
            .parse::<u32>()
            .map_err(|_| KwinError::InvalidGeometry("invalid output width"))?;
        let h = h_raw
            .parse::<u32>()
            .map_err(|_| KwinError::InvalidGeometry("invalid output height"))?;
        if w == 0 || h == 0 || w > 16_384 || h > 16_384 {
            return Err(KwinError::InvalidGeometry(
                "output dimensions out of bounds",
            ));
        }
        Ok((w, h))
    }

    fn parse_args() -> Result<Option<Config>, KwinError> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let mut cfg = Config::default();
        let mut i = 0usize;
        while i < args.len() {
            match args[i].as_str() {
                "-h" | "--help" => {
                    print_usage();
                    return Ok(None);
                }
                "--wayland-socket" => {
                    cfg.wayland_socket =
                        PathBuf::from(next_arg(&args, &mut i, "--wayland-socket")?);
                    cfg.wayland_socket_explicit = true;
                }
                "--control-socket" => {
                    cfg.control_socket =
                        PathBuf::from(next_arg(&args, &mut i, "--control-socket")?);
                    cfg.control_socket_explicit = true;
                }
                "--rules" => {
                    cfg.rules_path = Some(PathBuf::from(next_arg(&args, &mut i, "--rules")?));
                }
                "--rules-dir" => {
                    cfg.rules_dir = Some(PathBuf::from(next_arg(&args, &mut i, "--rules-dir")?));
                }
                "--outputs" => {
                    let raw = next_arg(&args, &mut i, "--outputs")?;
                    cfg.output_size = parse_output_size(&raw)?;
                }
                "--headless" => cfg.headless = true,
                "--check-config" => cfg.check_config = true,
                "--max-frames" => {
                    let raw = next_arg(&args, &mut i, "--max-frames")?;
                    let frames = raw
                        .parse::<u64>()
                        .map_err(|_| KwinError::InvalidConfig("invalid --max-frames value"))?;
                    cfg.max_frames = Some(frames);
                }
                other => {
                    eprintln!("error: unknown argument: {other}");
                    return Err(KwinError::InvalidConfig("unknown CLI flag"));
                }
            }
            i += 1;
        }
        Ok(Some(cfg))
    }

    fn apply_env_fallbacks(cfg: &mut Config, env_lookup: impl Fn(&str) -> Option<String>) {
        if !cfg.wayland_socket_explicit
            && let Some(val) = env_lookup(ENV_WAYLAND_SOCKET)
            && !val.is_empty()
        {
            cfg.wayland_socket = PathBuf::from(val);
        }
        if !cfg.control_socket_explicit
            && let Some(val) = env_lookup(ENV_CONTROL_SOCKET)
            && !val.is_empty()
        {
            cfg.control_socket = PathBuf::from(val);
        }
        if cfg.rules_path.is_none()
            && let Some(val) = env_lookup(ENV_WINDOW_RULES)
            && !val.is_empty()
        {
            cfg.rules_path = Some(PathBuf::from(val));
        }
    }

    pub fn run() -> Result<(), KwinError> {
        let Some(mut cfg) = parse_args()? else {
            return Ok(());
        };

        apply_env_fallbacks(&mut cfg, |k| std::env::var(k).ok());

        validate_socket_path(&cfg.wayland_socket)?;
        validate_socket_path(&cfg.control_socket)?;
        if cfg.wayland_socket == cfg.control_socket {
            return Err(KwinError::InvalidConfig(
                "wayland and control sockets must be distinct",
            ));
        }

        let rules = match &cfg.rules_path {
            Some(path) => load_rules_file(path)?,
            None => RuleSet::new(),
        };
        let output_name = if cfg.headless { "HEADLESS-1" } else { "DP-1" };
        let primary = OutputInfo::new(
            output_name,
            Rect::new(0, 0, cfg.output_size.0, cfg.output_size.1),
        )?;

        if cfg.check_config {
            println!(
                "OK CHECK_CONFIG output={}x{} rules={} headless={}",
                cfg.output_size.0,
                cfg.output_size.1,
                rules.len(),
                cfg.headless
            );
            return Ok(());
        }

        let mut workspace = Workspace::new(primary);
        let _ = workspace.reload_rules(rules)?;

        let (ctrl_listener, _ctrl_guard) = bind_hardened_unix_socket(&cfg.control_socket)?;
        let _wl_guard = if cfg.headless {
            None
        } else {
            let (_wl_listener, guard) = bind_hardened_unix_socket(&cfg.wayland_socket)?;
            Some(guard)
        };

        let mut should_quit = false;
        let mut frames = 0u64;
        while !should_quit {
            if let Some(limit) = cfg.max_frames
                && frames >= limit
            {
                break;
            }
            match ctrl_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
                    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                    let reply = match read_bounded_line(&mut stream, MAX_IPC_LINE_BYTES)
                        .and_then(|line| ControlCommand::parse_line(&line))
                    {
                        Ok(cmd) => execute_command_with_rules_dir(
                            &mut workspace,
                            cmd,
                            cfg.rules_path.as_deref(),
                            cfg.rules_dir.as_deref(),
                            &mut should_quit,
                        ),
                        Err(err) => format!("ERR {err}\n"),
                    };
                    let _ = stream.write_all(reply.as_bytes());
                    let _ = stream.flush();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(POLL_INTERVAL);
                }
                Err(_) => {
                    thread::sleep(POLL_INTERVAL);
                }
            }
            let _ = workspace.advance_frame(16);
            frames = frames.saturating_add(1);
        }

        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn env_fallbacks_preserve_explicit_cli_sockets() {
            let mut cfg = Config::default();
            apply_env_fallbacks(&mut cfg, |k| match k {
                ENV_WAYLAND_SOCKET => Some("/run/alt/wayland-1".to_owned()),
                ENV_CONTROL_SOCKET => Some("/run/alt/control.sock".to_owned()),
                ENV_WINDOW_RULES => Some("/etc/elysian-kwin/window-rules.json".to_owned()),
                _ => None,
            });
            assert_eq!(cfg.wayland_socket, PathBuf::from("/run/alt/wayland-1"));
            assert_eq!(cfg.control_socket, PathBuf::from("/run/alt/control.sock"));
            assert_eq!(
                cfg.rules_path,
                Some(PathBuf::from("/etc/elysian-kwin/window-rules.json"))
            );

            let mut explicit = Config {
                wayland_socket: PathBuf::from("/run/cli/wayland-0"),
                wayland_socket_explicit: true,
                control_socket: PathBuf::from("/run/cli/control.sock"),
                control_socket_explicit: true,
                ..Config::default()
            };
            apply_env_fallbacks(&mut explicit, |k| match k {
                ENV_WAYLAND_SOCKET => Some("/run/alt/wayland-1".to_owned()),
                ENV_CONTROL_SOCKET => Some("/run/alt/control.sock".to_owned()),
                _ => None,
            });
            assert_eq!(explicit.wayland_socket, PathBuf::from("/run/cli/wayland-0"));
            assert_eq!(
                explicit.control_socket,
                PathBuf::from("/run/cli/control.sock")
            );
        }
    }
}

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    match unix_main::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("elysian-kwin: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("elysian-kwin: unix platform required");
    std::process::ExitCode::FAILURE
}
