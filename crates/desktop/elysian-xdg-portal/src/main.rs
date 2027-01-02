//! Runnable CLI entrypoint for `elysian-xdg-portal` (`DAB-3677`, `M68.3`).

#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use elysian_xdg_portal::PortalBroker;
use elysian_xdg_portal::ipc::{
    DEFAULT_PORTAL_SOCKET, run_self_check, serve_socket, validate_socket_path,
};

struct CliArgs {
    socket: String,
    allowed_roots: Vec<PathBuf>,
    logind_socket: Option<PathBuf>,
    pipewire_socket: Option<String>,
    screencast_enabled: bool,
    audio_handoff_enabled: bool,
    max_requests: Option<usize>,
    check_config: bool,
    self_check: bool,
}

const FORBIDDEN_ALLOWED_ROOT_PREFIXES: [&str; 8] = [
    "/etc",
    "/boot",
    "/dev",
    "/proc",
    "/sys",
    "/rpool",
    "/root",
    "/var/lib/sbctl",
];

fn validate_allowed_root(raw: &str) -> Result<PathBuf, String> {
    if raw.is_empty()
        || !raw.starts_with('/')
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
        || raw.contains('\\')
        || raw.contains("//")
        || raw.contains("/./")
        || raw.ends_with("/.")
        || raw.split('/').any(|seg| seg == "..")
    {
        return Err(format!("unsafe --allowed-root: {raw}"));
    }
    let low = raw.to_ascii_lowercase();
    let norm = low.trim_end_matches('/');
    if norm.is_empty() {
        return Err("refusing filesystem root '/' as --allowed-root".to_string());
    }
    for forbidden in FORBIDDEN_ALLOWED_ROOT_PREFIXES {
        if norm == forbidden
            || (norm.len() > forbidden.len()
                && norm.starts_with(forbidden)
                && norm.as_bytes().get(forbidden.len()) == Some(&b'/'))
        {
            return Err(format!(
                "forbidden --allowed-root prefix {forbidden}: {raw}"
            ));
        }
    }
    Ok(PathBuf::from(raw))
}

fn parse_args<I>(mut args: I) -> Result<Option<CliArgs>, String>
where
    I: Iterator<Item = String>,
{
    let mut cfg = CliArgs {
        socket: DEFAULT_PORTAL_SOCKET.to_string(),
        allowed_roots: Vec::new(),
        logind_socket: None,
        pipewire_socket: None,
        screencast_enabled: true,
        audio_handoff_enabled: true,
        max_requests: None,
        check_config: false,
        self_check: false,
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!(
                    "Usage: elysian-xdg-portal [--socket PATH] [--allowed-root DIR] [--logind-socket PATH] [--pipewire-socket PATH] [--disable-screencast] [--disable-audio-handoff] [--max-requests N] [--check-config] [--self-check]"
                );
                return Ok(None);
            }
            "--version" | "-V" => {
                println!("elysian-xdg-portal {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--check-config" => cfg.check_config = true,
            "--self-check" => cfg.self_check = true,
            "--disable-screencast" => cfg.screencast_enabled = false,
            "--disable-audio-handoff" => cfg.audio_handoff_enabled = false,
            "--socket" => {
                let s = args
                    .next()
                    .ok_or_else(|| "missing value for --socket".to_string())?;
                validate_socket_path(&s).map_err(|e| e.to_string())?;
                cfg.socket = s;
            }
            "--allowed-root" => {
                let dir = args
                    .next()
                    .ok_or_else(|| "missing value for --allowed-root".to_string())?;
                cfg.allowed_roots.push(validate_allowed_root(&dir)?);
            }
            "--logind-socket" => {
                let s = args
                    .next()
                    .ok_or_else(|| "missing value for --logind-socket".to_string())?;
                validate_socket_path(&s).map_err(|e| e.to_string())?;
                cfg.logind_socket = Some(PathBuf::from(s));
            }
            "--pipewire-socket" => {
                let s = args
                    .next()
                    .ok_or_else(|| "missing value for --pipewire-socket".to_string())?;
                validate_socket_path(&s).map_err(|e| e.to_string())?;
                cfg.pipewire_socket = Some(s);
            }
            "--max-requests" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "missing value for --max-requests".to_string())?;
                let n = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-requests: {raw}"))?;
                cfg.max_requests = Some(n);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(Some(cfg))
}

fn main() -> ExitCode {
    let cfg = match parse_args(env::args().skip(1)) {
        Ok(Some(c)) => c,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("elysian-xdg-portal: {msg}");
            return ExitCode::from(2);
        }
    };
    if let Err(err) = validate_socket_path(&cfg.socket) {
        eprintln!("elysian-xdg-portal: {err}");
        return ExitCode::from(2);
    }
    if cfg.self_check {
        let report = run_self_check(&cfg.socket, &cfg.allowed_roots);
        println!("{}", report.to_json());
        return if report.ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    if cfg.check_config {
        println!(
            "elysian-xdg-portal config ok socket={} allowed_roots={} screencast={} audio_handoff={}",
            cfg.socket,
            cfg.allowed_roots.len(),
            cfg.screencast_enabled,
            cfg.audio_handoff_enabled,
        );
        return ExitCode::SUCCESS;
    }
    let mut broker = PortalBroker::new(cfg.allowed_roots, cfg.logind_socket);
    broker.screencast.configure_handoff(
        cfg.screencast_enabled,
        cfg.audio_handoff_enabled,
        cfg.pipewire_socket,
    );
    let socket_path = PathBuf::from(&cfg.socket);
    match serve_socket(
        &socket_path,
        &mut broker,
        cfg.max_requests,
        Duration::from_secs(2),
    ) {
        Ok(handled) => {
            println!("elysian-xdg-portal stopped requests={handled}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("elysian-xdg-portal: {err}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_root_validation_rejects_traversal_and_host_roots() {
        assert!(validate_allowed_root("/home/alice").is_ok());
        assert!(validate_allowed_root("/agents/elysian/host/work").is_ok());
        for bad in [
            "",
            "/",
            "relative/dir",
            "/tmp/../etc",
            "/boot/efi",
            "/etc/nixos",
            "/dev/null",
            "/PROC/self",
            "/sys/kernel",
            "/rpool/safe",
            "/root",
            "/root/downloads",
            "/var/lib/sbctl/keys",
            "/agents//double",
            "/agents/./dot",
            "/agents/sub/.",
            "/agents/back\\slash",
            "/agents/bad\nname",
        ] {
            assert!(
                validate_allowed_root(bad).is_err(),
                "expected reject for {bad:?}"
            );
        }
    }
}
