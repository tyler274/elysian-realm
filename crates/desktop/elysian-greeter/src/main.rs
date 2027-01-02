//! `elysian-greeter` binary entrypoint (`DAB-3664`, Milestone M65.2).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use elysian_greeter::ipc::{
    DEFAULT_DM_SOCKET_PATH, DEFAULT_DM_TIMEOUT, run_self_check, validate_dm_socket_path,
};
use elysian_greeter::render::{GlyphAtlas, build_draw_list, verify_draw_list};
use elysian_greeter::state::{GreeterState, SessionItem, UserItem, compute_layout};
use elysian_greeter::theme::{ThemeManifest, load_theme_dir};

fn print_help() {
    println!(
        "elysian-greeter - zero-Qt/QML greeter UI engine\n\
         \n\
         Usage: elysian-greeter [OPTIONS]\n\
         \n\
         Options:\n\
         \x20 --dm-socket PATH      elysian-dm Unix socket ({DEFAULT_DM_SOCKET_PATH})\n\
         \x20 --theme-dir PATH      Sandboxed theme directory containing theme.toml\n\
         \x20 --width N             Viewport width in pixels (default: 1920)\n\
         \x20 --height N            Viewport height in pixels (default: 1080)\n\
         \x20 --scale-percent N     HiDPI scale factor 100..=300 (default: 100)\n\
         \x20 --vulkan              Prefer Vulkan rendering backend\n\
         \x20 --no-vulkan           Disable Vulkan backend (software fallback)\n\
         \x20 --high-contrast       Enable high-contrast accessibility palette\n\
         \x20 --headless-verify     Emit and verify one headless frame without display\n\
         \x20 --self-check          Emit structured JSON headless self-check report\n\
         \x20 --check-config        Validate socket path and theme manifest then exit\n\
         \x20 -h, --help            Show this help text"
    );
}

fn next_arg(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_u32_arg(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<u32, String> {
    let raw = next_arg(args, flag)?;
    raw.parse::<u32>()
        .map_err(|_| format!("invalid integer for {flag}: {raw}"))
}

fn parse_u16_arg(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<u16, String> {
    let raw = next_arg(args, flag)?;
    raw.parse::<u16>()
        .map_err(|_| format!("invalid integer for {flag}: {raw}"))
}

struct CliConfig {
    dm_socket: PathBuf,
    theme_dir: Option<PathBuf>,
    width: u32,
    height: u32,
    scale_percent: u16,
    vulkan_enabled: bool,
    high_contrast: bool,
    headless_verify: bool,
    self_check: bool,
    check_config: bool,
    show_help: bool,
}

fn parse_bool_env(name: &str, raw: &str) -> Result<bool, String> {
    match raw {
        "1" | "true" | "TRUE" | "yes" => Ok(true),
        "0" | "false" | "FALSE" | "no" => Ok(false),
        other => Err(format!("invalid {name} value: {other}")),
    }
}

fn parse_args_from<I>(
    env_lookup: impl Fn(&str) -> Option<String>,
    args: I,
) -> Result<CliConfig, String>
where
    I: IntoIterator<Item = String>,
{
    let dm_socket = env_lookup("ELYSIAN_DM_SOCKET_PATH")
        .filter(|s| !s.is_empty())
        .map_or_else(|| PathBuf::from(DEFAULT_DM_SOCKET_PATH), PathBuf::from);
    let vulkan_enabled = match env_lookup("ELYSIAN_GREETER_VULKAN") {
        Some(raw) if !raw.is_empty() => parse_bool_env("ELYSIAN_GREETER_VULKAN", &raw)?,
        _ => true,
    };
    let mut cfg = CliConfig {
        dm_socket,
        theme_dir: None,
        width: 1920,
        height: 1080,
        scale_percent: 100,
        vulkan_enabled,
        high_contrast: false,
        headless_verify: false,
        self_check: false,
        check_config: false,
        show_help: false,
    };

    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "-h" | "--help" => cfg.show_help = true,
            "--dm-socket" => cfg.dm_socket = PathBuf::from(next_arg(&mut args, &flag)?),
            "--theme-dir" => cfg.theme_dir = Some(PathBuf::from(next_arg(&mut args, &flag)?)),
            "--width" => cfg.width = parse_u32_arg(&mut args, &flag)?,
            "--height" => cfg.height = parse_u32_arg(&mut args, &flag)?,
            "--scale-percent" => cfg.scale_percent = parse_u16_arg(&mut args, &flag)?,
            "--vulkan" => cfg.vulkan_enabled = true,
            "--no-vulkan" => cfg.vulkan_enabled = false,
            "--high-contrast" => cfg.high_contrast = true,
            "--headless-verify" => cfg.headless_verify = true,
            "--self-check" => cfg.self_check = true,
            "--check-config" => cfg.check_config = true,
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(cfg)
}

fn parse_args() -> Result<CliConfig, String> {
    parse_args_from(|k| env::var(k).ok(), env::args().skip(1))
}

fn main() -> ExitCode {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("elysian-greeter: {msg}");
            return ExitCode::from(2);
        }
    };
    if cfg.show_help {
        print_help();
        return ExitCode::SUCCESS;
    }
    if let Err(err) = validate_dm_socket_path(&cfg.dm_socket) {
        eprintln!("elysian-greeter: {err}");
        return ExitCode::from(2);
    }
    let theme = match cfg.theme_dir.as_deref() {
        Some(dir) => match load_theme_dir(dir) {
            Ok(t) => t,
            Err(err) => {
                eprintln!("elysian-greeter: {err}");
                return ExitCode::from(2);
            }
        },
        None => ThemeManifest::elysian_default(),
    };
    if cfg.self_check {
        let report = run_self_check(
            &cfg.dm_socket,
            &theme,
            cfg.width,
            cfg.height,
            cfg.scale_percent,
            cfg.high_contrast,
        );
        println!("{}", report.to_json());
        return if report.ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    if cfg.check_config {
        println!(
            "elysian-greeter: config valid (theme={}, socket={}, vulkan={})",
            theme.name,
            cfg.dm_socket.display(),
            cfg.vulkan_enabled
        );
        return ExitCode::SUCCESS;
    }
    if cfg.headless_verify {
        let mut state = GreeterState::new(
            vec![UserItem {
                username: "elysian".to_string(),
                display_name: "Elysian User".to_string(),
            }],
            vec![SessionItem {
                id: "elysian-kwin".to_string(),
                label: "Elysian KWin (Wayland)".to_string(),
            }],
        );
        state.set_high_contrast(cfg.high_contrast);
        let layout = compute_layout(cfg.width, cfg.height, cfg.scale_percent);
        let atlas = GlyphAtlas::build_ascii(theme.font_size_px);
        let list = build_draw_list(&state, &theme, &layout);
        if let Err(msg) = verify_draw_list(&list) {
            eprintln!("elysian-greeter: headless verify failed: {msg}");
            return ExitCode::FAILURE;
        }
        println!(
            "elysian-greeter: headless verify OK (commands={}, glyphs={}, scale={}%, vulkan={}, timeout_ms={})",
            list.commands.len(),
            atlas.entries.len(),
            layout.scale_percent,
            cfg.vulkan_enabled,
            DEFAULT_DM_TIMEOUT.as_millis()
        );
        return ExitCode::SUCCESS;
    }

    println!(
        "elysian-greeter: initialized (theme={}, dm_socket={}, vulkan={})",
        theme.name,
        cfg.dm_socket.display(),
        cfg.vulkan_enabled
    );
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_fallbacks_and_cli_overrides_work() {
        let cfg = parse_args_from(
            |k| match k {
                "ELYSIAN_DM_SOCKET_PATH" => Some("/run/custom-dm/dm.sock".to_owned()),
                "ELYSIAN_GREETER_VULKAN" => Some("0".to_owned()),
                _ => None,
            },
            Vec::<String>::new(),
        )
        .expect("env fallback");
        assert_eq!(cfg.dm_socket, PathBuf::from("/run/custom-dm/dm.sock"));
        assert!(!cfg.vulkan_enabled);

        let overridden = parse_args_from(
            |k| match k {
                "ELYSIAN_DM_SOCKET_PATH" => Some("/run/custom-dm/dm.sock".to_owned()),
                "ELYSIAN_GREETER_VULKAN" => Some("0".to_owned()),
                _ => None,
            },
            [
                "--dm-socket".to_owned(),
                "/run/elysian-dm/dm.sock".to_owned(),
                "--vulkan".to_owned(),
            ],
        )
        .expect("cli override");
        assert_eq!(
            overridden.dm_socket,
            PathBuf::from("/run/elysian-dm/dm.sock")
        );
        assert!(overridden.vulkan_enabled);

        let invalid = parse_args_from(
            |k| match k {
                "ELYSIAN_GREETER_VULKAN" => Some("maybe".to_owned()),
                _ => None,
            },
            Vec::<String>::new(),
        );
        assert!(invalid.is_err());
    }
}
