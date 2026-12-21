//! Pure-Rust Wayland GUI (`elysia-ctr-gui`) sharing the `crate::ctr::state::CtrState`
//! OCI container, ZFS `DatasetLease`, and GPU/DMA-BUF P2P state model (`DAB-604`, `M8.7e`).
//!
//! Zero external GUI or C `libwayland` dependencies; inherits crate-level
//! `#![forbid(unsafe_code)]`.

pub mod client;
#[cfg(kani)]
pub mod kani_proofs;
pub mod render;
pub mod scene;
pub mod theme;
pub mod wayland;

use crate::ctr::state::{CtrKey, CtrState, CtrTab};
use crate::ctr_gui::render::{Framebuffer, rasterize_scene};
use crate::ctr_gui::scene::{GuiConfig, GuiFrame, build_scene, hit_test_tab};
use crate::ctr_gui::theme::Theme;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

/// Validated Wayland compositor socket configuration from environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaylandEndpoint {
    pub display: String,
    pub runtime_dir: PathBuf,
    pub socket_path: PathBuf,
}

/// Validates `WAYLAND_DISPLAY` and `XDG_RUNTIME_DIR` fail-closed.
pub fn resolve_wayland_endpoint(
    wayland_display: Option<&str>,
    xdg_runtime_dir: Option<&str>,
) -> Result<WaylandEndpoint, String> {
    let display = wayland_display
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "WAYLAND_DISPLAY is not set (use `--headless` for deterministic scene/framebuffer output)"
                .to_string()
        })?;
    if display.contains("..") || display.contains('\0') {
        return Err(format!("invalid WAYLAND_DISPLAY: {display:?}"));
    }

    let runtime_raw = xdg_runtime_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "XDG_RUNTIME_DIR is not set".to_string())?;
    let runtime_dir = PathBuf::from(runtime_raw);
    if !runtime_dir.is_absolute() {
        return Err(format!("XDG_RUNTIME_DIR must be absolute: {runtime_raw:?}"));
    }

    let disp_path = PathBuf::from(display);
    let socket_path = if disp_path.is_absolute() {
        disp_path
    } else {
        runtime_dir.join(display)
    };
    Ok(WaylandEndpoint {
        display: display.to_string(),
        runtime_dir,
        socket_path,
    })
}

/// Convenience wrapper reading `WAYLAND_DISPLAY` and `XDG_RUNTIME_DIR`.
pub fn resolve_wayland_endpoint_from_env() -> Result<WaylandEndpoint, String> {
    let wd = env::var("WAYLAND_DISPLAY").ok();
    let rt = env::var("XDG_RUNTIME_DIR").ok();
    resolve_wayland_endpoint(wd.as_deref(), rt.as_deref())
}

/// Drives a pointer click at logical `(x, y)` onto `state` using the scene layout.
pub fn handle_pointer_click(
    state: &mut CtrState,
    cfg: &GuiConfig,
    x: u32,
    y: u32,
) -> Option<CtrTab> {
    if let Some(tab) = hit_test_tab(cfg, x, y) {
        state.tab = tab;
        state.handle_key(CtrKey::Enter);
        return Some(tab);
    }
    None
}

/// Renders one deterministic scene + ARGB8888 `wl_shm` software framebuffer.
pub fn render_headless(
    state: &CtrState,
    cfg: &GuiConfig,
    high_contrast: bool,
) -> (GuiFrame, Framebuffer) {
    let theme = if high_contrast {
        Theme::high_contrast()
    } else {
        Theme::elysia_crystalline()
    };
    let frame = build_scene(state, cfg, &theme);
    let fb = rasterize_scene(&frame, cfg.scale, &theme);
    (frame, fb)
}

/// Minimal CLI entry point for `src/bin/elysia-ctr-gui.rs`.
pub fn run_gui_from_env() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut headless = false;
    let mut high_contrast = false;
    let mut width: u32 = 960;
    let mut height: u32 = 600;
    let mut scale: u32 = 1;
    let mut initial_tab = CtrTab::Containers;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--headless" | "--preview" => headless = true,
            "--high-contrast" | "--wcag-aaa" => high_contrast = true,
            "--width" if i + 1 < args.len() => {
                i += 1;
                match args[i].parse::<u32>() {
                    Ok(v) if (240..=3840).contains(&v) => width = v,
                    _ => {
                        eprintln!("elysia-ctr-gui: invalid --width (expected 240..=3840)");
                        return ExitCode::from(2);
                    }
                }
            }
            "--height" if i + 1 < args.len() => {
                i += 1;
                match args[i].parse::<u32>() {
                    Ok(v) if (160..=2160).contains(&v) => height = v,
                    _ => {
                        eprintln!("elysia-ctr-gui: invalid --height (expected 160..=2160)");
                        return ExitCode::from(2);
                    }
                }
            }
            "--scale" if i + 1 < args.len() => {
                i += 1;
                match args[i].parse::<u32>() {
                    Ok(v) if (1..=3).contains(&v) => scale = v,
                    _ => {
                        eprintln!("elysia-ctr-gui: invalid --scale (expected 1..=3)");
                        return ExitCode::from(2);
                    }
                }
            }
            "--tab" if i + 1 < args.len() => {
                i += 1;
                initial_tab = match args[i].as_str() {
                    "containers" => CtrTab::Containers,
                    "leases" => CtrTab::Leases,
                    "gpus" => CtrTab::Gpus,
                    "spec" => CtrTab::Spec,
                    other => {
                        eprintln!("elysia-ctr-gui: unknown --tab `{other}`");
                        return ExitCode::from(2);
                    }
                };
            }
            "--help" | "-h" => {
                println!(
                    "elysia-ctr-gui [--headless] [--high-contrast] [--width N] [--height N] [--scale 1..3] [--tab containers|leases|gpus|spec]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("elysia-ctr-gui: unknown argument `{other}`");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let mut state = CtrState::preview_default();
    state.tab = initial_tab;
    let cfg = GuiConfig::new(width, height, scale);

    if headless {
        let (frame, fb) = render_headless(&state, &cfg, high_contrast);
        let digest = fb.fnv1a_digest();
        println!(
            "{{\"schema\":\"elysia-ctr-gui/v1\",\"mode\":\"headless-preview\",\"width\":{},\"height\":{},\"scale\":{},\"fb_width\":{},\"fb_height\":{},\"high_contrast\":{},\"tab\":\"{}\",\"nodes\":{},\"framebuffer_fnv1a\":\"{digest:016x}\",\"wayland_title\":\"{}\"}}",
            frame.width,
            frame.height,
            cfg.scale,
            fb.width,
            fb.height,
            high_contrast,
            initial_tab.title(),
            frame.nodes.len(),
            frame.title
        );
        return ExitCode::SUCCESS;
    }

    match resolve_wayland_endpoint_from_env() {
        Ok(ep) => {
            if !ep.socket_path.exists() {
                eprintln!(
                    "elysia-ctr-gui: Wayland socket not found at `{}` (use `--headless` for preview)",
                    ep.socket_path.display()
                );
                return ExitCode::FAILURE;
            }
            match client::connect_unix(&ep)
                .and_then(|mut c| c.run_event_loop(&mut state, &mut { cfg }, high_contrast))
            {
                Ok(()) => ExitCode::SUCCESS,
                Err(msg) => {
                    eprintln!("elysia-ctr-gui: {msg}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(msg) => {
            eprintln!("elysia-ctr-gui: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oci::ContainerState;

    #[test]
    fn wayland_endpoint_validation_fails_closed() {
        assert!(resolve_wayland_endpoint(None, Some("/run/user/1000")).is_err());
        assert!(resolve_wayland_endpoint(Some("../evil"), Some("/run/user/1000")).is_err());
        assert!(resolve_wayland_endpoint(Some("wayland-0"), Some("relative/dir")).is_err());
        assert!(resolve_wayland_endpoint(Some("wayland-0"), None).is_err());
        let ok = resolve_wayland_endpoint(Some("wayland-0"), Some("/run/user/1000")).unwrap();
        assert_eq!(ok.socket_path, PathBuf::from("/run/user/1000/wayland-0"));
    }

    #[test]
    fn deterministic_headless_render_and_tab_click_parity() {
        let mut state = CtrState::preview_default();
        let cfg = GuiConfig::new(800, 500, 1);

        let f1 = build_scene(&state, &cfg, &Theme::elysia_crystalline());
        let f2 = build_scene(&state, &cfg, &Theme::elysia_crystalline());
        assert_eq!(f1, f2);

        if !cfg!(miri) {
            let (_, fb1) = render_headless(&state, &cfg, false);
            let (_, fb2) = render_headless(&state, &cfg, false);
            assert_eq!(fb1.fnv1a_digest(), fb2.fnv1a_digest());
            let (_, fb_hc) = render_headless(&state, &cfg, true);
            assert_ne!(fb1.fnv1a_digest(), fb_hc.fnv1a_digest());
        } else {
            let mut small = f1.clone();
            small.width = 48;
            small.height = 32;
            let mut small_hc = build_scene(&state, &cfg, &Theme::high_contrast());
            small_hc.width = 48;
            small_hc.height = 32;
            let fb1 = rasterize_scene(&small, 1, &Theme::elysia_crystalline());
            let fb2 = rasterize_scene(&small_hc, 1, &Theme::high_contrast());
            assert_ne!(fb1.fnv1a_digest(), fb2.fnv1a_digest());
        }

        // Clicking tab 2 switches to Leases tab using shared CtrState model.
        let clicked = handle_pointer_click(&mut state, &cfg, 250, 56);
        assert_eq!(clicked, Some(CtrTab::Leases));
        assert_eq!(state.tab, CtrTab::Leases);
        let f_leases = build_scene(&state, &cfg, &Theme::elysia_crystalline());
        assert_ne!(f1, f_leases);
        assert!(
            f_leases
                .nodes
                .iter()
                .any(|n| n.text.as_deref().is_some_and(|t| t.contains("lease")))
        );
    }

    #[test]
    fn shared_lease_delete_guard_and_zero_secret_display() {
        let mut state = CtrState::preview_default();
        let cfg = GuiConfig::new(960, 600, 1);
        let forbidden = [
            "password",
            "passphrase",
            "raw_key",
            "key_material",
            "secret",
        ];

        for tab in CtrTab::ALL {
            state.tab = tab;
            let frame = build_scene(&state, &cfg, &Theme::elysia_crystalline());
            for node in &frame.nodes {
                if let Some(txt) = &node.text {
                    let lower = txt.to_ascii_lowercase();
                    for word in forbidden {
                        assert!(!lower.contains(word), "leaked `{word}` in {tab:?}");
                    }
                }
            }
        }

        // Container 0 (Running) and 1 (Stopped w/ active lease) refuse delete via shared CtrState.
        state.tab = CtrTab::Containers;
        state.handle_key(CtrKey::Delete);
        assert!(!state.confirm_delete);
        state.handle_key(CtrKey::Down);
        state.handle_key(CtrKey::Delete);
        assert!(!state.confirm_delete);
        state.handle_key(CtrKey::Down);
        state.handle_key(CtrKey::Delete);
        assert!(state.confirm_delete);
        state.handle_key(CtrKey::Char('y'));
        assert_eq!(state.snapshot.containers[2].state, ContainerState::Deleted);
        let modal_gone = build_scene(&state, &cfg, &Theme::elysia_crystalline());
        assert!(!modal_gone.confirm_modal_open);
    }

    #[test]
    fn hidpi_scale_produces_exact_pixel_dimensions() {
        let state = CtrState::preview_default();
        let (base_w, base_h, max_s) = if cfg!(miri) {
            (32, 24, 2)
        } else {
            (320, 200, 3)
        };
        for scale in 1..=max_s {
            let mut frame = build_scene(
                &state,
                &GuiConfig::new(320, 200, scale),
                &Theme::elysia_crystalline(),
            );
            frame.width = base_w;
            frame.height = base_h;
            let fb = rasterize_scene(&frame, scale, &Theme::elysia_crystalline());
            assert_eq!(fb.width, base_w * scale);
            assert_eq!(fb.height, base_h * scale);
        }
    }
}
