//! CLI exporter generating deterministic SVG, PPM, TUI (`80x24` / `120x40`),
//! and JSON manifest frames for `installer_ux_vm.py` (`DAB-683`).

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

use elysian_install_gui::layout::Viewport;
use elysian_install_gui::render::{
    render_frame_metadata_json, render_ppm_framebuffer, render_svg, render_tui_frame,
};
use elysian_install_gui::state::{InputEvent, InstallStep, InstallerState};

fn write_capture_suite(out_dir: &PathBuf) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("create out-dir failed: {e}"))?;

    let mut frame_entries: Vec<String> = Vec::new();
    let mut state = InstallerState::default();

    // Attempt selecting both locked ZPools to verify refusal banner & counter.
    state.step = InstallStep::DiskSafety;
    state.handle_event(InputEvent::SelectDisk(0), Viewport::WXGA_1X);
    state.handle_event(InputEvent::SelectDisk(1), Viewport::WXGA_1X);
    // Then select explicit scratch disk and configure valid masked passphrase.
    state.handle_event(InputEvent::SelectDisk(2), Viewport::WXGA_1X);
    state.set_passphrase_pair(b"elysia-correct-horse-123", b"elysia-correct-horse-123");
    let _ = state.acknowledge_selected_serial("ELYSIA-SCRATCH-01");

    for step in InstallStep::ALL {
        state.step = step;
        for vp in Viewport::ALL_CANONICAL {
            let tag = format!(
                "step{}_{}x{}@{}x",
                step.number(),
                vp.width,
                vp.height,
                vp.scale
            );
            let svg_name = format!("{tag}.svg");
            let ppm_name = format!("{tag}.ppm");
            fs::write(out_dir.join(&svg_name), render_svg(&state, vp))
                .map_err(|e| format!("write {svg_name} failed: {e}"))?;
            fs::write(
                out_dir.join(&ppm_name),
                render_ppm_framebuffer(&state, vp).to_ppm_bytes(),
            )
            .map_err(|e| format!("write {ppm_name} failed: {e}"))?;
            frame_entries.push(render_frame_metadata_json(&state, vp, &svg_name, &ppm_name));
        }

        // Emit TUI captures at 80x24 and 120x40.
        for (cols, rows) in [(80usize, 24usize), (120usize, 40usize)] {
            let tui_name = format!("step{}_tui_{}x{}.txt", step.number(), cols, rows);
            fs::write(
                out_dir.join(&tui_name),
                render_tui_frame(&state, cols, rows),
            )
            .map_err(|e| format!("write {tui_name} failed: {e}"))?;
        }
    }

    // Emit dedicated WCAG AAA High-Contrast DiskSafety frame with assistant drawer open.
    state.step = InstallStep::DiskSafety;
    state.handle_event(InputEvent::ToggleContrast, Viewport::WXGA_1X);
    state.handle_event(InputEvent::ToggleAssistant, Viewport::WXGA_1X);
    let aaa_svg = "step2_aaa_drawer_1280x800@1x.svg";
    let aaa_ppm = "step2_aaa_drawer_1280x800@1x.ppm";
    fs::write(out_dir.join(aaa_svg), render_svg(&state, Viewport::WXGA_1X))
        .map_err(|e| format!("write {aaa_svg} failed: {e}"))?;
    fs::write(
        out_dir.join(aaa_ppm),
        render_ppm_framebuffer(&state, Viewport::WXGA_1X).to_ppm_bytes(),
    )
    .map_err(|e| format!("write {aaa_ppm} failed: {e}"))?;
    frame_entries.push(render_frame_metadata_json(
        &state,
        Viewport::WXGA_1X,
        aaa_svg,
        aaa_ppm,
    ));

    let manifest = format!(
        "{{\"schema\":\"elysia-install-gui-manifest-v1\",\"frame_count\":{},\"frames\":[{}]}}\n",
        frame_entries.len(),
        frame_entries.join(","),
    );
    fs::write(out_dir.join("manifest.json"), manifest)
        .map_err(|e| format!("write manifest.json failed: {e}"))?;
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut out_dir = PathBuf::from("ux-captures");
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--out-dir" if i + 1 < args.len() => {
                out_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--help" | "-h" => {
                println!("Usage: elysia-install-gui [--out-dir DIR]");
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                process::exit(2);
            }
        }
    }

    if let Err(err) = write_capture_suite(&out_dir) {
        eprintln!("error: {err}");
        process::exit(1);
    }
    println!(
        "wrote deterministic UX capture suite to {}",
        out_dir.display()
    );
}
