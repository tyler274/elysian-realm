//! CLI entrypoint for `elysian-vodka-check`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::ExitCode;

use elysian_vodka_check::{
    GpuVendor, MountMode, RECOMMENDED_MAX_MAP_COUNT, RECOMMENDED_NOFILE, ReadinessInput,
    evaluate_readiness,
    gui_launch::{
        FrameBudget, ModProfile, ModProfileEntry, SDL3_MIN_VERSION_STR, Sdl3RuntimeInput,
        VODKA_MIN_VERSION_STR, VodkaGuiLaunchInput, evaluate_frame_pacing, evaluate_sdl3_runtime,
        evaluate_vodka_gui_launch, validate_mod_profile, verify_mod_profile_digests,
    },
    parse_sha256sums, parse_vulkaninfo_text, sha256_bytes, validate_mount_policy,
    verify_sha256_bytes,
};

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn cmd_self_test() -> ExitCode {
    let abc = sha256_bytes(b"abc");
    let ok_digest = abc
        == [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
    let sw_rejected = !evaluate_readiness(&ReadinessInput {
        has_x86_64_v3_avx2: true,
        vram_bytes: 16 * 1024 * 1024 * 1024,
        vendor: GpuVendor::Software,
        device_name: "llvmpipe".to_owned(),
        is_software_renderer: true,
        has_sync2: true,
        has_descriptor_indexing: true,
        has_mesh_shader: true,
        has_subgroup_size_control: true,
        subgroup_min_size: 32,
        subgroup_max_size: 32,
        has_dxr_rt_pipeline: false,
        has_dxr_accel_struct: false,
        has_ntsync: true,
        max_map_count: RECOMMENDED_MAX_MAP_COUNT,
        nofile_limit: RECOMMENDED_NOFILE,
    })
    .ready;
    let traversal_rejected = parse_sha256sums(
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  ../escape\n",
    )
    .is_err();
    let rw_game_rejected =
        validate_mount_policy("/games/title", MountMode::ReadWrite, &[]).is_err();
    let ssh_rejected = validate_mount_policy(
        "/games/title",
        MountMode::ReadOnly,
        &[("/home/user/.ssh", MountMode::ReadOnly)],
    )
    .is_err();

    let gui_ok = evaluate_vodka_gui_launch(&VodkaGuiLaunchInput {
        vodka_version: VODKA_MIN_VERSION_STR.to_owned(),
        game_dir: "/games/title".to_owned(),
        game_dir_mode: MountMode::ReadOnly,
        save_dir: "/games/title-saves".to_owned(),
        profile_dir: "/profiles/default".to_owned(),
        extra_mounts: vec![("/usr".to_owned(), MountMode::ReadOnly)],
        wayland_display: Some("wayland-0".to_owned()),
        x11_display: None,
        has_ntsync: true,
        bwrap_unshare_all: true,
        bwrap_die_with_parent: true,
        bwrap_new_session: true,
        no_new_privs: true,
    })
    .ok;
    let sdl3_ok = evaluate_sdl3_runtime(&Sdl3RuntimeInput {
        sdl_version: SDL3_MIN_VERSION_STR.to_owned(),
        video_driver_env: "wayland,x11".to_owned(),
        wayland_display: Some("wayland-0".to_owned()),
        xdg_runtime_dir: Some("/run/user/1000".to_owned()),
        has_vulkan_wsi_wayland: true,
        has_hidraw_uaccess: true,
        require_wayland_primary: true,
    })
    .ok;
    let pacing_ok =
        evaluate_frame_pacing(&[16_600, 16_700, 16_650, 16_680], &FrameBudget::fps_60()).ok;
    let mod_profile_ok = validate_mod_profile(&ModProfile {
        name: "default".to_owned(),
        profile_dir: "/profiles/default".to_owned(),
        game_dir: "/games/title".to_owned(),
        save_dir: "/games/title-saves".to_owned(),
        read_only_overlay: true,
        entries: vec![ModProfileEntry {
            rel_path: "mods/example.pak".to_owned(),
            expected_sha256: abc,
        }],
    })
    .is_ok();

    let all_ok = ok_digest
        && sw_rejected
        && traversal_rejected
        && rw_game_rejected
        && ssh_rejected
        && gui_ok
        && sdl3_ok
        && pacing_ok
        && mod_profile_ok;
    println!(
        "{{\"schema\":\"elysian-vodka-check/v1\",\"self_test\":\"{}\",\"sha256_kat\":{ok_digest},\"sw_rejected\":{sw_rejected},\"traversal_rejected\":{traversal_rejected},\"rw_game_rejected\":{rw_game_rejected},\"ssh_rejected\":{ssh_rejected},\"gui_launch_ok\":{gui_ok},\"sdl3_ok\":{sdl3_ok},\"frame_pacing_ok\":{pacing_ok},\"mod_profile_ok\":{mod_profile_ok}}}",
        if all_ok { "ok" } else { "fail" }
    );
    if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn cmd_parse_vulkaninfo(args: &[String]) -> ExitCode {
    let text = if let Some(pos) = args.iter().position(|a| a == "--file") {
        let Some(path) = args.get(pos + 1) else {
            eprintln!("error: --file requires a path");
            return ExitCode::from(2);
        };
        match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: failed to read {path}: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        let mut buf = String::new();
        if let Err(e) = io::stdin().read_to_string(&mut buf) {
            eprintln!("error: failed to read stdin: {e}");
            return ExitCode::FAILURE;
        }
        buf
    };
    let s = parse_vulkaninfo_text(&text);
    let rep = evaluate_readiness(&ReadinessInput {
        has_x86_64_v3_avx2: true,
        vram_bytes: s.vram_bytes,
        vendor: s.vendor,
        device_name: s.device_name.clone(),
        is_software_renderer: s.is_software_renderer,
        has_sync2: s.has_sync2,
        has_descriptor_indexing: s.has_descriptor_indexing,
        has_mesh_shader: s.has_mesh_shader,
        has_subgroup_size_control: s.has_subgroup_size_control,
        subgroup_min_size: s.subgroup_min_size,
        subgroup_max_size: s.subgroup_max_size,
        has_dxr_rt_pipeline: s.has_dxr_rt_pipeline,
        has_dxr_accel_struct: s.has_dxr_accel_struct,
        has_ntsync: Path::new("/dev/ntsync").exists(),
        max_map_count: fs::read_to_string("/proc/sys/vm/max_map_count")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0),
        nofile_limit: 0,
    });
    let fails: Vec<String> = rep.failures.iter().map(|f| format!("\"{f:?}\"")).collect();
    println!(
        "{{\"schema\":\"elysian-vodka-check/v1\",\"device_name\":\"{}\",\"vendor\":\"{:?}\",\"is_software_renderer\":{},\"vram_bytes\":{},\"ready\":{},\"dxr_ready\":{},\"failures\":[{}]}}",
        escape_json(&s.device_name),
        s.vendor,
        s.is_software_renderer,
        s.vram_bytes,
        rep.ready,
        rep.dxr_ready,
        fails.join(",")
    );
    ExitCode::SUCCESS
}

fn cmd_verify_sha256sums(args: &[String]) -> ExitCode {
    if args.len() != 2 {
        eprintln!("usage: elysian-vodka-check verify-sha256sums <MANIFEST> <ROOT_DIR>");
        return ExitCode::from(2);
    }
    let manifest_text = match fs::read_to_string(&args[0]) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to read manifest {}: {e}", args[0]);
            return ExitCode::FAILURE;
        }
    };
    let entries = match parse_sha256sums(&manifest_text) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: invalid manifest: {e:?}");
            return ExitCode::FAILURE;
        }
    };
    let root = match fs::canonicalize(&args[1]) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: failed to canonicalize root {}: {e}", args[1]);
            return ExitCode::FAILURE;
        }
    };
    for entry in &entries {
        let joined = root.join(&entry.rel_path);
        let canon = match fs::canonicalize(&joined) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("error: missing entry {}: {e}", entry.rel_path);
                return ExitCode::FAILURE;
            }
        };
        if !canon.starts_with(&root) {
            eprintln!("error: symlink escape rejected for {}", entry.rel_path);
            return ExitCode::FAILURE;
        }
        let data = match fs::read(&canon) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("error: failed to read {}: {e}", entry.rel_path);
                return ExitCode::FAILURE;
            }
        };
        if let Err(e) = verify_sha256_bytes(&entry.digest, &data) {
            eprintln!("error: digest mismatch for {}: {e:?}", entry.rel_path);
            return ExitCode::FAILURE;
        }
    }
    println!(
        "{{\"schema\":\"elysian-vodka-check/v1\",\"verify_sha256sums\":\"ok\",\"entries\":{}}}",
        entries.len()
    );
    ExitCode::SUCCESS
}

fn cmd_check_mounts(args: &[String]) -> ExitCode {
    let mut game_dir: Option<String> = None;
    let mut extras: Vec<(String, MountMode)> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--game-dir" => {
                let Some(p) = args.get(i + 1) else {
                    eprintln!("error: --game-dir requires a path");
                    return ExitCode::from(2);
                };
                game_dir = Some(p.clone());
                i += 2;
            }
            "--ro" => {
                let Some(p) = args.get(i + 1) else {
                    eprintln!("error: --ro requires a path");
                    return ExitCode::from(2);
                };
                extras.push((p.clone(), MountMode::ReadOnly));
                i += 2;
            }
            "--rw" => {
                let Some(p) = args.get(i + 1) else {
                    eprintln!("error: --rw requires a path");
                    return ExitCode::from(2);
                };
                extras.push((p.clone(), MountMode::ReadWrite));
                i += 2;
            }
            other => {
                eprintln!("error: unknown argument {other}");
                return ExitCode::from(2);
            }
        }
    }
    let Some(gd) = game_dir else {
        eprintln!("error: --game-dir is required");
        return ExitCode::from(2);
    };
    let borrowed: Vec<(&str, MountMode)> = extras.iter().map(|(p, m)| (p.as_str(), *m)).collect();
    match validate_mount_policy(&gd, MountMode::ReadOnly, &borrowed) {
        Ok(()) => {
            println!("{{\"schema\":\"elysian-vodka-check/v1\",\"mount_policy\":\"ok\"}}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: mount policy rejected: {e:?}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_check_gui_launch(args: &[String]) -> ExitCode {
    let mut vodka_version = String::new();
    let mut game_dir = String::new();
    let mut save_dir = String::new();
    let mut profile_dir = String::new();
    let mut wayland_display: Option<String> = None;
    let mut x11_display: Option<String> = None;
    let mut sdl_version: Option<String> = None;
    let mut video_driver_env = "wayland,x11".to_owned();
    let mut xdg_runtime_dir: Option<String> = None;
    let mut has_ntsync = true;
    let mut has_vulkan_wsi_wayland = true;
    let mut has_hidraw_uaccess = true;
    let mut i = 0;
    while i < args.len() {
        let next = |idx: usize, flag: &str| -> Result<String, ExitCode> {
            args.get(idx + 1).cloned().ok_or_else(|| {
                eprintln!("error: {flag} requires a value");
                ExitCode::from(2)
            })
        };
        match args[i].as_str() {
            "--vodka-version" => match next(i, "--vodka-version") {
                Ok(v) => {
                    vodka_version = v;
                    i += 2;
                }
                Err(code) => return code,
            },
            "--game-dir" => match next(i, "--game-dir") {
                Ok(v) => {
                    game_dir = v;
                    i += 2;
                }
                Err(code) => return code,
            },
            "--save-dir" => match next(i, "--save-dir") {
                Ok(v) => {
                    save_dir = v;
                    i += 2;
                }
                Err(code) => return code,
            },
            "--profile-dir" => match next(i, "--profile-dir") {
                Ok(v) => {
                    profile_dir = v;
                    i += 2;
                }
                Err(code) => return code,
            },
            "--wayland-display" => match next(i, "--wayland-display") {
                Ok(v) => {
                    wayland_display = Some(v);
                    i += 2;
                }
                Err(code) => return code,
            },
            "--x11-display" => match next(i, "--x11-display") {
                Ok(v) => {
                    x11_display = Some(v);
                    i += 2;
                }
                Err(code) => return code,
            },
            "--sdl-version" => match next(i, "--sdl-version") {
                Ok(v) => {
                    sdl_version = Some(v);
                    i += 2;
                }
                Err(code) => return code,
            },
            "--video-driver" => match next(i, "--video-driver") {
                Ok(v) => {
                    video_driver_env = v;
                    i += 2;
                }
                Err(code) => return code,
            },
            "--xdg-runtime-dir" => match next(i, "--xdg-runtime-dir") {
                Ok(v) => {
                    xdg_runtime_dir = Some(v);
                    i += 2;
                }
                Err(code) => return code,
            },
            "--no-ntsync" => {
                has_ntsync = false;
                i += 1;
            }
            "--no-vulkan-wsi-wayland" => {
                has_vulkan_wsi_wayland = false;
                i += 1;
            }
            "--no-hidraw-uaccess" => {
                has_hidraw_uaccess = false;
                i += 1;
            }
            other => {
                eprintln!("error: unknown argument {other}");
                return ExitCode::from(2);
            }
        }
    }
    if vodka_version.is_empty()
        || game_dir.is_empty()
        || save_dir.is_empty()
        || profile_dir.is_empty()
    {
        eprintln!(
            "usage: elysian-vodka-check check-gui-launch --vodka-version <M.m.p> --game-dir <DIR> --save-dir <DIR> --profile-dir <DIR> [--wayland-display <NAME>] [--x11-display <DISP>] [--sdl-version <M.m.p>] [--video-driver <LIST>] [--xdg-runtime-dir <DIR>]"
        );
        return ExitCode::from(2);
    }

    let gui_rep = evaluate_vodka_gui_launch(&VodkaGuiLaunchInput {
        vodka_version,
        game_dir,
        game_dir_mode: MountMode::ReadOnly,
        save_dir,
        profile_dir,
        extra_mounts: Vec::new(),
        wayland_display: wayland_display.clone(),
        x11_display,
        has_ntsync,
        bwrap_unshare_all: true,
        bwrap_die_with_parent: true,
        bwrap_new_session: true,
        no_new_privs: true,
    });
    let sdl_rep = sdl_version.map(|ver| {
        evaluate_sdl3_runtime(&Sdl3RuntimeInput {
            sdl_version: ver,
            video_driver_env,
            wayland_display,
            xdg_runtime_dir,
            has_vulkan_wsi_wayland,
            has_hidraw_uaccess,
            require_wayland_primary: true,
        })
    });
    let gui_fails: Vec<String> = gui_rep
        .failures
        .iter()
        .map(|f| format!("\"{f:?}\""))
        .collect();
    let (sdl_ok, sdl_fails) = match &sdl_rep {
        Some(rep) => (
            rep.ok,
            rep.failures
                .iter()
                .map(|f| format!("\"{f:?}\""))
                .collect::<Vec<_>>(),
        ),
        None => (true, Vec::new()),
    };
    let ok = gui_rep.ok && sdl_ok;
    println!(
        "{{\"schema\":\"elysian-vodka-check/v1\",\"gui_launch_ok\":{},\"sdl3_ok\":{},\"failures\":[{}],\"sdl3_failures\":[{}]}}",
        gui_rep.ok,
        sdl_ok,
        gui_fails.join(","),
        sdl_fails.join(",")
    );
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn cmd_check_frame_pacing(args: &[String]) -> ExitCode {
    let mut fps: u32 = 60;
    let mut file_path: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--fps" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --fps requires 60, 120, or 144");
                    return ExitCode::from(2);
                };
                match val.parse::<u32>() {
                    Ok(v @ (60 | 120 | 144)) => fps = v,
                    _ => {
                        eprintln!("error: unsupported --fps value {val} (use 60, 120, or 144)");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            "--file" => {
                let Some(path) = args.get(i + 1) else {
                    eprintln!("error: --file requires a path");
                    return ExitCode::from(2);
                };
                file_path = Some(path.clone());
                i += 2;
            }
            other => {
                eprintln!("error: unknown argument {other}");
                return ExitCode::from(2);
            }
        }
    }
    let text = match file_path {
        Some(path) => match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: failed to read {path}: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => {
            let mut buf = String::new();
            if let Err(e) = io::stdin().read_to_string(&mut buf) {
                eprintln!("error: failed to read stdin: {e}");
                return ExitCode::FAILURE;
            }
            buf
        }
    };
    let mut samples = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match trimmed.parse::<u64>() {
            Ok(v) => samples.push(v),
            Err(e) => {
                eprintln!("error: invalid frame time '{trimmed}': {e}");
                return ExitCode::from(2);
            }
        }
    }
    let budget = match fps {
        120 => FrameBudget::fps_120(),
        144 => FrameBudget::fps_144(),
        _ => FrameBudget::fps_60(),
    };
    let rep = evaluate_frame_pacing(&samples, &budget);
    let fails: Vec<String> = rep.failures.iter().map(|f| format!("\"{f:?}\"")).collect();
    if let Some(st) = rep.stats {
        println!(
            "{{\"schema\":\"elysian-vodka-check/v1\",\"frame_pacing_ok\":{},\"fps\":{fps},\"samples\":{},\"p50_us\":{},\"p95_us\":{},\"p99_us\":{},\"max_us\":{},\"max_jitter_us\":{},\"dropped_frames\":{},\"dropped_ratio_bps\":{},\"failures\":[{}]}}",
            rep.ok,
            st.sample_count,
            st.p50_us,
            st.p95_us,
            st.p99_us,
            st.max_us,
            st.max_consecutive_jitter_us,
            st.dropped_frames,
            st.dropped_ratio_bps,
            fails.join(",")
        );
    } else {
        println!(
            "{{\"schema\":\"elysian-vodka-check/v1\",\"frame_pacing_ok\":false,\"fps\":{fps},\"failures\":[{}]}}",
            fails.join(",")
        );
    }
    if rep.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn cmd_check_mod_profile(args: &[String]) -> ExitCode {
    let mut name = String::new();
    let mut profile_dir = String::new();
    let mut game_dir = String::new();
    let mut save_dir = String::new();
    let mut manifest_path = String::new();
    let mut verify_files = false;
    let mut read_only_overlay = true;
    let mut i = 0;
    while i < args.len() {
        let next = |idx: usize, flag: &str| -> Result<String, ExitCode> {
            args.get(idx + 1).cloned().ok_or_else(|| {
                eprintln!("error: {flag} requires a value");
                ExitCode::from(2)
            })
        };
        match args[i].as_str() {
            "--name" => match next(i, "--name") {
                Ok(v) => {
                    name = v;
                    i += 2;
                }
                Err(code) => return code,
            },
            "--profile-dir" => match next(i, "--profile-dir") {
                Ok(v) => {
                    profile_dir = v;
                    i += 2;
                }
                Err(code) => return code,
            },
            "--game-dir" => match next(i, "--game-dir") {
                Ok(v) => {
                    game_dir = v;
                    i += 2;
                }
                Err(code) => return code,
            },
            "--save-dir" => match next(i, "--save-dir") {
                Ok(v) => {
                    save_dir = v;
                    i += 2;
                }
                Err(code) => return code,
            },
            "--manifest" => match next(i, "--manifest") {
                Ok(v) => {
                    manifest_path = v;
                    i += 2;
                }
                Err(code) => return code,
            },
            "--verify-files" => {
                verify_files = true;
                i += 1;
            }
            "--writable-overlay" => {
                read_only_overlay = false;
                i += 1;
            }
            other => {
                eprintln!("error: unknown argument {other}");
                return ExitCode::from(2);
            }
        }
    }
    if name.is_empty()
        || profile_dir.is_empty()
        || game_dir.is_empty()
        || save_dir.is_empty()
        || manifest_path.is_empty()
    {
        eprintln!(
            "usage: elysian-vodka-check check-mod-profile --name <NAME> --profile-dir <DIR> --game-dir <DIR> --save-dir <DIR> --manifest <SHA256SUMS.txt> [--verify-files] [--writable-overlay]"
        );
        return ExitCode::from(2);
    }
    let manifest_text = match fs::read_to_string(&manifest_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to read manifest {manifest_path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let parsed = match parse_sha256sums(&manifest_text) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: invalid manifest: {e:?}");
            return ExitCode::FAILURE;
        }
    };
    let profile = ModProfile {
        name,
        profile_dir: profile_dir.clone(),
        game_dir,
        save_dir,
        read_only_overlay,
        entries: parsed
            .into_iter()
            .map(|e| ModProfileEntry {
                rel_path: e.rel_path,
                expected_sha256: e.digest,
            })
            .collect(),
    };
    if let Err(e) = validate_mod_profile(&profile) {
        eprintln!("error: mod profile rejected: {e:?}");
        return ExitCode::FAILURE;
    }
    if verify_files {
        let root = match fs::canonicalize(&profile_dir) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("error: failed to canonicalize profile dir {profile_dir}: {e}");
                return ExitCode::FAILURE;
            }
        };
        let mut owned: Vec<(String, Vec<u8>)> = Vec::with_capacity(profile.entries.len());
        for entry in &profile.entries {
            let joined = root.join(&entry.rel_path);
            let canon = match fs::canonicalize(&joined) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: missing mod entry {}: {e}", entry.rel_path);
                    return ExitCode::FAILURE;
                }
            };
            if !canon.starts_with(&root) {
                eprintln!("error: symlink escape rejected for {}", entry.rel_path);
                return ExitCode::FAILURE;
            }
            let data = match fs::read(&canon) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("error: failed to read mod entry {}: {e}", entry.rel_path);
                    return ExitCode::FAILURE;
                }
            };
            owned.push((entry.rel_path.clone(), data));
        }
        let borrowed: Vec<(&str, &[u8])> = owned
            .iter()
            .map(|(p, b)| (p.as_str(), b.as_slice()))
            .collect();
        if let Err(e) = verify_mod_profile_digests(&profile, &borrowed) {
            eprintln!("error: mod profile digest verification failed: {e:?}");
            return ExitCode::FAILURE;
        }
    }
    println!(
        "{{\"schema\":\"elysian-vodka-check/v1\",\"mod_profile\":\"ok\",\"name\":\"{}\",\"entries\":{},\"verified_files\":{verify_files}}}",
        escape_json(&profile.name),
        profile.entries.len()
    );
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("self-test") => cmd_self_test(),
        Some("parse-vulkaninfo") => cmd_parse_vulkaninfo(&args[2..]),
        Some("verify-sha256sums") => cmd_verify_sha256sums(&args[2..]),
        Some("check-mounts") => cmd_check_mounts(&args[2..]),
        Some("check-gui-launch") => cmd_check_gui_launch(&args[2..]),
        Some("check-frame-pacing") => cmd_check_frame_pacing(&args[2..]),
        Some("check-mod-profile") => cmd_check_mod_profile(&args[2..]),
        _ => {
            eprintln!(
                "usage: elysian-vodka-check <self-test|parse-vulkaninfo|verify-sha256sums|check-mounts|check-gui-launch|check-frame-pacing|check-mod-profile>"
            );
            ExitCode::from(2)
        }
    }
}
