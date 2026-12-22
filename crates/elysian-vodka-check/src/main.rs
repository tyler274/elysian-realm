//! CLI entrypoint for `elysian-vodka-check`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::ExitCode;

use elysian_vodka_check::{
    GpuVendor, MountMode, RECOMMENDED_MAX_MAP_COUNT, RECOMMENDED_NOFILE, ReadinessInput,
    evaluate_readiness, parse_sha256sums, parse_vulkaninfo_text, sha256_bytes,
    validate_mount_policy, verify_sha256_bytes,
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

    let all_ok = ok_digest && sw_rejected && traversal_rejected && rw_game_rejected && ssh_rejected;
    println!(
        "{{\"schema\":\"elysian-vodka-check/v1\",\"self_test\":\"{}\",\"sha256_kat\":{ok_digest},\"sw_rejected\":{sw_rejected},\"traversal_rejected\":{traversal_rejected},\"rw_game_rejected\":{rw_game_rejected},\"ssh_rejected\":{ssh_rejected}}}",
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("self-test") => cmd_self_test(),
        Some("parse-vulkaninfo") => cmd_parse_vulkaninfo(&args[2..]),
        Some("verify-sha256sums") => cmd_verify_sha256sums(&args[2..]),
        Some("check-mounts") => cmd_check_mounts(&args[2..]),
        _ => {
            eprintln!(
                "usage: elysian-vodka-check <self-test|parse-vulkaninfo|verify-sha256sums|check-mounts>"
            );
            ExitCode::from(2)
        }
    }
}
