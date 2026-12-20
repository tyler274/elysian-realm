//! Command-line interface for `elysian-realm`.

use crate::install::{InstallPlan, execute_install};
use crate::json;
use crate::live_usb::{LiveUsbBuildPlan, flash_iso, run_build, verify_iso};
use crate::oracle::{ORACLES, run_oracle};
use crate::profiles::{CyreneProfileOptions, PROFILES, build_cyrene_spec, find_profile};
use crate::provision::{PlanOptions, ZdbStatus, build_plan, execute_plan, verify_pool_with_zdb};
use crate::{STACK_COMPONENTS, VERSION};
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

/// CLI flags rejected anywhere to prevent key/secret leakage via argv.
const FORBIDDEN_SECRET_FLAGS: &[&str] = &[
    "--passphrase",
    "--password",
    "--raw-key",
    "--key-bytes",
    "--key-hex",
    "--key-b64",
    "--secret",
];

fn reject_secret_flags(args: &[String]) -> Result<(), String> {
    for arg in args {
        let key = arg.split_once('=').map_or(arg.as_str(), |(k, _)| k);
        if FORBIDDEN_SECRET_FLAGS.contains(&key) {
            return Err(format!(
                "refusing secret-bearing CLI flag `{key}`: supply key material only via keylocation (prompt or file:///path)"
            ));
        }
    }
    Ok(())
}

fn usage() -> &'static str {
    "elysian-realm — Elysian-Realm OS stack CLI

USAGE:
  elysian-realm info [--json]
  elysian-realm live-usb plan [--flake REF] [--moss-efi PATH] [--json]
  elysian-realm live-usb build [--flake REF] [--moss-efi PATH] [--apply]
  elysian-realm live-usb flash --iso PATH --target PATH [--allow-image-file] [--apply --yes-erase-target]
  elysian-realm live-usb verify --iso PATH [--sha256 HEX] [--json]
  elysian-realm provision profiles [--json]
  elysian-realm provision validate (--profile NAME | --spec FILE) [--topology TOPO] [--with-bpool] [--no-agents] [--allow-image-files] [--allow-unsafe-zvol-swap]
  elysian-realm provision verify-image --image PATH [--zdb-bin BIN] [--zdb-full] [--json]
  elysian-realm provision plan (--profile NAME | --spec FILE) [--topology TOPO] [--with-bpool] [--no-agents] [--allow-image-files] [--root DIR] [--allow-unsafe-zvol-swap] [--json]
  elysian-realm provision apply (--profile NAME | --spec FILE) [--topology TOPO] [--with-bpool] [--no-agents] [--allow-image-files] [--root DIR] [--allow-unsafe-zvol-swap] [--apply --yes-erase-disks]
  elysian-realm install plan (--profile NAME | --spec FILE) [--topology TOPO] [--with-bpool] [--no-agents] [--allow-image-files] [--verify-zdb] [--flake REF] [--root DIR] [--enable-sprout] [--json]
  elysian-realm install apply (--profile NAME | --spec FILE) [--topology TOPO] [--with-bpool] [--no-agents] [--allow-image-files] [--verify-zdb] [--flake REF] [--root DIR] [--enable-sprout] [--apply --yes-erase-disks]
  elysian-realm oracle list [--json]
  elysian-realm oracle run <name> [--flake REF] [--dry-run] [-- <args>...]
  elysian-realm --version | --help
"
}

pub fn run_from_env() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut out = io::stdout();
    let mut err = io::stderr();
    match dispatch(&args, &mut out, &mut err) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            let _ = writeln!(err, "elysian-realm: {msg}");
            ExitCode::FAILURE
        }
    }
}

pub fn dispatch(args: &[String], out: &mut dyn Write, _err: &mut dyn Write) -> Result<(), String> {
    reject_secret_flags(args)?;
    let Some((cmd, rest)) = args.split_first() else {
        let _ = write!(out, "{}", usage());
        return Err("missing subcommand".into());
    };
    match cmd.as_str() {
        "-h" | "--help" | "help" => {
            let _ = write!(out, "{}", usage());
            Ok(())
        }
        "-V" | "--version" | "version" => {
            let _ = writeln!(out, "elysian-realm {VERSION}");
            Ok(())
        }
        "info" => cmd_info(rest, out),
        "live-usb" => cmd_live_usb(rest, out),
        "provision" => cmd_provision(rest, out),
        "install" => cmd_install(rest, out),
        "oracle" => cmd_oracle(rest, out),
        other => Err(format!("unknown subcommand `{other}` (run --help)")),
    }
}

fn cmd_info(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let as_json = args.iter().any(|a| a == "--json");
    if as_json {
        let doc = json::Value::obj([
            ("version", json::Value::str(VERSION)),
            (
                "components",
                json::Value::Array(
                    STACK_COMPONENTS
                        .iter()
                        .map(|c| {
                            json::Value::obj([
                                ("name", json::Value::str(c.name)),
                                ("role", json::Value::str(c.role)),
                                ("repository", json::Value::str(c.repository)),
                                ("notes", json::Value::str(c.notes)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "profiles",
                json::Value::Array(
                    PROFILES
                        .iter()
                        .map(|p| {
                            json::Value::obj([
                                ("name", json::Value::str(p.name)),
                                ("boot_topology", json::Value::str(p.boot_topology)),
                                ("swap_tier", json::Value::str(p.swap_tier)),
                                ("host_id", json::Value::str(p.host_id)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ]);
        let _ = write!(out, "{}", doc.to_pretty_string());
    } else {
        let _ = writeln!(out, "elysian-realm {VERSION}");
        let _ = writeln!(out, "\nStack components:");
        for c in STACK_COMPONENTS {
            let _ = writeln!(out, "  - {} ({}): {}", c.name, c.role, c.repository);
            let _ = writeln!(out, "    {}", c.notes);
        }
        let _ = writeln!(out, "\nHardware profiles:");
        for p in PROFILES {
            let _ = writeln!(
                out,
                "  - {} (hostId {}): {}",
                p.name, p.host_id, p.description
            );
        }
    }
    Ok(())
}

fn next_val<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn load_spec(
    profile: Option<&str>,
    spec_file: Option<&str>,
    profile_opts: &CyreneProfileOptions,
) -> Result<(String, json::Value), String> {
    match (profile, spec_file) {
        (Some(_), Some(_)) => Err("specify either --profile or --spec, not both".into()),
        (None, None) => Err("missing --profile <name> or --spec <file>".into()),
        (Some(name), None) => {
            if find_profile(name).is_none() {
                return Err(format!("unknown profile `{name}` (available: cyrene)"));
            }
            Ok((name.to_string(), build_cyrene_spec(profile_opts)))
        }
        (None, Some(path)) => {
            let raw = fs::read_to_string(path).map_err(|e| format!("read spec `{path}`: {e}"))?;
            let val = json::parse(&raw).map_err(|e| format!("parse spec `{path}`: {e}"))?;
            Ok((path.to_string(), val))
        }
    }
}

fn cmd_live_usb(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err("missing live-usb subcommand (plan|build|flash|verify)".into());
    };
    match sub.as_str() {
        "plan" | "build" => {
            let mut flake = ".";
            let mut moss_efi = None;
            let mut as_json = false;
            let mut apply = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--flake" => flake = next_val(rest, &mut i, "--flake")?,
                    "--moss-efi" => {
                        moss_efi = Some(next_val(rest, &mut i, "--moss-efi")?.to_string())
                    }
                    "--json" => as_json = true,
                    "--apply" => apply = true,
                    other => return Err(format!("unknown live-usb {sub} flag `{other}`")),
                }
                i += 1;
            }
            let plan = LiveUsbBuildPlan::new(flake, moss_efi);
            if as_json {
                let _ = write!(out, "{}", plan.to_json().to_pretty_string());
            } else {
                let _ = write!(out, "{}", plan.format_text());
            }
            if sub == "build" && apply {
                run_build(&plan, true)?;
            } else if sub == "build" {
                let _ = writeln!(out, "(dry-run: pass --apply to execute nix build)");
            }
            Ok(())
        }
        "flash" => {
            let mut iso = None;
            let mut target = None;
            let mut apply = false;
            let mut yes_erase = false;
            let mut allow_image = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--iso" => iso = Some(next_val(rest, &mut i, "--iso")?),
                    "--target" => target = Some(next_val(rest, &mut i, "--target")?),
                    "--apply" => apply = true,
                    "--yes-erase-target" => yes_erase = true,
                    "--allow-image-file" => allow_image = true,
                    other => return Err(format!("unknown live-usb flash flag `{other}`")),
                }
                i += 1;
            }
            let iso_p = Path::new(iso.ok_or("live-usb flash requires --iso PATH")?);
            let tgt_p = Path::new(target.ok_or("live-usb flash requires --target PATH")?);
            let bytes = flash_iso(iso_p, tgt_p, apply, yes_erase, allow_image)?;
            if apply {
                let _ = writeln!(
                    out,
                    "flashed {bytes} bytes from {} to {}",
                    iso_p.display(),
                    tgt_p.display()
                );
            } else {
                let _ = writeln!(
                    out,
                    "dry-run: would flash {bytes} bytes from {} to {} (pass --apply --yes-erase-target)",
                    iso_p.display(),
                    tgt_p.display()
                );
            }
            Ok(())
        }
        "verify" => {
            let mut iso = None;
            let mut expected = None;
            let mut as_json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--iso" => iso = Some(next_val(rest, &mut i, "--iso")?),
                    "--sha256" => expected = Some(next_val(rest, &mut i, "--sha256")?),
                    "--json" => as_json = true,
                    other => return Err(format!("unknown live-usb verify flag `{other}`")),
                }
                i += 1;
            }
            let iso_p = Path::new(iso.ok_or("live-usb verify requires --iso PATH")?);
            let report = verify_iso(iso_p, expected)?;
            if as_json {
                let _ = write!(out, "{}", report.to_json().to_pretty_string());
            } else {
                let _ = writeln!(out, "path: {}", report.path);
                let _ = writeln!(out, "size_bytes: {}", report.size_bytes);
                let _ = writeln!(out, "sha256: {}", report.sha256);
                let _ = writeln!(out, "iso9660_signature: {}", report.iso9660_signature);
            }
            if report.expected_sha256_match == Some(false) {
                return Err("SHA-256 mismatch".into());
            }
            Ok(())
        }
        other => Err(format!("unknown live-usb subcommand `{other}`")),
    }
}

fn cmd_provision(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err("missing provision subcommand (profiles|validate|plan|apply)".into());
    };
    if sub == "profiles" {
        let as_json = rest.iter().any(|a| a == "--json");
        if as_json {
            let doc = json::Value::Array(
                PROFILES
                    .iter()
                    .map(|p| {
                        json::Value::obj([
                            ("name", json::Value::str(p.name)),
                            ("description", json::Value::str(p.description)),
                            ("boot_topology", json::Value::str(p.boot_topology)),
                            ("swap_tier", json::Value::str(p.swap_tier)),
                            ("host_id", json::Value::str(p.host_id)),
                        ])
                    })
                    .collect(),
            );
            let _ = write!(out, "{}", doc.to_pretty_string());
        } else {
            for p in PROFILES {
                let _ = writeln!(out, "{}: {} ({})", p.name, p.boot_topology, p.swap_tier);
            }
        }
        return Ok(());
    }
    match sub.as_str() {
        "verify-image" => {
            let mut image = None;
            let mut zdb_bin = "zdb";
            let mut zdb_full = false;
            let mut as_json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--image" => image = Some(next_val(rest, &mut i, "--image")?),
                    "--zdb-bin" => zdb_bin = next_val(rest, &mut i, "--zdb-bin")?,
                    "--zdb-full" => zdb_full = true,
                    "--json" => as_json = true,
                    other => return Err(format!("unknown provision verify-image flag `{other}`")),
                }
                i += 1;
            }
            let target = image.ok_or("provision verify-image requires --image PATH")?;
            let report = verify_pool_with_zdb(target, zdb_bin, zdb_full);
            if as_json {
                let _ = write!(out, "{}", report.to_json().to_pretty_string());
            } else {
                let _ = writeln!(out, "status: {}", report.status.as_str());
                let _ = writeln!(out, "target: {}", report.target);
                let _ = writeln!(out, "detail: {}", report.detail);
            }
            if report.status == ZdbStatus::Fail {
                return Err(format!("zdb verification failed for `{target}`"));
            }
            Ok(())
        }
        "validate" | "plan" | "apply" => {
            let mut profile = None;
            let mut spec_file = None;
            let mut root = "/mnt";
            let mut topology = None;
            let mut with_bpool = false;
            let mut no_agents = false;
            let mut allow_images = false;
            let mut allow_zvol = false;
            let mut as_json = false;
            let mut apply = false;
            let mut yes_erase = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => profile = Some(next_val(rest, &mut i, "--profile")?),
                    "--spec" => spec_file = Some(next_val(rest, &mut i, "--spec")?),
                    "--root" => root = next_val(rest, &mut i, "--root")?,
                    "--topology" => topology = Some(next_val(rest, &mut i, "--topology")?),
                    "--with-bpool" => with_bpool = true,
                    "--no-agents" => no_agents = true,
                    "--allow-image-files" => allow_images = true,
                    "--allow-unsafe-zvol-swap" => allow_zvol = true,
                    "--json" => as_json = true,
                    "--apply" => apply = true,
                    "--yes-erase-disks" => yes_erase = true,
                    other => return Err(format!("unknown provision {sub} flag `{other}`")),
                }
                i += 1;
            }
            let profile_opts = CyreneProfileOptions {
                rpool_topology: topology.map(ToOwned::to_owned),
                include_bpool: with_bpool,
                include_agents: if no_agents { Some(false) } else { None },
                ..CyreneProfileOptions::default()
            };
            let (_, spec) = load_spec(profile, spec_file, &profile_opts)?;
            let opts = PlanOptions {
                allow_unsafe_zvol_swap: allow_zvol,
                allow_image_files: allow_images,
                mount_root: root.to_string(),
                mode: if sub == "apply" && apply {
                    "apply".into()
                } else {
                    "dry-run".into()
                },
                ..PlanOptions::default()
            };
            let plan = build_plan(&spec, &opts).map_err(|e| e.to_string())?;
            if sub == "validate" {
                let _ = writeln!(
                    out,
                    "valid: {} disk(s), {} command(s), {} warning(s)",
                    plan.disks.len(),
                    plan.commands.len(),
                    plan.warnings.len()
                );
                return Ok(());
            }
            if as_json {
                let _ = write!(out, "{}", plan.to_json().to_pretty_string());
            } else {
                let _ = write!(out, "{}", plan.format_text());
            }
            if sub == "apply" && apply {
                execute_plan(&plan, true, yes_erase).map_err(|e| e.to_string())?;
            } else if sub == "apply" {
                let _ = writeln!(out, "(dry-run: pass --apply --yes-erase-disks to execute)");
            }
            Ok(())
        }
        other => Err(format!("unknown provision subcommand `{other}`")),
    }
}

fn cmd_install(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err("missing install subcommand (plan|apply)".into());
    };
    if sub != "plan" && sub != "apply" {
        return Err(format!("unknown install subcommand `{sub}`"));
    }
    let mut profile = None;
    let mut spec_file = None;
    let mut flake = ".#Cyrene";
    let mut root = "/mnt";
    let mut topology = None;
    let mut with_bpool = false;
    let mut no_agents = false;
    let mut allow_images = false;
    let mut verify_zdb = false;
    let mut enable_sprout = false;
    let mut as_json = false;
    let mut apply = false;
    let mut yes_erase = false;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--profile" => profile = Some(next_val(rest, &mut i, "--profile")?),
            "--spec" => spec_file = Some(next_val(rest, &mut i, "--spec")?),
            "--flake" => flake = next_val(rest, &mut i, "--flake")?,
            "--root" => root = next_val(rest, &mut i, "--root")?,
            "--topology" => topology = Some(next_val(rest, &mut i, "--topology")?),
            "--with-bpool" => with_bpool = true,
            "--no-agents" => no_agents = true,
            "--allow-image-files" => allow_images = true,
            "--verify-zdb" => verify_zdb = true,
            "--enable-sprout" => enable_sprout = true,
            "--json" => as_json = true,
            "--apply" => apply = true,
            "--yes-erase-disks" => yes_erase = true,
            other => return Err(format!("unknown install {sub} flag `{other}`")),
        }
        i += 1;
    }
    let profile_opts = CyreneProfileOptions {
        rpool_topology: topology.map(ToOwned::to_owned),
        include_bpool: with_bpool,
        include_agents: if no_agents { Some(false) } else { None },
        ..CyreneProfileOptions::default()
    };
    let (label, spec) = load_spec(profile, spec_file, &profile_opts)?;
    let storage = build_plan(
        &spec,
        &PlanOptions {
            allow_unsafe_zvol_swap: false,
            allow_image_files: allow_images,
            mount_root: root.to_string(),
            mode: if sub == "apply" && apply {
                "apply".into()
            } else {
                "dry-run".into()
            },
            ..PlanOptions::default()
        },
    )
    .map_err(|e| e.to_string())?;
    let plan =
        InstallPlan::build_with_options(label, flake, root, enable_sprout, verify_zdb, storage);
    if as_json {
        let _ = write!(out, "{}", plan.to_json().to_pretty_string());
    } else {
        let _ = write!(out, "{}", plan.format_text());
    }
    if sub == "apply" && apply {
        execute_install(&plan, true, yes_erase)?;
    } else if sub == "apply" {
        let _ = writeln!(out, "(dry-run: pass --apply --yes-erase-disks to execute)");
    }
    Ok(())
}

fn cmd_oracle(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err("missing oracle subcommand (list|run)".into());
    };
    match sub.as_str() {
        "list" => {
            let as_json = rest.iter().any(|a| a == "--json");
            if as_json {
                let doc = json::Value::Array(
                    ORACLES
                        .iter()
                        .map(|o| {
                            json::Value::obj([
                                ("name", json::Value::str(o.name)),
                                ("flake_app", json::Value::str(o.flake_app)),
                                ("env_override", json::Value::str(o.env_override)),
                                ("description", json::Value::str(o.description)),
                            ])
                        })
                        .collect(),
                );
                let _ = write!(out, "{}", doc.to_pretty_string());
            } else {
                for o in ORACLES {
                    let _ = writeln!(out, "  - {:<16} {}", o.name, o.description);
                }
            }
            Ok(())
        }
        "run" => {
            let Some((name, opts)) = rest.split_first() else {
                return Err("oracle run requires <name>".into());
            };
            let mut flake = ".";
            let mut dry_run = false;
            let mut extra = Vec::new();
            let mut end_opts = false;
            let mut i = 0;
            while i < opts.len() {
                if end_opts {
                    extra.push(opts[i].clone());
                    i += 1;
                    continue;
                }
                match opts[i].as_str() {
                    "--" => end_opts = true,
                    "--flake" => flake = next_val(opts, &mut i, "--flake")?,
                    "--dry-run" => dry_run = true,
                    other => return Err(format!("unknown oracle run flag `{other}`")),
                }
                i += 1;
            }
            let argv = run_oracle(name, flake, &extra, dry_run)?;
            if dry_run {
                let _ = writeln!(out, "{}", argv.join(" "));
            }
            Ok(())
        }
        other => Err(format!("unknown oracle subcommand `{other}`")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(argv: &[&str]) -> (Result<(), String>, String) {
        let args: Vec<String> = argv.iter().map(|s| (*s).to_string()).collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = dispatch(&args, &mut out, &mut err);
        (res, String::from_utf8(out).unwrap())
    }

    #[test]
    fn info_and_profiles_and_secret_flag_refusal() {
        let (res, out) = run(&["info", "--json"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("\"elysia\""));
        assert!(out.contains("\"sprout\""));

        let (res, out) = run(&["provision", "plan", "--profile", "cyrene", "--json"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("create-pool-rpool"));

        let (res, _) = run(&[
            "provision",
            "plan",
            "--profile",
            "cyrene",
            "--passphrase",
            "leak",
        ]);
        assert!(res.is_err());

        let (res, out) = run(&["oracle", "run", "zts", "--dry-run"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("curie-zts-runner"));

        let (res, out) = run(&["oracle", "run", "live-usb-zfs", "--dry-run"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("elysian-live-usb-zfs-harness"));

        let (res, out) = run(&[
            "provision",
            "plan",
            "--profile",
            "cyrene",
            "--topology",
            "raidz1",
            "--with-bpool",
            "--json",
        ]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("create-pool-bpool"));
        assert!(out.contains("raidz1"));

        let (res, out) = run(&[
            "install",
            "plan",
            "--profile",
            "cyrene",
            "--verify-zdb",
            "--json",
        ]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("post-check-zdb"));
        assert!(out.contains("\"enable_sprout\": false"));

        let (res, out) = run(&[
            "provision",
            "verify-image",
            "--image",
            "/tmp/nonexistent-elysian.img",
            "--zdb-bin",
            "missing-zdb-binary-for-test",
            "--json",
        ]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("\"status\": \"skipped\""));
    }
}
