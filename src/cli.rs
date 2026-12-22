//! Command-line interface for `elysian-realm`.

use crate::cpu::{
    EppMode, SchedulerProfile, X3dMode, inspect_cpu_topology, parse_cpu_list, plan_apply_profile,
    plan_set_epp, plan_set_x3d_mode,
};
use crate::ctr::run_ctr_tui;
use crate::ctr::state::CtrState;
use crate::install::{InstallPlan, execute_install};
use crate::json;
use crate::live_usb::{LiveUsbBuildPlan, flash_iso, run_build, verify_iso};
use crate::oci::{ContainerSnapshot, OciSpec};
use crate::oracle::{ORACLES, run_oracle};
use crate::privilege::{
    ElevationBroker, TargetPath, backend_slug, build_elevated_command, is_forbidden_secret_flag,
    parse_action_slug, probe_env, select_backend,
};
use crate::profiles::{CyreneProfileOptions, PROFILES, build_cyrene_spec, find_profile};
use crate::provision::{PlanOptions, ZdbStatus, build_plan, execute_plan, verify_pool_with_zdb};
use crate::ssh::policy::{CYRENE_SSH_PORT, SshPolicy};
use crate::ssh::server::{DEFAULT_MAX_TRACKED_PEERS, SshServerConfig, run_sshd_blocking};
use crate::ssh::{SERVER_ID, parse_and_validate_authorized_keys};
use crate::tui::state::{Topology, WizardState};
use crate::tui::{detect_env_summary, run_tui};
use crate::{STACK_COMPONENTS, VERSION};
use clap::error::ErrorKind;
use clap::{Args, Parser, Subcommand};
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

fn reject_secret_flags(args: &[String]) -> Result<(), String> {
    for arg in args {
        if is_forbidden_secret_flag(arg) {
            let key = arg.split_once('=').map_or(arg.as_str(), |(k, _)| k);
            return Err(format!(
                "refusing secret-bearing CLI flag `{key}`: supply key material only via keylocation (prompt or file:///path)"
            ));
        }
    }
    Ok(())
}

#[derive(Parser, Debug)]
#[command(
    name = "elysian-realm",
    version = VERSION,
    about = "Elysian-Realm OS stack CLI",
    disable_help_subcommand = false
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Print stack components and hardware profiles.
    Info {
        #[arg(long)]
        json: bool,
    },
    /// Hybrid UEFI LiveUSB builder, guarded flasher, and verifier.
    LiveUsb {
        #[command(subcommand)]
        command: LiveUsbCommand,
    },
    /// Declarative, plan-first ZFS & multi-pool storage provisioner.
    Provision {
        #[command(subcommand)]
        command: ProvisionCommand,
    },
    /// Plan-first OS installation workflow.
    Install {
        #[command(subcommand)]
        command: InstallCommand,
    },
    /// OS stack oracle registry and dispatcher.
    Oracle {
        #[command(subcommand)]
        command: OracleCommand,
    },
    /// Least-privilege elevation broker probe and command planner.
    Privilege {
        #[command(subcommand)]
        command: PrivilegeCommand,
    },
    /// Hardened pure-Rust SSH + sandboxed SFTP daemon (`russh` + `russh-sftp`).
    Sshd {
        #[arg(long, default_value = "::")]
        bind: String,
        #[arg(long, default_value_t = CYRENE_SSH_PORT)]
        port: u16,
        #[arg(long)]
        host_key: String,
        #[arg(long)]
        authorized_keys: String,
        #[arg(long)]
        sftp_root: String,
        #[arg(long)]
        allow_sftp_write: bool,
        #[arg(long)]
        allow_classical_kex: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect CPU topology/EPP/3D V-Cache mode and plan ElevationBroker-gated tuning.
    Cpu {
        #[command(subcommand)]
        command: CpuCommand,
    },
    /// Elysia guest-agent clipboard policy and Hyper-V Enhanced Session RDP status.
    GuestAgent {
        #[command(subcommand)]
        command: GuestAgentCommand,
    },
    /// Inspect rootless Elysia OCI containers, ZFS DatasetLeases, and GPU/P2P attachments.
    Ctr {
        #[command(subcommand)]
        command: CtrCommand,
    },
    /// Offline LiveUSB AI option indexer (`elysian-mcp-nixos-offline`) and accessibility hooks.
    LiveAi {
        #[command(subcommand)]
        command: LiveAiCommand,
    },
    /// Pure-safe Linux/Elysia kernel module inspection (`rkmod`).
    Kmod {
        #[command(subcommand)]
        command: KmodCommand,
    },
    /// Pure-Rust offline AI runtime (`Qwen4` chat, `Qwen3-TTS`, `rmcp` bridge).
    Ai {
        #[command(subcommand)]
        command: AiCommand,
    },
    /// Containment probe (`am-i-isolated`) and archive path traversal checks.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Zero-SUID object-capability policy (`capsudo` / `capcurl`) validators.
    Ocap {
        #[command(subcommand)]
        command: OcapCommand,
    },
}

#[derive(Subcommand, Debug)]
enum KmodCommand {
    /// Inspect an uncompressed ELF64 `ET_REL` kernel module and optional signature trailer.
    Inspect {
        #[arg(long)]
        file: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum AiCommand {
    /// Report active offline inference backend capabilities.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Handle one JSON-RPC 2.0 `rmcp` request offline.
    Mcp {
        #[arg(long)]
        request: String,
    },
    /// Synthesize a bounded offline Qwen3-TTS PCM-16LE WAV cue (metadata JSON or summary).
    Tts {
        #[arg(long)]
        text: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum AuditCommand {
    /// Probe current process isolation posture (read-only).
    Isolation {
        #[arg(long)]
        json: bool,
    },
    /// Validate a tar entry path (and optional link target) against traversal escapes.
    TarPath {
        #[arg(long)]
        path: String,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum OcapCommand {
    /// Validate a URI against a strict HTTPS read-only `capcurl` policy.
    ValidateUri {
        #[arg(long)]
        url: String,
        #[arg(long)]
        host: String,
        #[arg(long, default_value = "/")]
        prefix: String,
        #[arg(long)]
        json: bool,
    },
    /// Validate a `capsudo` request against a scoped capability grant.
    ValidateRequest {
        #[arg(long)]
        socket: String,
        #[arg(long)]
        exe: String,
        #[arg(long)]
        cwd: Option<String>,
        #[arg(long = "allow-arg")]
        allow_args: Vec<String>,
        #[arg(long = "arg")]
        args: Vec<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum LiveAiCommand {
    /// Handle a single JSON-RPC 2.0 MCP request offline against the built-in Elysian option index.
    Mcp {
        #[arg(long)]
        request: String,
    },
    /// Search the offline Elysian/NixOS option index.
    Search {
        #[arg(long, default_value = "")]
        query: String,
        #[arg(long, default_value_t = 10)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum GuestAgentCommand {
    /// Report guest-agent capabilities and default fail-closed policy.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Evaluate a clipboard transfer against a per-VM policy.
    CheckPolicy {
        #[arg(long)]
        vm_id: String,
        #[arg(long, default_value = "disabled")]
        direction: String,
        #[arg(long, default_value = "host-to-guest")]
        flow: String,
        #[arg(long, default_value = "text")]
        mime: String,
        #[arg(long, default_value_t = 0)]
        bytes: usize,
        #[arg(long)]
        allow_images: bool,
        #[arg(long)]
        allow_files: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum CtrCommand {
    /// List containers, ZFS DatasetLeases, and GPU/P2P attachments (read-only preview).
    List {
        #[arg(long)]
        json: bool,
    },
    /// Inspect a single container record and OCI spec summary by ID.
    Inspect {
        #[arg(long)]
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// Validate an Elysia OCI runtime specification JSON file fail-closed.
    Validate {
        #[arg(long)]
        spec: String,
        #[arg(long)]
        json: bool,
    },
    /// Launch the interactive Ratatui container, ZFS lease, and GPU/P2P inspector.
    Tui {
        #[arg(long)]
        json: bool,
    },
    /// Run the pure-Rust Wayland GUI (`elysia-ctr-gui`), or deterministic headless preview.
    Gui {
        #[arg(long)]
        headless: bool,
        #[arg(long, default_value_t = 960)]
        width: u32,
        #[arg(long, default_value_t = 600)]
        height: u32,
        #[arg(long, default_value_t = 1)]
        scale: u32,
        #[arg(long)]
        high_contrast: bool,
    },
}

#[derive(Subcommand, Debug)]
enum CpuCommand {
    /// Inspect CPU topology, governors, EPP, amd_pstate, amd_x3d_mode, and RT isolation (read-only).
    Status {
        #[arg(long, default_value = "/sys")]
        sysfs_root: String,
        #[arg(long)]
        json: bool,
    },
    /// Inspect per-CPU Energy Performance Preference (EPP) hints (read-only).
    Epp {
        #[arg(long, default_value = "/sys")]
        sysfs_root: String,
        #[arg(long)]
        json: bool,
    },
    /// Inspect amd_x3d_mode, or build a scrubbed ElevationBroker plan with --mode.
    X3dMode {
        #[arg(long)]
        mode: Option<String>,
        #[arg(long, default_value = "/sys")]
        sysfs_root: String,
        #[arg(long, default_value = "/run/current-system/sw/bin/elysian-realm")]
        exe: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Build an ElevationBroker-gated plan for applying an asymmetric scheduler profile.
    Profile {
        #[arg(long)]
        name: String,
        #[arg(long)]
        epp: Option<String>,
        #[arg(long)]
        cpus: Option<String>,
        #[arg(long, default_value = "/sys")]
        sysfs_root: String,
        #[arg(long, default_value = "/run/current-system/sw/bin/elysian-realm")]
        exe: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Build an ElevationBroker-gated plan for setting EPP across selected CPUs.
    SetEpp {
        #[arg(long)]
        value: String,
        #[arg(long)]
        cpus: Option<String>,
        #[arg(long, default_value = "/sys")]
        sysfs_root: String,
        #[arg(long, default_value = "/run/current-system/sw/bin/elysian-realm")]
        exe: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum PrivilegeCommand {
    /// Inspect detected elevation backends (read-only).
    Probe {
        #[arg(long)]
        json: bool,
    },
    /// Validate and print a scrubbed, argv-only elevated helper command plan (never executes).
    Plan {
        #[arg(long)]
        action: String,
        #[arg(long)]
        exe: String,
        #[arg(long = "target")]
        targets: Vec<String>,
        #[arg(long)]
        allow_non_dev: bool,
        #[arg(long)]
        json: bool,
        #[arg(last = true)]
        args: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
enum LiveUsbCommand {
    /// Print the LiveUSB build plan.
    Plan {
        #[arg(long, default_value = ".")]
        flake: String,
        #[arg(long, alias = "moss-efi")]
        elysia_efi: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Build the LiveUSB ISO (dry-run unless --apply).
    Build {
        #[arg(long, default_value = ".")]
        flake: String,
        #[arg(long, alias = "moss-efi")]
        elysia_efi: Option<String>,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        apply: bool,
    },
    /// Flash an ISO image to a target device (dry-run unless --apply --yes-erase-target).
    Flash {
        #[arg(long)]
        iso: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        allow_image_file: bool,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        yes_erase_target: bool,
    },
    /// Verify ISO9660 signature and SHA-256 checksum.
    Verify {
        #[arg(long)]
        iso: String,
        #[arg(long)]
        sha256: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Debug, Clone)]
struct SpecSelectArgs {
    #[arg(long, conflicts_with = "spec", required_unless_present = "spec")]
    profile: Option<String>,
    #[arg(long, conflicts_with = "profile", required_unless_present = "profile")]
    spec: Option<String>,
    #[arg(long)]
    topology: Option<String>,
    #[arg(long)]
    with_bpool: bool,
    #[arg(long)]
    no_agents: bool,
    #[arg(long)]
    allow_image_files: bool,
    #[arg(long)]
    allow_unsafe_zvol_swap: bool,
}

#[derive(Subcommand, Debug)]
enum ProvisionCommand {
    /// List built-in hardware profiles.
    Profiles {
        #[arg(long)]
        json: bool,
    },
    /// Inspect a pool or disk image with OpenZFS zdb.
    VerifyImage {
        #[arg(long)]
        image: String,
        #[arg(long, default_value = "zdb")]
        zdb_bin: String,
        #[arg(long)]
        zdb_full: bool,
        #[arg(long)]
        json: bool,
    },
    /// Validate a storage profile or JSON spec without executing commands.
    Validate {
        #[command(flatten)]
        spec: SpecSelectArgs,
    },
    /// Emit a deterministic provisioning plan.
    Plan {
        #[command(flatten)]
        spec: SpecSelectArgs,
        #[arg(long, default_value = "/mnt")]
        root: String,
        #[arg(long)]
        json: bool,
    },
    /// Execute a provisioning plan (dry-run unless --apply --yes-erase-disks).
    Apply {
        #[command(flatten)]
        spec: SpecSelectArgs,
        #[arg(long, default_value = "/mnt")]
        root: String,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        yes_erase_disks: bool,
    },
}

#[derive(Args, Debug, Clone)]
struct InstallSpecArgs {
    #[arg(long, conflicts_with = "spec", required_unless_present = "spec")]
    profile: Option<String>,
    #[arg(long, conflicts_with = "profile", required_unless_present = "profile")]
    spec: Option<String>,
    #[arg(long, default_value = ".#Cyrene")]
    flake: String,
    #[arg(long, default_value = "/mnt")]
    root: String,
    #[arg(long)]
    topology: Option<String>,
    #[arg(long)]
    with_bpool: bool,
    #[arg(long)]
    no_agents: bool,
    #[arg(long)]
    allow_image_files: bool,
    #[arg(long)]
    verify_zdb: bool,
    #[arg(long, alias = "enable-philia093")]
    enable_sprout: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand, Debug)]
enum InstallCommand {
    /// Emit a full installation plan.
    Plan {
        #[command(flatten)]
        args: InstallSpecArgs,
    },
    /// Execute an installation plan (dry-run unless --apply --yes-erase-disks).
    Apply {
        #[command(flatten)]
        args: InstallSpecArgs,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        yes_erase_disks: bool,
    },
    /// Launch the interactive headless-friendly LiveUSB installer TextUI (requires TTY).
    Tui {
        #[arg(long, default_value = "cyrene")]
        profile: String,
        #[arg(long, default_value = ".#Cyrene")]
        flake: String,
        #[arg(long, default_value = "/mnt")]
        root: String,
        #[arg(long)]
        topology: Option<String>,
        #[arg(long)]
        with_bpool: bool,
        #[arg(long)]
        no_agents: bool,
        #[arg(long)]
        allow_image_files: bool,
        #[arg(long)]
        verify_zdb: bool,
        #[arg(long, alias = "enable-philia093")]
        enable_sprout: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum OracleCommand {
    /// List registered OS stack oracles.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Dispatch a registered oracle by name.
    Run {
        name: String,
        #[arg(long, default_value = ".")]
        flake: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(last = true)]
        args: Vec<String>,
    },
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

/// Entrypoint for the `elysian-ctr` companion binary (forwards directly to `ctr`).
pub fn run_ctr_from_env() -> ExitCode {
    let mut args = vec!["ctr".to_string()];
    args.extend(std::env::args().skip(1));
    let mut out = io::stdout();
    let mut err = io::stderr();
    match dispatch(&args, &mut out, &mut err) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            let _ = writeln!(err, "elysian-ctr: {msg}");
            ExitCode::FAILURE
        }
    }
}

pub fn dispatch(args: &[String], out: &mut dyn Write, _err: &mut dyn Write) -> Result<(), String> {
    reject_secret_flags(args)?;
    let argv = std::iter::once("elysian-realm".to_string()).chain(args.iter().cloned());
    let cli = match Cli::try_parse_from(argv) {
        Ok(cli) => cli,
        Err(err) => match err.kind() {
            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                let _ = write!(out, "{err}");
                return Ok(());
            }
            _ => return Err(err.to_string()),
        },
    };
    match cli.command {
        Commands::Info { json } => cmd_info(json, out),
        Commands::LiveUsb { command } => cmd_live_usb(command, out),
        Commands::Provision { command } => cmd_provision(command, out),
        Commands::Install { command } => cmd_install(command, out),
        Commands::Oracle { command } => cmd_oracle(command, out),
        Commands::Privilege { command } => cmd_privilege(command, out),
        Commands::Sshd {
            bind,
            port,
            host_key,
            authorized_keys,
            sftp_root,
            allow_sftp_write,
            allow_classical_kex,
            dry_run,
            json,
        } => cmd_sshd(
            &bind,
            port,
            &host_key,
            &authorized_keys,
            &sftp_root,
            allow_sftp_write,
            allow_classical_kex,
            dry_run,
            json,
            out,
        ),
        Commands::Cpu { command } => cmd_cpu(command, out),
        Commands::GuestAgent { command } => cmd_guest_agent(command, out),
        Commands::Ctr { command } => cmd_ctr(command, out),
        Commands::LiveAi { command } => cmd_live_ai(command, out),
        Commands::Kmod { command } => cmd_kmod(command, out),
        Commands::Ai { command } => cmd_ai(command, out),
        Commands::Audit { command } => cmd_audit(command, out),
        Commands::Ocap { command } => cmd_ocap(command, out),
    }
}

fn cmd_kmod(command: KmodCommand, out: &mut dyn Write) -> Result<(), String> {
    use crate::rkmod::{parse_elf64_module, parse_module_signature};
    match command {
        KmodCommand::Inspect {
            file,
            json: as_json,
        } => {
            let raw = fs::read(&file).map_err(|e| format!("read kernel module `{file}`: {e}"))?;
            let (payload, sig_present) = match parse_module_signature(&raw) {
                Ok(parsed) => (parsed.payload, true),
                Err(_) => (raw.as_slice(), false),
            };
            let elf = parse_elf64_module(payload)
                .map_err(|e| format!("invalid ELF64 kernel module `{file}`: {e}"))?;
            if as_json {
                let obj = json::Value::obj([
                    ("file", json::Value::str(&file)),
                    ("machine", json::Value::Int(i64::from(elf.machine))),
                    ("signed_trailer", json::Value::Bool(sig_present)),
                    (
                        "name",
                        json::Value::str(elf.modinfo.name.as_deref().unwrap_or("")),
                    ),
                    (
                        "vermagic",
                        json::Value::str(elf.modinfo.vermagic.as_deref().unwrap_or("")),
                    ),
                ]);
                let _ = write!(out, "{}", obj.to_pretty_string());
            } else {
                let _ = writeln!(
                    out,
                    "module={} machine=0x{:x} signed_trailer={} vermagic={}",
                    elf.modinfo.name.as_deref().unwrap_or("<unnamed>"),
                    elf.machine,
                    sig_present,
                    elf.modinfo.vermagic.as_deref().unwrap_or("<none>")
                );
            }
            Ok(())
        }
    }
}

fn cmd_ai(command: AiCommand, out: &mut dyn Write) -> Result<(), String> {
    use crate::elysian_ai::{
        DeterministicCpuBackend, InferenceBackend, Qwen3TtsConfig, handle_ai_mcp_request,
        synthesize_speech, try_encode_wav_pcm16_le,
    };
    use crate::live_ai::OptionIndex;
    let mut backend = DeterministicCpuBackend::new(0);
    match command {
        AiCommand::Status { json: as_json } => {
            let caps = backend.caps();
            let kind_name = match backend.kind() {
                crate::elysian_ai::InferenceBackendKind::WgpuVulkan => "wgpu-vulkan",
                crate::elysian_ai::InferenceBackendKind::CudaOxide => "cuda-oxide",
                crate::elysian_ai::InferenceBackendKind::DeterministicCpu => "deterministic-cpu",
            };
            if as_json {
                let obj = json::Value::obj([
                    ("backend", json::Value::str(kind_name)),
                    ("available", json::Value::Bool(backend.is_available())),
                    (
                        "max_vram_bytes",
                        json::Value::Int(caps.max_vram_bytes as i64),
                    ),
                ]);
                let _ = write!(out, "{}", obj.to_pretty_string());
            } else {
                let _ = writeln!(
                    out,
                    "backend={} available={} max_vram_bytes={}",
                    kind_name,
                    backend.is_available(),
                    caps.max_vram_bytes
                );
            }
            Ok(())
        }
        AiCommand::Mcp { request } => {
            let idx = OptionIndex::builtin_elysian();
            let resp = handle_ai_mcp_request(&mut backend, &idx, &request);
            let _ = writeln!(out, "{}", resp.to_compact_string());
            Ok(())
        }
        AiCommand::Tts {
            text,
            json: as_json,
        } => {
            let cfg = Qwen3TtsConfig::default();
            let frame = synthesize_speech(&mut backend, &cfg, &text)
                .map_err(|e| format!("tts synthesis failed: {e:?}"))?;
            let wav =
                try_encode_wav_pcm16_le(&frame).map_err(|e| format!("wav encode failed: {e:?}"))?;
            if as_json {
                let obj = json::Value::obj([
                    (
                        "sample_rate_hz",
                        json::Value::Int(frame.sample_rate_hz as i64),
                    ),
                    ("channels", json::Value::Int(i64::from(frame.channels))),
                    ("samples", json::Value::Int(frame.samples.len() as i64)),
                    ("wav_bytes", json::Value::Int(wav.len() as i64)),
                ]);
                let _ = write!(out, "{}", obj.to_pretty_string());
            } else {
                let _ = writeln!(
                    out,
                    "tts sample_rate_hz={} channels={} samples={} wav_bytes={}",
                    frame.sample_rate_hz,
                    frame.channels,
                    frame.samples.len(),
                    wav.len()
                );
            }
            Ok(())
        }
    }
}

fn cmd_audit(command: AuditCommand, out: &mut dyn Write) -> Result<(), String> {
    use crate::isolation_audit::{
        evaluate_isolation, format_report_json, probe_current_process, validate_tar_link_target,
        validate_tar_path,
    };
    match command {
        AuditCommand::Isolation { json: as_json } => {
            let snap = probe_current_process();
            let rep = evaluate_isolation(snap);
            if as_json {
                let _ = writeln!(out, "{}", format_report_json(&rep));
            } else {
                let _ = writeln!(
                    out,
                    "verdict={} seccomp_mode={} no_new_privs={} exposed_danger_devs=0x{:x}",
                    rep.verdict.as_str(),
                    snap.seccomp_mode,
                    snap.no_new_privs,
                    snap.exposed_danger_devs
                );
            }
            Ok(())
        }
        AuditCommand::TarPath {
            path,
            target,
            json: as_json,
        } => {
            validate_tar_path(&path).map_err(|e| format!("tar path rejected: {e:?}"))?;
            if let Some(ref t) = target {
                validate_tar_link_target(&path, t)
                    .map_err(|e| format!("tar link target rejected: {e:?}"))?;
            }
            if as_json {
                let obj = json::Value::obj([
                    ("valid", json::Value::Bool(true)),
                    ("path", json::Value::str(&path)),
                    ("target", json::Value::str(target.as_deref().unwrap_or(""))),
                ]);
                let _ = write!(out, "{}", obj.to_pretty_string());
            } else {
                let _ = writeln!(out, "valid tar path: {path}");
            }
            Ok(())
        }
    }
}

fn cmd_ocap(command: OcapCommand, out: &mut dyn Write) -> Result<(), String> {
    use crate::ocap::{
        CapcurlPolicy, CapsudoCapability, CapsudoRequest, HttpMethod, validate_capsudo_request,
    };
    match command {
        OcapCommand::ValidateUri {
            url,
            host,
            prefix,
            json: as_json,
        } => {
            let policy = CapcurlPolicy::https_read_only(host, prefix);
            let parsed = policy
                .check_request(HttpMethod::Get, &url)
                .map_err(|e| format!("capcurl denied URI: {e:?}"))?;
            if as_json {
                let obj = json::Value::obj([
                    ("valid", json::Value::Bool(true)),
                    ("scheme", json::Value::str(&parsed.scheme)),
                    ("host", json::Value::str(&parsed.host)),
                    ("port", json::Value::Int(i64::from(parsed.port))),
                    ("path", json::Value::str(&parsed.path)),
                ]);
                let _ = write!(out, "{}", obj.to_pretty_string());
            } else {
                let _ = writeln!(
                    out,
                    "allowed {}://{}:{}{}",
                    parsed.scheme, parsed.host, parsed.port, parsed.path
                );
            }
            Ok(())
        }
        OcapCommand::ValidateRequest {
            socket,
            exe,
            cwd,
            allow_args,
            args,
            json: as_json,
        } => {
            let cap = CapsudoCapability {
                socket_path: socket,
                executable: exe.clone(),
                allowed_args: allow_args,
                allowed_env_keys: vec![],
                pinned_cwd: cwd.clone(),
                max_args: 64,
            };
            let req = CapsudoRequest {
                executable: exe,
                args,
                env: std::collections::BTreeMap::new(),
                cwd,
            };
            validate_capsudo_request(&cap, &req)
                .map_err(|e| format!("capsudo denied request: {e:?}"))?;
            if as_json {
                let obj = json::Value::obj([
                    ("valid", json::Value::Bool(true)),
                    ("executable", json::Value::str(&req.executable)),
                    ("argc", json::Value::Int(req.args.len() as i64)),
                ]);
                let _ = write!(out, "{}", obj.to_pretty_string());
            } else {
                let _ = writeln!(
                    out,
                    "valid capsudo request: {} ({} arg(s))",
                    req.executable,
                    req.args.len()
                );
            }
            Ok(())
        }
    }
}

fn cmd_live_ai(command: LiveAiCommand, out: &mut dyn Write) -> Result<(), String> {
    use crate::live_ai::{OptionIndex, handle_mcp_request};
    let index = OptionIndex::builtin_elysian();
    match command {
        LiveAiCommand::Mcp { request } => {
            let resp = handle_mcp_request(&index, &request);
            writeln!(out, "{}", resp.to_pretty_string()).map_err(|e| e.to_string())
        }
        LiveAiCommand::Search {
            query,
            limit,
            json: as_json,
        } => {
            let hits = index.search(&query, limit);
            if as_json {
                let arr = json::Value::Array(
                    hits.iter()
                        .map(|e| {
                            json::Value::obj([
                                ("name", json::Value::str(&e.name)),
                                ("type", json::Value::str(&e.option_type)),
                                ("default", json::Value::str(&e.default_value)),
                                ("description", json::Value::str(&e.description)),
                            ])
                        })
                        .collect(),
                );
                writeln!(
                    out,
                    "{}",
                    json::Value::obj([("options", arr)]).to_pretty_string()
                )
                .map_err(|e| e.to_string())
            } else {
                for e in hits {
                    writeln!(out, "{} ({}) = {}", e.name, e.option_type, e.default_value)
                        .map_err(|err| err.to_string())?;
                }
                Ok(())
            }
        }
    }
}

fn cmd_guest_agent(command: GuestAgentCommand, out: &mut dyn Write) -> Result<(), String> {
    use crate::guest_agent::{
        ClipboardDirection, ClipboardMime, DEFAULT_CLIPBOARD_BYTES, HYPERV_ENHANCED_RDP_PORT,
        MAX_CLIPBOARD_BYTES, TransferFlow, VmClipboardPolicy,
    };
    match command {
        GuestAgentCommand::Status { json: as_json } => {
            if as_json {
                let doc = json::Value::obj([
                    ("agent", json::Value::str("elysian-guest-agent")),
                    ("default_direction", json::Value::str("disabled")),
                    (
                        "default_max_payload_bytes",
                        json::Value::Int(DEFAULT_CLIPBOARD_BYTES as i64),
                    ),
                    (
                        "hard_max_payload_bytes",
                        json::Value::Int(MAX_CLIPBOARD_BYTES as i64),
                    ),
                    (
                        "hyperv_enhanced_rdp_port",
                        json::Value::Int(i64::from(HYPERV_ENHANCED_RDP_PORT)),
                    ),
                    (
                        "backends",
                        json::Value::Array(vec![
                            json::Value::str("spice-vdagent"),
                            json::Value::str("qemu-guest-agent"),
                            json::Value::str("wayland-data-control"),
                            json::Value::str("hyperv-enhanced-rdp"),
                        ]),
                    ),
                ]);
                writeln!(out, "{}", doc.to_pretty_string()).map_err(|e| e.to_string())?;
            } else {
                writeln!(
                    out,
                    "elysian-guest-agent (default=disabled, max={}B, hv-rdp=vsock:{})",
                    DEFAULT_CLIPBOARD_BYTES, HYPERV_ENHANCED_RDP_PORT
                )
                .map_err(|e| e.to_string())?;
            }
            Ok(())
        }
        GuestAgentCommand::CheckPolicy {
            vm_id,
            direction,
            flow,
            mime,
            bytes,
            allow_images,
            allow_files,
            json: as_json,
        } => {
            let dir = ClipboardDirection::parse(&direction)
                .map_err(|_| format!("invalid clipboard direction `{direction}`"))?;
            let flow = match flow.as_str() {
                "host-to-guest" | "h2g" => TransferFlow::HostToGuest,
                "guest-to-host" | "g2h" => TransferFlow::GuestToHost,
                _ => return Err(format!("invalid clipboard flow `{flow}`")),
            };
            let mime = match mime.as_str() {
                "text" | "text/plain" => ClipboardMime::TextPlainUtf8,
                "image" | "image/png" => ClipboardMime::ImagePng,
                "file" | "text/uri-list" => ClipboardMime::UriList,
                _ => return Err(format!("invalid clipboard mime `{mime}`")),
            };
            let policy = VmClipboardPolicy {
                vm_id: vm_id.clone(),
                direction: dir,
                max_payload_bytes: DEFAULT_CLIPBOARD_BYTES,
                allow_images,
                allow_files,
                allow_rdp_enhanced_session: false,
            };
            let allowed = policy.check_transfer(flow, mime, bytes);
            if as_json {
                let doc = json::Value::obj([
                    ("vm_id", json::Value::str(&vm_id)),
                    ("direction", json::Value::str(dir.as_str())),
                    ("mime", json::Value::str(mime.as_str())),
                    ("bytes", json::Value::Int(bytes as i64)),
                    ("allowed", json::Value::Bool(allowed.is_ok())),
                ]);
                writeln!(out, "{}", doc.to_pretty_string()).map_err(|e| e.to_string())?;
            }
            allowed.map_err(|e| format!("clipboard transfer denied: {e:?}"))
        }
    }
}

fn cmd_info(as_json: bool, out: &mut dyn Write) -> Result<(), String> {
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

fn cmd_live_usb(command: LiveUsbCommand, out: &mut dyn Write) -> Result<(), String> {
    match command {
        LiveUsbCommand::Plan {
            flake,
            elysia_efi,
            json: as_json,
        } => {
            let plan = LiveUsbBuildPlan::new(flake, elysia_efi);
            if as_json {
                let _ = write!(out, "{}", plan.to_json().to_pretty_string());
            } else {
                let _ = write!(out, "{}", plan.format_text());
            }
            Ok(())
        }
        LiveUsbCommand::Build {
            flake,
            elysia_efi,
            json: as_json,
            apply,
        } => {
            let plan = LiveUsbBuildPlan::new(flake, elysia_efi);
            if as_json {
                let _ = write!(out, "{}", plan.to_json().to_pretty_string());
            } else {
                let _ = write!(out, "{}", plan.format_text());
            }
            if apply {
                run_build(&plan, true)?;
            } else {
                let _ = writeln!(out, "(dry-run: pass --apply to execute nix build)");
            }
            Ok(())
        }
        LiveUsbCommand::Flash {
            iso,
            target,
            allow_image_file,
            apply,
            yes_erase_target,
        } => {
            let iso_p = Path::new(&iso);
            let tgt_p = Path::new(&target);
            let bytes = flash_iso(iso_p, tgt_p, apply, yes_erase_target, allow_image_file)?;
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
        LiveUsbCommand::Verify {
            iso,
            sha256,
            json: as_json,
        } => {
            let iso_p = Path::new(&iso);
            let report = verify_iso(iso_p, sha256.as_deref())?;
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
    }
}

enum ProvisionAction {
    Validate,
    Plan {
        as_json: bool,
    },
    Apply {
        as_json: bool,
        apply: bool,
        yes_erase: bool,
    },
}

fn run_provision_spec(
    spec_args: SpecSelectArgs,
    root: &str,
    action: ProvisionAction,
    out: &mut dyn Write,
) -> Result<(), String> {
    let profile_opts = CyreneProfileOptions {
        rpool_topology: spec_args.topology,
        include_bpool: spec_args.with_bpool,
        include_agents: if spec_args.no_agents {
            Some(false)
        } else {
            None
        },
        ..CyreneProfileOptions::default()
    };
    let (_, spec) = load_spec(
        spec_args.profile.as_deref(),
        spec_args.spec.as_deref(),
        &profile_opts,
    )?;
    let is_applying = matches!(action, ProvisionAction::Apply { apply: true, .. });
    let opts = PlanOptions {
        allow_unsafe_zvol_swap: spec_args.allow_unsafe_zvol_swap,
        allow_image_files: spec_args.allow_image_files,
        mount_root: root.to_string(),
        mode: if is_applying { "apply" } else { "dry-run" }.into(),
        ..PlanOptions::default()
    };
    let plan = build_plan(&spec, &opts).map_err(|e| e.to_string())?;
    match action {
        ProvisionAction::Validate => {
            let _ = writeln!(
                out,
                "valid: {} disk(s), {} command(s), {} warning(s)",
                plan.disks.len(),
                plan.commands.len(),
                plan.warnings.len()
            );
        }
        ProvisionAction::Plan { as_json } => {
            if as_json {
                let _ = write!(out, "{}", plan.to_json().to_pretty_string());
            } else {
                let _ = write!(out, "{}", plan.format_text());
            }
        }
        ProvisionAction::Apply {
            as_json,
            apply,
            yes_erase,
        } => {
            if as_json {
                let _ = write!(out, "{}", plan.to_json().to_pretty_string());
            } else {
                let _ = write!(out, "{}", plan.format_text());
            }
            if apply {
                execute_plan(&plan, true, yes_erase).map_err(|e| e.to_string())?;
            } else {
                let _ = writeln!(out, "(dry-run: pass --apply --yes-erase-disks to execute)");
            }
        }
    }
    Ok(())
}

fn cmd_provision(command: ProvisionCommand, out: &mut dyn Write) -> Result<(), String> {
    match command {
        ProvisionCommand::Profiles { json: as_json } => {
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
            Ok(())
        }
        ProvisionCommand::VerifyImage {
            image,
            zdb_bin,
            zdb_full,
            json: as_json,
        } => {
            let report = verify_pool_with_zdb(&image, &zdb_bin, zdb_full);
            if as_json {
                let _ = write!(out, "{}", report.to_json().to_pretty_string());
            } else {
                let _ = writeln!(out, "status: {}", report.status.as_str());
                let _ = writeln!(out, "target: {}", report.target);
                let _ = writeln!(out, "detail: {}", report.detail);
            }
            if report.status == ZdbStatus::Fail {
                return Err(format!("zdb verification failed for `{image}`"));
            }
            Ok(())
        }
        ProvisionCommand::Validate { spec } => {
            run_provision_spec(spec, "/mnt", ProvisionAction::Validate, out)
        }
        ProvisionCommand::Plan { spec, root, json } => {
            run_provision_spec(spec, &root, ProvisionAction::Plan { as_json: json }, out)
        }
        ProvisionCommand::Apply {
            spec,
            root,
            json,
            apply,
            yes_erase_disks,
        } => run_provision_spec(
            spec,
            &root,
            ProvisionAction::Apply {
                as_json: json,
                apply,
                yes_erase: yes_erase_disks,
            },
            out,
        ),
    }
}

fn cmd_install(command: InstallCommand, out: &mut dyn Write) -> Result<(), String> {
    let (args, is_apply_cmd, apply, yes_erase) = match command {
        InstallCommand::Plan { args } => (args, false, false, false),
        InstallCommand::Apply {
            args,
            apply,
            yes_erase_disks,
        } => (args, true, apply, yes_erase_disks),
        InstallCommand::Tui {
            profile,
            flake,
            root,
            topology,
            with_bpool,
            no_agents,
            allow_image_files,
            verify_zdb,
            enable_sprout,
            json,
        } => {
            if find_profile(&profile).is_none() {
                return Err(format!("unknown profile `{profile}` (available: cyrene)"));
            }
            let mut state = WizardState::new(detect_env_summary());
            state.profile = profile;
            state.flake_ref = flake;
            state.mount_root = root;
            state.with_bpool = with_bpool;
            state.include_agents = !no_agents;
            state.allow_image_files = allow_image_files;
            if verify_zdb {
                state.verify_zdb = true;
            }
            state.enable_sprout = enable_sprout;
            if let Some(topo_str) = topology {
                let topo = match topo_str.as_str() {
                    "single" => Topology::Single,
                    "mirror" => Topology::Mirror,
                    "raidz1" => Topology::Raidz1,
                    "raidz2" => Topology::Raidz2,
                    "raidz3" => Topology::Raidz3,
                    other => {
                        return Err(format!(
                            "unknown topology `{other}` (expected single|mirror|raidz1|raidz2|raidz3)"
                        ));
                    }
                };
                state.topology = topo;
                state.disk_count = topo.min_disks();
            }
            state.recompute_preflight();
            return run_tui(state, json).map(|_| ());
        }
    };
    let profile_opts = CyreneProfileOptions {
        rpool_topology: args.topology,
        include_bpool: args.with_bpool,
        include_agents: if args.no_agents { Some(false) } else { None },
        ..CyreneProfileOptions::default()
    };
    let (label, spec) = load_spec(args.profile.as_deref(), args.spec.as_deref(), &profile_opts)?;
    let storage = build_plan(
        &spec,
        &PlanOptions {
            allow_unsafe_zvol_swap: false,
            allow_image_files: args.allow_image_files,
            mount_root: args.root.clone(),
            mode: if is_apply_cmd && apply {
                "apply".into()
            } else {
                "dry-run".into()
            },
            ..PlanOptions::default()
        },
    )
    .map_err(|e| e.to_string())?;
    let plan = InstallPlan::build_with_options(
        label,
        &args.flake,
        &args.root,
        args.enable_sprout,
        args.verify_zdb,
        storage,
    );
    if args.json {
        let _ = write!(out, "{}", plan.to_json().to_pretty_string());
    } else {
        let _ = write!(out, "{}", plan.format_text());
    }
    if is_apply_cmd && apply {
        execute_install(&plan, true, yes_erase)?;
    } else if is_apply_cmd {
        let _ = writeln!(out, "(dry-run: pass --apply --yes-erase-disks to execute)");
    }
    Ok(())
}

fn cmd_privilege(command: PrivilegeCommand, out: &mut dyn Write) -> Result<(), String> {
    use std::io::IsTerminal;

    let interactive = io::stdin().is_terminal() && io::stdout().is_terminal();
    let probe = probe_env(interactive);
    match command {
        PrivilegeCommand::Probe { json: as_json } => {
            let backend = select_backend(probe);
            if as_json {
                let doc = json::Value::obj([
                    ("backend", json::Value::str(backend_slug(backend))),
                    ("is_root", json::Value::Bool(probe.is_root)),
                    ("graphical", json::Value::Bool(probe.graphical)),
                    ("interactive", json::Value::Bool(probe.interactive)),
                    ("has_pkexec", json::Value::Bool(probe.has_pkexec)),
                    ("has_run0", json::Value::Bool(probe.has_run0)),
                    ("has_sudo", json::Value::Bool(probe.has_sudo)),
                ]);
                let _ = write!(out, "{}", doc.to_pretty_string());
            } else {
                let _ = writeln!(out, "backend: {}", backend_slug(backend));
                let _ = writeln!(out, "is_root: {}", probe.is_root);
                let _ = writeln!(out, "graphical: {}", probe.graphical);
                let _ = writeln!(out, "interactive: {}", probe.interactive);
                let _ = writeln!(
                    out,
                    "available: pkexec={} run0={} sudo={}",
                    probe.has_pkexec, probe.has_run0, probe.has_sudo
                );
            }
            Ok(())
        }
        PrivilegeCommand::Plan {
            action: action_slug,
            exe,
            targets,
            allow_non_dev,
            json: as_json,
            args,
        } => {
            let action = parse_action_slug(&action_slug)
                .ok_or_else(|| format!("unknown privilege action `{action_slug}`"))?;
            let target_paths = targets
                .into_iter()
                .map(|p| TargetPath::block_device(p, allow_non_dev))
                .collect();
            let req = crate::privilege::CommandRequest {
                action,
                executable: exe,
                args,
                targets: target_paths,
                extra_env: std::collections::BTreeMap::new(),
            };
            // Allow planning previews even when running non-interactively by checking
            // policy rules against an interactive probe if the live session is headless.
            let plan_probe = if matches!(
                select_backend(probe),
                crate::privilege::Backend::Refuse { .. }
            ) && (probe.has_pkexec || probe.has_run0 || probe.has_sudo)
            {
                crate::privilege::EnvProbe {
                    interactive: true,
                    ..probe
                }
            } else {
                probe
            };
            let cmd = build_elevated_command(&req, plan_probe).map_err(|e| e.to_string())?;
            if as_json {
                let doc = json::Value::obj([
                    ("action", json::Value::str(cmd.action.slug())),
                    ("backend", json::Value::str(backend_slug(cmd.backend))),
                    (
                        "polkit_action_id",
                        cmd.polkit_action_id
                            .map_or(json::Value::Null, json::Value::str),
                    ),
                    ("env_clear", json::Value::Bool(cmd.env_clear)),
                    (
                        "argv",
                        json::Value::Array(cmd.argv.iter().map(json::Value::str).collect()),
                    ),
                ]);
                let _ = write!(out, "{}", doc.to_pretty_string());
            } else {
                let _ = writeln!(out, "action: {}", cmd.action.slug());
                let _ = writeln!(out, "backend: {}", backend_slug(cmd.backend));
                if let Some(id) = cmd.polkit_action_id {
                    let _ = writeln!(out, "polkit_action_id: {id}");
                }
                let _ = writeln!(out, "env_clear: {}", cmd.env_clear);
                let _ = writeln!(out, "argv: {}", cmd.argv.join(" "));
            }
            Ok(())
        }
    }
}

fn cmd_oracle(command: OracleCommand, out: &mut dyn Write) -> Result<(), String> {
    match command {
        OracleCommand::List { json: as_json } => {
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
        OracleCommand::Run {
            name,
            flake,
            dry_run,
            args,
        } => {
            let argv = run_oracle(&name, &flake, &args, dry_run)?;
            if dry_run {
                let _ = writeln!(out, "{}", argv.join(" "));
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_sshd(
    bind: &str,
    port: u16,
    host_key_path: &str,
    authorized_keys_path: &str,
    sftp_root: &str,
    allow_sftp_write: bool,
    allow_classical_kex: bool,
    dry_run: bool,
    as_json: bool,
    out: &mut dyn Write,
) -> Result<(), String> {
    let policy = SshPolicy {
        port,
        require_pq_kex: !allow_classical_kex,
        ..SshPolicy::default()
    };
    policy.validate().map_err(|e| e.as_str().to_string())?;

    let ip: std::net::IpAddr = bind
        .parse()
        .map_err(|e| format!("invalid --bind address `{bind}`: {e}"))?;
    let bind_addr = std::net::SocketAddr::new(ip, port);

    if dry_run {
        if as_json {
            let doc = json::Value::obj([
                ("server_id", json::Value::str(SERVER_ID)),
                ("bind_addr", json::Value::str(bind_addr.to_string())),
                ("port", json::Value::Int(i64::from(port))),
                ("require_pq_kex", json::Value::Bool(policy.require_pq_kex)),
                ("allow_password_auth", json::Value::Bool(false)),
                ("allow_sftp_write", json::Value::Bool(allow_sftp_write)),
                ("host_key_path", json::Value::str(host_key_path)),
                (
                    "authorized_keys_path",
                    json::Value::str(authorized_keys_path),
                ),
                ("sftp_root", json::Value::str(sftp_root)),
                ("dry_run", json::Value::Bool(true)),
            ]);
            let _ = write!(out, "{}", doc.to_pretty_string());
        } else {
            let _ = writeln!(
                out,
                "sshd dry-run: {SERVER_ID} bind={bind_addr} pq_kex={} password_auth=false sftp_write={allow_sftp_write} sftp_root={sftp_root}",
                policy.require_pq_kex
            );
        }
        return Ok(());
    }

    let auth_contents = fs::read_to_string(authorized_keys_path)
        .map_err(|e| format!("failed to read authorized_keys `{authorized_keys_path}`: {e}"))?;
    let authorized_keys = parse_and_validate_authorized_keys(&auth_contents, &policy)?;

    // Never log key material or passphrases.
    let host_key = russh::keys::load_secret_key(host_key_path, None)
        .map_err(|_| format!("failed to load Ed25519 host key from `{host_key_path}`"))?;

    let cfg = SshServerConfig {
        policy,
        host_key,
        authorized_keys,
        sftp_root: Path::new(sftp_root).to_path_buf(),
        allow_sftp_write,
        bind_addr,
        max_tracked_peers: DEFAULT_MAX_TRACKED_PEERS,
    };
    run_sshd_blocking(cfg)
}

fn resolve_cpu_ids_or_all(
    cpus_opt: Option<&str>,
    sysfs_root: &Path,
) -> Result<(Vec<u32>, Vec<u32>), String> {
    let summary = inspect_cpu_topology(sysfs_root);
    let rt_isolated = match summary.rt_isolated_cpus.as_deref() {
        Some(spec) if !spec.trim().is_empty() => parse_cpu_list(spec)?,
        _ => Vec::new(),
    };
    let cpu_ids = match cpus_opt {
        Some(spec) => parse_cpu_list(spec)?,
        None => {
            if summary.cpus.is_empty() {
                vec![0]
            } else {
                summary.cpus.iter().map(|c| c.cpu_id).collect()
            }
        }
    };
    Ok((cpu_ids, rt_isolated))
}

fn cpu_is_interactive() -> bool {
    use std::io::IsTerminal;
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

fn cmd_cpu(command: CpuCommand, out: &mut dyn Write) -> Result<(), String> {
    match command {
        CpuCommand::Status {
            sysfs_root,
            json: as_json,
        } => {
            let summary = inspect_cpu_topology(Path::new(&sysfs_root));
            if as_json {
                let _ = write!(out, "{}", summary.to_json().to_pretty_string());
            } else {
                let _ = writeln!(
                    out,
                    "cpus={} amd_x3d_mode={} amd_pstate={} rt_isolated={}",
                    summary.cpus.len(),
                    summary.amd_x3d_mode.map_or("n/a", X3dMode::as_str),
                    summary.amd_pstate_status.as_deref().unwrap_or("n/a"),
                    summary.rt_isolated_cpus.as_deref().unwrap_or("none")
                );
                for c in &summary.cpus {
                    let _ = writeln!(
                        out,
                        "  cpu{:<3} class={:<20} driver={} gov={} epp={}",
                        c.cpu_id,
                        c.core_type.as_str(),
                        c.scaling_driver.as_deref().unwrap_or("-"),
                        c.governor.as_deref().unwrap_or("-"),
                        c.epp.as_deref().unwrap_or("-")
                    );
                }
            }
            Ok(())
        }
        CpuCommand::Epp {
            sysfs_root,
            json: as_json,
        } => {
            let summary = inspect_cpu_topology(Path::new(&sysfs_root));
            if as_json {
                let rows: Vec<json::Value> = summary
                    .cpus
                    .iter()
                    .map(|c| {
                        let avail: Vec<json::Value> =
                            c.available_epp.iter().map(json::Value::str).collect();
                        json::Value::obj([
                            ("cpu_id", json::Value::Int(i64::from(c.cpu_id))),
                            (
                                "epp",
                                c.epp.as_deref().map_or(json::Value::Null, json::Value::str),
                            ),
                            ("available", json::Value::Array(avail)),
                        ])
                    })
                    .collect();
                let doc = json::Value::obj([("cpus", json::Value::Array(rows))]);
                let _ = write!(out, "{}", doc.to_pretty_string());
            } else {
                for c in &summary.cpus {
                    let _ = writeln!(
                        out,
                        "cpu{}\tepp={}\tavailable={}",
                        c.cpu_id,
                        c.epp.as_deref().unwrap_or("-"),
                        c.available_epp.join(",")
                    );
                }
            }
            Ok(())
        }
        CpuCommand::X3dMode {
            mode,
            sysfs_root,
            exe,
            dry_run,
            json: as_json,
        } => {
            let Some(mode_raw) = mode else {
                let summary = inspect_cpu_topology(Path::new(&sysfs_root));
                let cur = summary.amd_x3d_mode.map_or("unavailable", X3dMode::as_str);
                if as_json {
                    let doc = json::Value::obj([(
                        "amd_x3d_mode",
                        summary
                            .amd_x3d_mode
                            .map_or(json::Value::Null, |m| json::Value::str(m.as_str())),
                    )]);
                    let _ = write!(out, "{}", doc.to_pretty_string());
                } else {
                    let _ = writeln!(out, "{cur}");
                }
                return Ok(());
            };
            let parsed_mode = X3dMode::parse(&mode_raw)?;
            let broker = ElevationBroker::new(probe_env(cpu_is_interactive()), dry_run);
            let plan = plan_set_x3d_mode(parsed_mode, &exe, broker)?;
            if as_json {
                let _ = write!(out, "{}", plan.to_json().to_pretty_string());
            } else {
                let _ = writeln!(
                    out,
                    "cpu x3d-mode plan ({}): {} (plan-only: no /sys writes executed)",
                    plan.elevated
                        .polkit_action_id
                        .unwrap_or("moe.dabney.elysian.cpu.tune"),
                    plan.description
                );
            }
            Ok(())
        }
        CpuCommand::Profile {
            name,
            epp,
            cpus,
            sysfs_root,
            exe,
            dry_run,
            json: as_json,
        } => {
            let profile = SchedulerProfile::parse(&name)?;
            let epp_override = epp.as_deref().map(EppMode::parse).transpose()?;
            let (cpu_ids, rt_isolated) =
                resolve_cpu_ids_or_all(cpus.as_deref(), Path::new(&sysfs_root))?;
            let broker = ElevationBroker::new(probe_env(cpu_is_interactive()), dry_run);
            let plan =
                plan_apply_profile(profile, epp_override, &cpu_ids, &rt_isolated, &exe, broker)?;
            if as_json {
                let _ = write!(out, "{}", plan.to_json().to_pretty_string());
            } else {
                let _ = writeln!(
                    out,
                    "cpu profile plan: {} (plan-only: no /sys writes executed)",
                    plan.description
                );
            }
            Ok(())
        }
        CpuCommand::SetEpp {
            value,
            cpus,
            sysfs_root,
            exe,
            dry_run,
            json: as_json,
        } => {
            let parsed_epp = EppMode::parse(&value)?;
            let (cpu_ids, rt_isolated) =
                resolve_cpu_ids_or_all(cpus.as_deref(), Path::new(&sysfs_root))?;
            let broker = ElevationBroker::new(probe_env(cpu_is_interactive()), dry_run);
            let plan = plan_set_epp(parsed_epp, &cpu_ids, &rt_isolated, &exe, broker)?;
            if as_json {
                let _ = write!(out, "{}", plan.to_json().to_pretty_string());
            } else {
                let _ = writeln!(
                    out,
                    "cpu set-epp plan: {} (plan-only: no /sys writes executed)",
                    plan.description
                );
            }
            Ok(())
        }
    }
}

fn cmd_ctr(command: CtrCommand, out: &mut dyn Write) -> Result<(), String> {
    match command {
        CtrCommand::List { json: as_json } => {
            let snap = ContainerSnapshot::preview_sample();
            if as_json {
                let _ = write!(out, "{}", snap.to_json().to_pretty_string());
            } else {
                let _ = writeln!(
                    out,
                    "containers={} leases={} gpus={} (read-only preview: no live pod.sock attached)",
                    snap.containers.len(),
                    snap.leases.len(),
                    snap.gpus.len()
                );
                for c in &snap.containers {
                    let _ = writeln!(
                        out,
                        "  {:<16} tier={:<16} state={:<8} leases={} gpus={}",
                        c.spec.id,
                        c.spec.tier.as_str(),
                        c.state.as_str(),
                        c.held_leases.len(),
                        c.held_gpus.len()
                    );
                }
            }
            Ok(())
        }
        CtrCommand::Inspect { id, json: as_json } => {
            let snap = ContainerSnapshot::preview_sample();
            let rec = snap
                .containers
                .iter()
                .find(|c| c.spec.id == id)
                .ok_or_else(|| format!("container `{id}` not found in snapshot"))?;
            if as_json {
                let _ = write!(out, "{}", rec.to_json().to_pretty_string());
            } else {
                let _ = writeln!(
                    out,
                    "id={} tier={} state={} leases={} gpus={}",
                    rec.spec.id,
                    rec.spec.tier.as_str(),
                    rec.state.as_str(),
                    rec.held_leases.join(","),
                    rec.held_gpus.join(",")
                );
            }
            Ok(())
        }
        CtrCommand::Validate {
            spec: spec_path,
            json: as_json,
        } => {
            let raw = fs::read_to_string(&spec_path)
                .map_err(|e| format!("read OCI spec `{spec_path}`: {e}"))?;
            let spec = OciSpec::from_json_str(&raw)?;
            if as_json {
                let _ = write!(out, "{}", spec.to_json().to_pretty_string());
            } else {
                let _ = writeln!(
                    out,
                    "valid OCI {} spec: id={} tier={}",
                    spec.oci_version,
                    spec.id,
                    spec.tier.as_str()
                );
            }
            Ok(())
        }
        CtrCommand::Tui { json: as_json } => {
            run_ctr_tui(CtrState::preview_default(), as_json)?;
            Ok(())
        }
        CtrCommand::Gui {
            headless,
            width,
            height,
            scale,
            high_contrast,
        } => {
            use crate::ctr_gui::{
                render_headless, resolve_wayland_endpoint_from_env, scene::GuiConfig,
            };
            let state = CtrState::preview_default();
            let cfg = GuiConfig::new(width, height, scale);
            if headless {
                let (frame, fb) = render_headless(&state, &cfg, high_contrast);
                let digest = fb.fnv1a_digest();
                let _ = writeln!(
                    out,
                    "{{\"schema\":\"elysia-ctr-gui/v1\",\"mode\":\"headless-preview\",\"width\":{},\"height\":{},\"scale\":{},\"fb_width\":{},\"fb_height\":{},\"high_contrast\":{},\"nodes\":{},\"framebuffer_fnv1a\":\"{digest:016x}\"}}",
                    frame.width,
                    frame.height,
                    cfg.scale,
                    fb.width,
                    fb.height,
                    high_contrast,
                    frame.nodes.len()
                );
                Ok(())
            } else {
                let ep = resolve_wayland_endpoint_from_env()?;
                Err(format!(
                    "live Wayland event loop not attached (socket `{}`); use `--headless`",
                    ep.socket_path.display()
                ))
            }
        }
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
        assert!(out.contains("\"philia093\""));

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

        let (res, _) = run(&["provision", "plan", "--profile", "cyrene", "--secret=leak"]);
        assert!(res.is_err());

        let (res, out) = run(&["oracle", "run", "zts", "--dry-run"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("elysian-zts-runner"));

        let (res, out) = run(&[
            "oracle",
            "run",
            "live-usb-zfs",
            "--dry-run",
            "--",
            "--mode",
            "plan",
        ]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("elysian-live-usb-zfs-harness -- --mode plan"));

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

    #[test]
    fn clap_help_version_and_conflict_checks() {
        let (res, out) = run(&["--help"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("elysian-realm"));

        let (res, out) = run(&["--version"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains(VERSION));

        let (res, _) = run(&[
            "provision",
            "plan",
            "--profile",
            "cyrene",
            "--spec",
            "spec.json",
        ]);
        assert!(res.is_err());

        let (res, _) = run(&["provision", "plan"]);
        assert!(res.is_err());

        let (res, _) = run(&["unknown-subcommand"]);
        assert!(res.is_err());

        let (res, _) = run(&["install", "tui", "--json"]);
        assert!(res.is_err(), "install tui --json must fail closed");

        let (res, out) = run(&["privilege", "probe", "--json"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("\"backend\""));

        let (res, _) = run(&[
            "privilege",
            "plan",
            "--action",
            "info",
            "--exe",
            "/nix/store/x/bin/elysian-realm",
        ]);
        assert!(res.is_err(), "unprivileged action must never elevate");

        let (res, _) = run(&[
            "privilege",
            "plan",
            "--action",
            "liveusb-flash",
            "--exe",
            "/bin/sh",
        ]);
        assert!(res.is_err(), "shell executable must be refused");

        let (res, _) = run(&[
            "privilege",
            "plan",
            "--action",
            "liveusb-flash",
            "--exe",
            "/nix/store/x/bin/elysian-realm",
            "--target",
            "/tmp/disk.img",
        ]);
        assert!(
            res.is_err(),
            "non-/dev/ target must be refused without opt-in"
        );

        let (res, out) = run(&[
            "sshd",
            "--host-key",
            "/etc/elysian/ssh_host_ed25519_key",
            "--authorized-keys",
            "/etc/elysian/authorized_keys",
            "--sftp-root",
            "/srv/sftp",
            "--dry-run",
            "--json",
        ]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("\"port\": 42069"));
        assert!(out.contains("\"require_pq_kex\": true"));
        assert!(out.contains("\"allow_password_auth\": false"));
        assert!(out.contains("\"allow_sftp_write\": false"));

        let (res, _) = run(&[
            "sshd",
            "--port",
            "0",
            "--host-key",
            "/etc/elysian/ssh_host_ed25519_key",
            "--authorized-keys",
            "/etc/elysian/authorized_keys",
            "--sftp-root",
            "/srv/sftp",
            "--dry-run",
        ]);
        assert!(res.is_err(), "sshd port 0 must fail closed");

        let (res, out) = run(&["cpu", "status", "--sysfs-root", "/nonexistent", "--json"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("\"cpu_count\": 0"));

        let (res, out) = run(&["cpu", "epp", "--sysfs-root", "/nonexistent", "--json"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("\"cpus\""));

        let (res, _) = run(&["cpu", "x3d-mode", "--mode", "bogus", "--dry-run"]);
        assert!(res.is_err(), "invalid amd_x3d_mode must fail closed");

        let (res, _) = run(&["cpu", "profile", "--name", "bogus", "--dry-run"]);
        assert!(res.is_err(), "invalid scheduler profile must fail closed");

        let (res, _) = run(&["cpu", "set-epp", "--value", "bogus", "--dry-run"]);
        assert!(res.is_err(), "invalid EPP mode must fail closed");

        let (res, out) = run(&["guest-agent", "status", "--json"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("\"elysian-guest-agent\""));
        assert!(out.contains("\"default_direction\": \"disabled\""));

        let (res, _) = run(&["guest-agent", "check-policy", "--vm-id", "untrusted"]);
        assert!(res.is_err(), "default guest-agent policy must fail closed");

        let (res, out) = run(&[
            "guest-agent",
            "check-policy",
            "--vm-id",
            "ws0",
            "--direction",
            "host-to-guest",
            "--flow",
            "host-to-guest",
            "--mime",
            "text",
            "--bytes",
            "16",
            "--json",
        ]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("\"allowed\": true"));

        let (res, out) = run(&["ctr", "list", "--json"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("ml-infer-01"));
        assert!(out.contains("lease-01"));
        assert!(out.contains("0000:01:00.0"));

        let (res, out) = run(&["ctr", "inspect", "--id", "build-uvm-02", "--json"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("elysian-microvm"));

        let (res, _) = run(&["ctr", "inspect", "--id", "missing"]);
        assert!(res.is_err());

        let (res, _) = run(&["ctr", "tui", "--json"]);
        assert!(res.is_err(), "ctr tui must refuse --json");

        // Backwards-compatible --moss-efi alias still works alongside --elysia-efi.
        let (res, out) = run(&["live-usb", "plan", "--elysia-efi", "/tmp/e.efi", "--json"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("/tmp/e.efi"));
        let (res, out) = run(&["live-usb", "plan", "--moss-efi", "/tmp/m.efi", "--json"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("/tmp/m.efi"));

        let (res, out) = run(&["live-ai", "search", "--query", "usePhiLia093", "--json"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("elysian.boot.usePhiLia093"));

        let (res, out) = run(&["live-ai", "search", "--query", "useSprout", "--json"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("cyrene.boot.useSprout"));

        let (res, out) = run(&[
            "live-ai",
            "mcp",
            "--request",
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
        ]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("elysian-mcp-nixos-offline"));
    }

    #[test]
    fn wave25_cli_subcommands_wire_and_fail_closed() {
        let (res, out) = run(&["ai", "status", "--json"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("deterministic-cpu"));

        let (res, out) = run(&["ai", "tts", "--text", "hello", "--json"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("\"wav_bytes\""));

        let (res, out) = run(&["audit", "isolation", "--json"]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("\"verdict\""));

        let (res, _) = run(&["audit", "tar-path", "--path", "a/b", "--target", "C:evil"]);
        assert!(res.is_err());

        let (res, out) = run(&[
            "ocap",
            "validate-uri",
            "--url",
            "https://cache.nixos.org/narinfo/abc",
            "--host",
            "cache.nixos.org",
            "--prefix",
            "/narinfo/",
            "--json",
        ]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("\"valid\": true"));

        let (res, _) = run(&[
            "ocap",
            "validate-uri",
            "--url",
            "https://[::ffff:127.0.0.1]/narinfo/abc",
            "--host",
            "::ffff:127.0.0.1",
            "--prefix",
            "/narinfo/",
        ]);
        assert!(res.is_err());

        let (res, out) = run(&[
            "ocap",
            "validate-request",
            "--socket",
            "/run/elysian/capsudo.sock",
            "--exe",
            "/run/current-system/sw/bin/zpool",
            "--allow-arg",
            "status",
            "--arg",
            "status",
            "--json",
        ]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("\"valid\": true"));

        let (res, _) = run(&["kmod", "inspect", "--file", "/nonexistent/mod.ko"]);
        assert!(res.is_err());

        let (res, out) = run(&[
            "ctr",
            "gui",
            "--headless",
            "--width",
            "640",
            "--height",
            "480",
        ]);
        assert!(res.is_ok(), "{res:?}");
        assert!(out.contains("elysia-ctr-gui/v1"));
    }
}
