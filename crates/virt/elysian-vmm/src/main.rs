//! CLI entrypoint for the pure-safe `elysian-vmm` backend (`M46.5`, `DAB-1947`).

#![forbid(unsafe_code)]

use std::env;
use std::path::Path;
use std::process::ExitCode;

use elysian_vmm::{
    ElysianVmm, RpcAuthPolicy, RpcServer, VmmBackend, VmmConfig, is_safe_abs_path,
    load_seed_authorized_keys, render_manifest,
};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: elysian-vmm [--validate-config|--print-manifest|--run-rpc] [options]");
        return ExitCode::from(2);
    }

    let mut cfg = VmmConfig::default();
    let mut print_manifest = false;
    let mut validate_only = false;
    let mut run_rpc = false;
    let mut seed_keys_file: Option<String> = None;
    let mut fault_budget: u32 = 0;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--validate-config" => validate_only = true,
            "--print-manifest" => print_manifest = true,
            "--run-rpc" => run_rpc = true,
            "--backend" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("elysian-vmm: missing value for --backend");
                    return ExitCode::from(2);
                };
                match VmmBackend::parse(val) {
                    Ok(b) => cfg.backend = b,
                    Err(_) => {
                        eprintln!("elysian-vmm: invalid backend '{val}'");
                        return ExitCode::from(2);
                    }
                }
            }
            "--memory-mib" => {
                i += 1;
                let Some(val) = args.get(i).and_then(|s| s.parse::<u64>().ok()) else {
                    eprintln!("elysian-vmm: invalid --memory-mib");
                    return ExitCode::from(2);
                };
                cfg.memory_mib = val;
            }
            "--vcpus" => {
                i += 1;
                let Some(val) = args.get(i).and_then(|s| s.parse::<u32>().ok()) else {
                    eprintln!("elysian-vmm: invalid --vcpus");
                    return ExitCode::from(2);
                };
                cfg.vcpus = val;
            }
            "--vsock-cid" => {
                i += 1;
                let Some(val) = args.get(i).and_then(|s| s.parse::<u32>().ok()) else {
                    eprintln!("elysian-vmm: invalid --vsock-cid");
                    return ExitCode::from(2);
                };
                cfg.vsock_cid = val;
            }
            "--ssh-port" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("elysian-vmm: missing value for --ssh-port");
                    return ExitCode::from(2);
                };
                if val == "none" {
                    cfg.ssh_port = None;
                } else {
                    let Some(port) = val.parse::<u16>().ok() else {
                        eprintln!("elysian-vmm: invalid --ssh-port '{val}'");
                        return ExitCode::from(2);
                    };
                    cfg.ssh_port = Some(port);
                }
            }
            "--disk-sectors" => {
                i += 1;
                let Some(val) = args.get(i).and_then(|s| s.parse::<u64>().ok()) else {
                    eprintln!("elysian-vmm: invalid --disk-sectors");
                    return ExitCode::from(2);
                };
                cfg.disk_sectors = val;
            }
            "--rpc-socket" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("elysian-vmm: missing value for --rpc-socket");
                    return ExitCode::from(2);
                };
                cfg.rpc_socket_path = val.clone();
            }
            "--auth-token-file" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("elysian-vmm: missing value for --auth-token-file");
                    return ExitCode::from(2);
                };
                cfg.auth_token_file = Some(val.clone());
            }
            "--seed-authorized-keys" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("elysian-vmm: missing value for --seed-authorized-keys");
                    return ExitCode::from(2);
                };
                seed_keys_file = Some(val.clone());
            }
            "--pci-id" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("elysian-vmm: missing value for --pci-id");
                    return ExitCode::from(2);
                };
                cfg.pci_ids.push(val.clone());
            }
            "--disk-image" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("elysian-vmm: missing value for --disk-image");
                    return ExitCode::from(2);
                };
                cfg.disk_path = Some(val.clone());
            }
            "--pflash-code" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("elysian-vmm: missing value for --pflash-code");
                    return ExitCode::from(2);
                };
                cfg.pflash_code_path = Some(val.clone());
            }
            "--pflash-vars" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("elysian-vmm: missing value for --pflash-vars");
                    return ExitCode::from(2);
                };
                cfg.pflash_vars_path = Some(val.clone());
            }
            "--serial-log" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("elysian-vmm: missing value for --serial-log");
                    return ExitCode::from(2);
                };
                cfg.serial_log_path = Some(val.clone());
            }
            "--swtpm-socket" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("elysian-vmm: missing value for --swtpm-socket");
                    return ExitCode::from(2);
                };
                cfg.swtpm_socket_path = Some(val.clone());
            }
            "--vhost-vsock" => {
                cfg.vhost_vsock_enabled = true;
            }
            "--fault-budget" => {
                i += 1;
                let Some(val) = args.get(i).and_then(|s| s.parse::<u32>().ok()) else {
                    eprintln!("elysian-vmm: invalid --fault-budget");
                    return ExitCode::from(2);
                };
                fault_budget = val;
            }
            "--debug-exit-port" => {
                i += 1;
                let Some(raw) = args.get(i) else {
                    eprintln!("elysian-vmm: missing value for --debug-exit-port");
                    return ExitCode::from(2);
                };
                let parsed = match raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
                    Some(hex) => u16::from_str_radix(hex, 16).ok(),
                    None => raw.parse::<u16>().ok(),
                };
                let Some(val) = parsed else {
                    eprintln!("elysian-vmm: invalid --debug-exit-port");
                    return ExitCode::from(2);
                };
                cfg.debug_exit_port = val;
            }
            other => {
                eprintln!("elysian-vmm: unknown argument '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if let Err(err) = cfg.validate() {
        eprintln!("elysian-vmm: config rejected ({err:?})");
        return ExitCode::from(1);
    }

    if print_manifest {
        match render_manifest(&cfg) {
            Ok(json) => {
                println!("{json}");
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("elysian-vmm: manifest rejected ({err:?})");
                return ExitCode::from(1);
            }
        }
    }

    if validate_only && !run_rpc {
        return ExitCode::SUCCESS;
    }

    let Some(token_path) = cfg.auth_token_file.clone() else {
        eprintln!("elysian-vmm: --run-rpc requires --auth-token-file");
        return ExitCode::from(1);
    };
    let auth = match RpcAuthPolicy::load_from_file(Path::new(&token_path)) {
        Ok(a) => a,
        Err(err) => {
            eprintln!("elysian-vmm: auth token rejected ({})", err.as_code());
            return ExitCode::from(1);
        }
    };

    let seed_raw = if let Some(ref kp) = seed_keys_file {
        if !is_safe_abs_path(kp) {
            eprintln!("elysian-vmm: seed authorized_keys path rejected");
            return ExitCode::from(1);
        }
        match load_seed_authorized_keys(Path::new(kp)) {
            Ok(s) => Some(s),
            Err(_) => {
                eprintln!("elysian-vmm: seed authorized_keys rejected");
                return ExitCode::from(1);
            }
        }
    } else {
        None
    };

    let mut vmm = match ElysianVmm::new(
        cfg.clone(),
        0x45_4C_59_53_49_41_00_01,
        fault_budget,
        seed_raw.as_deref(),
    ) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("elysian-vmm: initialization failed ({err:?})");
            return ExitCode::from(1);
        }
    };

    let server = match RpcServer::bind(Path::new(&cfg.rpc_socket_path), auth, false) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("elysian-vmm: rpc bind failed ({})", err.as_code());
            return ExitCode::from(1);
        }
    };

    while !vmm.shutdown_requested()
        && vmm.state().snapshot().phase != elysian_vmm::VmmPhase::Stopped
    {
        if let Err(err) = server.serve_one(&mut vmm) {
            eprintln!("elysian-vmm: rpc serve error ({})", err.as_code());
            return ExitCode::from(1);
        }
    }

    if let Err(err) = vmm.flush_devices() {
        eprintln!("elysian-vmm: device flush failed ({err:?})");
        return ExitCode::from(1);
    }

    if let Some(code) = vmm.debug_exit().latched_exit_code() {
        return ExitCode::from(code as u8);
    }

    ExitCode::SUCCESS
}
