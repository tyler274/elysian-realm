//! Pure-safe CLI parser and plan-first command executor for
//! `elysian-agent-sandbox` (`init`, `doctor`, `spawn`, `checkpoint`,
//! `rollback`, `diff`, `pool`, `reap`).
//!
//! Never executes a shell (`sh -c`) or mutates live host datasets; every plan
//! emits direct `argv` descriptors validated by [`crate::validate`].

use crate::SandboxError;
use crate::acp::{AcpHookEnvelope, AcpHookKind};
use crate::config::{
    ContainmentTier, DROP_ONLY_SPOOL_MODE, PoolQuota, SharedCacheLayout, ZedRemoteConfig,
    is_valid_vsock_cid, validate_spool_mode,
};
use crate::validate::{
    AGENTS_ROOT_DATASET, snapshot_spec, validate_dataset_name, validate_profile_name,
    validate_snapshot_label, validate_worker_id, worker_dataset,
};

/// Parsed subcommand for `elysian-agent-sandbox`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Initialize the `agents/elysian/*` dataset hierarchy plan.
    Init {
        /// Validated ZFS root dataset (default `agents/elysian`).
        root: String,
        /// Maximum concurrent workers.
        max_workers: u32,
    },
    /// Emit read-only safety/policy invariant checks.
    Doctor {
        /// Validated ZFS root dataset.
        root: String,
        /// Observed drop-only spool mode to verify.
        spool_mode: u16,
    },
    /// Spawn a new worker sandbox with validated profile, tier, and CID.
    Spawn {
        /// Validated worker identifier.
        worker_id: String,
        /// Validated profile name.
        profile: String,
        /// Monotonic containment tier.
        tier: ContainmentTier,
        /// Validated ZFS root dataset.
        root: String,
        /// Optional `AF_VSOCK` guest CID for Zed Remote-SSH.
        vsock_cid: Option<u32>,
        /// Emit OpenSSH client config stanza for Zed Remote-SSH.
        emit_zed_ssh: bool,
    },
    /// Create a ZFS snapshot checkpoint for a worker.
    Checkpoint {
        /// Validated worker identifier.
        worker_id: String,
        /// Validated snapshot label.
        label: String,
        /// Validated ZFS root dataset.
        root: String,
    },
    /// Roll back a worker dataset to a snapshot.
    Rollback {
        /// Validated worker identifier.
        worker_id: String,
        /// Validated snapshot label.
        label: String,
        /// Validated ZFS root dataset.
        root: String,
    },
    /// Diff two snapshots of a worker dataset.
    Diff {
        /// Validated worker identifier.
        worker_id: String,
        /// Starting snapshot label.
        from_label: String,
        /// Ending snapshot label.
        to_label: String,
        /// Validated ZFS root dataset.
        root: String,
    },
    /// Inspect pool capacity and quota bounds.
    Pool {
        /// Maximum concurrent workers.
        max_workers: u32,
        /// Currently active worker count.
        active: u32,
        /// Per-worker ZFS `refquota` in GiB.
        refquota_gib: u32,
    },
    /// Reap a worker sandbox dataset plan.
    Reap {
        /// Validated worker identifier.
        worker_id: String,
        /// Validated ZFS root dataset.
        root: String,
    },
}

/// Structured plan-first execution output with zero shell command strings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandPlan {
    /// Subcommand name.
    pub action: &'static str,
    /// Direct `argv` arrays (executable + literal validated arguments).
    pub argv_steps: Vec<Vec<String>>,
    /// Optional ACP swarm lifecycle notification JSON-RPC line.
    pub acp_hook: Option<String>,
    /// Optional locked-down OpenSSH client config stanza for Zed Remote-SSH.
    pub zed_ssh_config: Option<String>,
}

fn parse_u32_arg(raw: &str, err: &'static str) -> Result<u32, SandboxError> {
    raw.parse::<u32>()
        .map_err(|_| SandboxError::InvalidCliArgs(err))
}

fn parse_u16_octal_or_dec(raw: &str) -> Result<u16, SandboxError> {
    if let Some(oct) = raw.strip_prefix("0o") {
        u16::from_str_radix(oct, 8).map_err(|_| SandboxError::InvalidSpoolMode)
    } else if raw.starts_with('0') && raw.len() == 4 {
        u16::from_str_radix(raw, 8).map_err(|_| SandboxError::InvalidSpoolMode)
    } else {
        raw.parse::<u16>()
            .map_err(|_| SandboxError::InvalidSpoolMode)
    }
}

/// Parses CLI arguments (excluding `argv[0]`) strictly and fail-closed.
pub fn parse_args(args: &[String]) -> Result<Command, SandboxError> {
    let Some((cmd, rest)) = args.split_first() else {
        return Err(SandboxError::InvalidCliArgs("missing subcommand"));
    };
    match cmd.as_str() {
        "init" => {
            let mut root = String::from(AGENTS_ROOT_DATASET);
            let mut max_workers = 8u32;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--root" => {
                        i += 1;
                        let val = rest
                            .get(i)
                            .ok_or(SandboxError::InvalidCliArgs("missing --root value"))?;
                        root = validate_dataset_name(val)?.to_owned();
                    }
                    "--max-workers" => {
                        i += 1;
                        let val = rest
                            .get(i)
                            .ok_or(SandboxError::InvalidCliArgs("missing --max-workers value"))?;
                        max_workers = parse_u32_arg(val, "bad --max-workers")?;
                    }
                    _ => return Err(SandboxError::InvalidCliArgs("unexpected init flag")),
                }
                i += 1;
            }
            let quota = PoolQuota {
                max_workers,
                ..PoolQuota::default()
            };
            quota.validate()?;
            Ok(Command::Init { root, max_workers })
        }
        "doctor" => {
            let mut root = String::from(AGENTS_ROOT_DATASET);
            let mut spool_mode = DROP_ONLY_SPOOL_MODE;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--root" => {
                        i += 1;
                        let val = rest
                            .get(i)
                            .ok_or(SandboxError::InvalidCliArgs("missing --root value"))?;
                        root = validate_dataset_name(val)?.to_owned();
                    }
                    "--spool-mode" => {
                        i += 1;
                        let val = rest
                            .get(i)
                            .ok_or(SandboxError::InvalidCliArgs("missing --spool-mode value"))?;
                        spool_mode = validate_spool_mode(parse_u16_octal_or_dec(val)?)?;
                    }
                    _ => return Err(SandboxError::InvalidCliArgs("unexpected doctor flag")),
                }
                i += 1;
            }
            Ok(Command::Doctor { root, spool_mode })
        }
        "spawn" => {
            let Some((worker_raw, flags)) = rest.split_first() else {
                return Err(SandboxError::InvalidCliArgs("missing worker-id"));
            };
            let worker_id = validate_worker_id(worker_raw)?.to_owned();
            let mut profile: Option<String> = None;
            let mut tier: Option<ContainmentTier> = None;
            let mut root = String::from(AGENTS_ROOT_DATASET);
            let mut vsock_cid: Option<u32> = None;
            let mut emit_zed_ssh = false;
            let mut i = 0;
            while i < flags.len() {
                match flags[i].as_str() {
                    "--profile" => {
                        i += 1;
                        let val = flags
                            .get(i)
                            .ok_or(SandboxError::InvalidCliArgs("missing --profile value"))?;
                        profile = Some(validate_profile_name(val)?.to_owned());
                    }
                    "--tier" => {
                        i += 1;
                        let val = flags
                            .get(i)
                            .ok_or(SandboxError::InvalidCliArgs("missing --tier value"))?;
                        tier = Some(ContainmentTier::parse(val)?);
                    }
                    "--root" => {
                        i += 1;
                        let val = flags
                            .get(i)
                            .ok_or(SandboxError::InvalidCliArgs("missing --root value"))?;
                        root = validate_dataset_name(val)?.to_owned();
                    }
                    "--cid" => {
                        i += 1;
                        let val = flags
                            .get(i)
                            .ok_or(SandboxError::InvalidCliArgs("missing --cid value"))?;
                        let cid = parse_u32_arg(val, "bad --cid")?;
                        if !is_valid_vsock_cid(cid) {
                            return Err(SandboxError::InvalidVsockCid);
                        }
                        vsock_cid = Some(cid);
                    }
                    "--emit-zed-ssh" => emit_zed_ssh = true,
                    _ => return Err(SandboxError::InvalidCliArgs("unexpected spawn flag")),
                }
                i += 1;
            }
            let profile = profile.ok_or(SandboxError::InvalidCliArgs("missing --profile"))?;
            let tier = tier.ok_or(SandboxError::InvalidCliArgs("missing --tier"))?;
            Ok(Command::Spawn {
                worker_id,
                profile,
                tier,
                root,
                vsock_cid,
                emit_zed_ssh,
            })
        }
        "checkpoint" => {
            if rest.len() < 2 {
                return Err(SandboxError::InvalidCliArgs(
                    "checkpoint requires <worker-id> <label>",
                ));
            }
            let worker_id = validate_worker_id(&rest[0])?.to_owned();
            let label = validate_snapshot_label(&rest[1])?.to_owned();
            let root = parse_optional_root(&rest[2..])?;
            Ok(Command::Checkpoint {
                worker_id,
                label,
                root,
            })
        }
        "rollback" => {
            if rest.len() < 2 {
                return Err(SandboxError::InvalidCliArgs(
                    "rollback requires <worker-id> <label>",
                ));
            }
            let worker_id = validate_worker_id(&rest[0])?.to_owned();
            let label = validate_snapshot_label(&rest[1])?.to_owned();
            let root = parse_optional_root(&rest[2..])?;
            Ok(Command::Rollback {
                worker_id,
                label,
                root,
            })
        }
        "diff" => {
            if rest.len() < 3 {
                return Err(SandboxError::InvalidCliArgs(
                    "diff requires <worker-id> <from-label> <to-label>",
                ));
            }
            let worker_id = validate_worker_id(&rest[0])?.to_owned();
            let from_label = validate_snapshot_label(&rest[1])?.to_owned();
            let to_label = validate_snapshot_label(&rest[2])?.to_owned();
            let root = parse_optional_root(&rest[3..])?;
            Ok(Command::Diff {
                worker_id,
                from_label,
                to_label,
                root,
            })
        }
        "pool" => {
            let mut max_workers = 8u32;
            let mut active = 0u32;
            let mut refquota_gib = 64u32;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--max-workers" => {
                        i += 1;
                        let val = rest
                            .get(i)
                            .ok_or(SandboxError::InvalidCliArgs("missing --max-workers value"))?;
                        max_workers = parse_u32_arg(val, "bad --max-workers")?;
                    }
                    "--active" => {
                        i += 1;
                        let val = rest
                            .get(i)
                            .ok_or(SandboxError::InvalidCliArgs("missing --active value"))?;
                        active = parse_u32_arg(val, "bad --active")?;
                    }
                    "--refquota-gib" => {
                        i += 1;
                        let val = rest
                            .get(i)
                            .ok_or(SandboxError::InvalidCliArgs("missing --refquota-gib value"))?;
                        refquota_gib = parse_u32_arg(val, "bad --refquota-gib")?;
                    }
                    _ => return Err(SandboxError::InvalidCliArgs("unexpected pool flag")),
                }
                i += 1;
            }
            let quota = PoolQuota {
                max_workers,
                refquota_gib,
                ..PoolQuota::default()
            };
            quota.validate()?;
            if active > max_workers {
                return Err(SandboxError::InvalidPoolQuota);
            }
            Ok(Command::Pool {
                max_workers,
                active,
                refquota_gib,
            })
        }
        "reap" => {
            if rest.is_empty() {
                return Err(SandboxError::InvalidCliArgs("reap requires <worker-id>"));
            }
            let worker_id = validate_worker_id(&rest[0])?.to_owned();
            let root = parse_optional_root(&rest[1..])?;
            Ok(Command::Reap { worker_id, root })
        }
        _ => Err(SandboxError::InvalidCliArgs("unknown subcommand")),
    }
}

fn parse_optional_root(rest: &[String]) -> Result<String, SandboxError> {
    match rest {
        [] => Ok(String::from(AGENTS_ROOT_DATASET)),
        [flag, val] if flag == "--root" => Ok(validate_dataset_name(val)?.to_owned()),
        _ => Err(SandboxError::InvalidCliArgs(
            "unexpected trailing arguments",
        )),
    }
}

/// Builds a validated, shell-free plan for `cmd`.
pub fn build_plan(cmd: &Command) -> Result<CommandPlan, SandboxError> {
    match cmd {
        Command::Init { root, max_workers } => {
            let layout = SharedCacheLayout::under_root(root)?;
            let quota = PoolQuota {
                max_workers: *max_workers,
                ..PoolQuota::default()
            };
            quota.validate()?;
            let workers = format!("{root}/workers");
            let base = format!("{root}/base");
            let vms = format!("{root}/vms");
            let argv_steps = vec![
                vec!["zfs".into(), "create".into(), "-p".into(), base],
                vec!["zfs".into(), "create".into(), "-p".into(), workers],
                vec!["zfs".into(), "create".into(), "-p".into(), vms],
                vec![
                    "zfs".into(),
                    "create".into(),
                    "-p".into(),
                    layout.elynix_cargo_cas,
                ],
                vec!["zfs".into(), "create".into(), "-p".into(), layout.sccache],
                vec![
                    "zfs".into(),
                    "create".into(),
                    "-p".into(),
                    layout.shader_cache,
                ],
                vec!["zfs".into(), "create".into(), "-p".into(), layout.audit_log],
                vec![
                    "zfs".into(),
                    "create".into(),
                    "-p".into(),
                    layout.bundle_spool,
                ],
            ];
            Ok(CommandPlan {
                action: "init",
                argv_steps,
                acp_hook: None,
                zed_ssh_config: None,
            })
        }
        Command::Doctor { root, spool_mode } => {
            let _layout = SharedCacheLayout::under_root(root)?;
            validate_spool_mode(*spool_mode)?;
            Ok(CommandPlan {
                action: "doctor",
                argv_steps: vec![vec!["zfs".into(), "list".into(), "-r".into(), root.clone()]],
                acp_hook: None,
                zed_ssh_config: None,
            })
        }
        Command::Spawn {
            worker_id,
            profile,
            tier,
            root,
            vsock_cid,
            emit_zed_ssh,
        } => {
            let ds = worker_dataset(root, worker_id)?;
            let origin = snapshot_spec(&format!("{root}/base"), "origin")?;
            let cid = vsock_cid.unwrap_or(100);
            if !is_valid_vsock_cid(cid) {
                return Err(SandboxError::InvalidVsockCid);
            }
            let zed_ssh_config = if *emit_zed_ssh {
                Some(ZedRemoteConfig::new(worker_id, profile, cid, 2222)?.render_ssh_config())
            } else {
                None
            };
            let hook = AcpHookEnvelope::new(1, AcpHookKind::Spawn, worker_id, *tier, None)?;
            let argv_steps = vec![
                vec!["zfs".into(), "clone".into(), origin, ds.clone()],
                vec![
                    "elysian-sandbox-launch".into(),
                    "--worker".into(),
                    worker_id.clone(),
                    "--profile".into(),
                    profile.clone(),
                    "--tier".into(),
                    tier.as_str().into(),
                    "--dataset".into(),
                    ds,
                    "--cid".into(),
                    cid.to_string(),
                ],
            ];
            Ok(CommandPlan {
                action: "spawn",
                argv_steps,
                acp_hook: Some(hook.to_json_rpc()),
                zed_ssh_config,
            })
        }
        Command::Checkpoint {
            worker_id,
            label,
            root,
        } => {
            let ds = worker_dataset(root, worker_id)?;
            let snap = snapshot_spec(&ds, label)?;
            let hook = AcpHookEnvelope::new(
                1,
                AcpHookKind::Checkpoint,
                worker_id,
                ContainmentTier::MicroVm,
                Some(label),
            )?;
            Ok(CommandPlan {
                action: "checkpoint",
                argv_steps: vec![vec!["zfs".into(), "snapshot".into(), snap]],
                acp_hook: Some(hook.to_json_rpc()),
                zed_ssh_config: None,
            })
        }
        Command::Rollback {
            worker_id,
            label,
            root,
        } => {
            let ds = worker_dataset(root, worker_id)?;
            let snap = snapshot_spec(&ds, label)?;
            let hook = AcpHookEnvelope::new(
                1,
                AcpHookKind::Rollback,
                worker_id,
                ContainmentTier::MicroVm,
                Some(label),
            )?;
            Ok(CommandPlan {
                action: "rollback",
                argv_steps: vec![vec!["zfs".into(), "rollback".into(), "-r".into(), snap]],
                acp_hook: Some(hook.to_json_rpc()),
                zed_ssh_config: None,
            })
        }
        Command::Diff {
            worker_id,
            from_label,
            to_label,
            root,
        } => {
            let ds = worker_dataset(root, worker_id)?;
            let from_snap = snapshot_spec(&ds, from_label)?;
            let to_snap = snapshot_spec(&ds, to_label)?;
            let hook = AcpHookEnvelope::new(
                1,
                AcpHookKind::Diff,
                worker_id,
                ContainmentTier::MicroVm,
                Some(to_label),
            )?;
            Ok(CommandPlan {
                action: "diff",
                argv_steps: vec![vec!["zfs".into(), "diff".into(), from_snap, to_snap]],
                acp_hook: Some(hook.to_json_rpc()),
                zed_ssh_config: None,
            })
        }
        Command::Pool {
            max_workers,
            active,
            refquota_gib,
        } => {
            let quota = PoolQuota {
                max_workers: *max_workers,
                refquota_gib: *refquota_gib,
                ..PoolQuota::default()
            };
            let total = quota.total_refquota_gib()?;
            if *active > *max_workers {
                return Err(SandboxError::InvalidPoolQuota);
            }
            Ok(CommandPlan {
                action: "pool",
                argv_steps: vec![vec![
                    "pool-status".into(),
                    format!("active={active}"),
                    format!("max={max_workers}"),
                    format!("total_refquota_gib={total}"),
                ]],
                acp_hook: None,
                zed_ssh_config: None,
            })
        }
        Command::Reap { worker_id, root } => {
            let ds = worker_dataset(root, worker_id)?;
            let hook = AcpHookEnvelope::new(
                1,
                AcpHookKind::Reap,
                worker_id,
                ContainmentTier::MicroVm,
                None,
            )?;
            Ok(CommandPlan {
                action: "reap",
                argv_steps: vec![vec!["zfs".into(), "destroy".into(), "-r".into(), ds]],
                acp_hook: Some(hook.to_json_rpc()),
                zed_ssh_config: None,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn all_eight_subcommands_plan_safely() {
        for argv in [
            s(&["init", "--max-workers", "4"]),
            s(&["doctor"]),
            s(&[
                "spawn",
                "w-1",
                "--profile",
                "elysian-fields",
                "--tier",
                "microvm",
                "--cid",
                "120",
                "--emit-zed-ssh",
            ]),
            s(&["checkpoint", "w-1", "cp-01"]),
            s(&["rollback", "w-1", "cp-01"]),
            s(&["diff", "w-1", "cp-01", "cp-02"]),
            s(&[
                "pool",
                "--max-workers",
                "8",
                "--active",
                "2",
                "--refquota-gib",
                "32",
            ]),
            s(&["reap", "w-1"]),
        ] {
            let cmd = parse_args(&argv).unwrap();
            let plan = build_plan(&cmd).unwrap();
            assert!(!plan.argv_steps.is_empty());
        }
    }

    #[test]
    fn rejects_traversal_shell_and_reserved_cid() {
        assert!(parse_args(&s(&["spawn", "../evil", "--profile", "p", "--tier", "ns"])).is_err());
        assert!(
            parse_args(&s(&[
                "spawn",
                "w1",
                "--profile",
                "p",
                "--tier",
                "microvm",
                "--cid",
                "2"
            ]))
            .is_err()
        );
        assert!(parse_args(&s(&["checkpoint", "w1", ".zfs"])).is_err());
        assert!(parse_args(&s(&["doctor", "--spool-mode", "0777"])).is_err());
        assert!(parse_args(&s(&["init", "--root", "agents/legacy/other"])).is_err());
    }
}
