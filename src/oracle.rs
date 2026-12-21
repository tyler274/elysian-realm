//! OS stack oracle registry and dispatcher.

use std::env;
use std::process::Command;

/// Registered OS stack oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OracleSpec {
    pub name: &'static str,
    pub flake_app: &'static str,
    pub env_override: &'static str,
    pub description: &'static str,
}

/// Supported OS stack oracles.
pub const ORACLES: &[OracleSpec] = &[
    OracleSpec {
        name: "live-usb-zfs",
        flake_app: "elysian-live-usb-zfs-harness",
        env_override: "ELYSIAN_ORACLE_LIVE_USB_ZFS_BIN",
        description: "Integrated Live-USB + automated ZFS install verification harness",
    },
    OracleSpec {
        name: "live-usb",
        flake_app: "elysian-live-usb-oracle",
        env_override: "ELYSIAN_ORACLE_LIVE_USB_BIN",
        description: "QEMU + OVMF Live-USB and ZFS installer oracle",
    },
    OracleSpec {
        name: "cyrene-hw",
        flake_app: "elysian-cyrene-hw-oracle",
        env_override: "ELYSIAN_ORACLE_CYRENE_HW_BIN",
        description: "Cyrene hardware matrix and source-coverage oracle",
    },
    OracleSpec {
        name: "zts",
        flake_app: "elysian-zts-runner",
        env_override: "ELYSIAN_ORACLE_ZTS_BIN",
        description: "OpenZFS ZTS conformance runner and monotonic ratchet",
    },
    OracleSpec {
        name: "abi",
        flake_app: "elysian-abi-oracle",
        env_override: "ELYSIAN_ORACLE_ABI_BIN",
        description: "Differential Linux-vs-Elysia ABI conformance oracle",
    },
    OracleSpec {
        name: "assurance-gate",
        flake_app: "elysian-assurance-gate",
        env_override: "ELYSIAN_ORACLE_ASSURANCE_GATE_BIN",
        description: "Unified OS stack assurance gate",
    },
];

pub fn find_oracle(name: &str) -> Option<&'static OracleSpec> {
    ORACLES.iter().find(|o| o.name == name)
}

/// Resolve the command argv for running `oracle` with `extra_args`.
pub fn build_oracle_argv(
    oracle: &OracleSpec,
    flake_ref: &str,
    extra_args: &[String],
) -> Vec<String> {
    let mut argv = if let Ok(bin) = env::var(oracle.env_override)
        && !bin.is_empty()
    {
        vec![bin]
    } else {
        let mut base = vec![
            "nix".into(),
            "run".into(),
            format!("{flake_ref}#{}", oracle.flake_app),
        ];
        if !extra_args.is_empty() {
            base.push("--".into());
        }
        base
    };
    argv.extend(extra_args.iter().cloned());
    argv
}

/// Dispatch an oracle by name, or return its argv when `dry_run` is true.
pub fn run_oracle(
    name: &str,
    flake_ref: &str,
    extra_args: &[String],
    dry_run: bool,
) -> Result<Vec<String>, String> {
    let oracle = find_oracle(name).ok_or_else(|| {
        let names: Vec<&str> = ORACLES.iter().map(|o| o.name).collect();
        format!(
            "unknown oracle `{name}` (expected one of: {})",
            names.join(", ")
        )
    })?;
    let argv = build_oracle_argv(oracle, flake_ref, extra_args);
    if dry_run {
        return Ok(argv);
    }
    let (prog, args) = argv.split_first().ok_or("empty oracle command")?;
    let status = Command::new(prog)
        .args(args)
        .status()
        .map_err(|e| format!("failed to run oracle `{name}` ({prog}): {e}"))?;
    if !status.success() {
        return Err(format!("oracle `{name}` exited with status {status}"));
    }
    Ok(argv)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oracle_registry_covers_all_required_oracles() {
        for name in [
            "live-usb",
            "live-usb-zfs",
            "cyrene-hw",
            "zts",
            "abi",
            "assurance-gate",
        ] {
            assert!(find_oracle(name).is_some(), "missing oracle {name}");
        }
        assert!(find_oracle("nonexistent").is_none());
    }
}
