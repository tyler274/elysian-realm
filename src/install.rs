//! Declarative plan-first OS installation workflow.

use crate::json::Value;
use crate::provision::{PlannedCommand, ProvisionPlan};
use std::process::Command;

/// Full multi-stage installation plan (dry-run default).
#[derive(Debug, Clone)]
pub struct InstallPlan {
    pub profile: String,
    pub flake_ref: String,
    pub mount_root: String,
    pub enable_sprout: bool,
    pub storage_plan: ProvisionPlan,
    pub steps: Vec<PlannedCommand>,
}

impl InstallPlan {
    pub fn build(
        profile: impl Into<String>,
        flake_ref: impl Into<String>,
        mount_root: impl Into<String>,
        enable_sprout: bool,
        storage_plan: ProvisionPlan,
    ) -> Self {
        Self::build_with_options(
            profile,
            flake_ref,
            mount_root,
            enable_sprout,
            false,
            storage_plan,
        )
    }

    pub fn build_with_options(
        profile: impl Into<String>,
        flake_ref: impl Into<String>,
        mount_root: impl Into<String>,
        enable_sprout: bool,
        verify_zdb: bool,
        storage_plan: ProvisionPlan,
    ) -> Self {
        let profile = profile.into();
        let flake_ref = flake_ref.into();
        let mount_root = mount_root.into();
        let mut steps = storage_plan.commands.clone();

        steps.push(PlannedCommand {
            step: "nixos-install".into(),
            phase: "install".into(),
            argv: vec![
                "nixos-install".into(),
                "--root".into(),
                mount_root.clone(),
                "--flake".into(),
                flake_ref.clone(),
                "--no-root-passwd".into(),
            ],
            note: Some("Install NixOS/Elysian-Realm closure into provisioned ZFS root".into()),
        });

        if enable_sprout {
            steps.push(PlannedCommand {
                step: "sprout-setup".into(),
                phase: "bootloader".into(),
                argv: vec![
                    "sprout-nixos-tool".into(),
                    "install".into(),
                    "--esp".into(),
                    format!("{}/boot", mount_root.trim_end_matches('/')),
                ],
                note: Some("Opt-in PhiLia093 Boot-on-ZFS Stage-1 installation (preserves existing NVRAM entries)".into()),
            });
        } else {
            steps.push(PlannedCommand {
                step: "bootloader-default".into(),
                phase: "bootloader".into(),
                argv: vec!["true".into()],
                note: Some(
                    "Default bootloader retained (usePhiLia093 = false); pass --enable-philia093 (alias --enable-sprout) to opt in"
                        .into(),
                ),
            });
        }

        steps.push(PlannedCommand {
            step: "post-check-zpool".into(),
            phase: "verify".into(),
            argv: vec!["zpool".into(), "status".into()],
            note: None,
        });
        steps.push(PlannedCommand {
            step: "post-check-efi".into(),
            phase: "verify".into(),
            argv: vec!["efibootmgr".into(), "-v".into()],
            note: None,
        });
        if verify_zdb {
            steps.push(PlannedCommand {
                step: "post-check-zdb".into(),
                phase: "verify".into(),
                argv: vec!["zdb".into(), "-e".into(), "-C".into(), "rpool".into()],
                note: Some("Verify OpenZFS pool configuration and labels after install".into()),
            });
        }

        Self {
            profile,
            flake_ref,
            mount_root,
            enable_sprout,
            storage_plan,
            steps,
        }
    }

    pub fn to_json(&self) -> Value {
        Value::obj([
            ("profile", Value::str(&self.profile)),
            ("flake_ref", Value::str(&self.flake_ref)),
            ("mount_root", Value::str(&self.mount_root)),
            ("enable_sprout", Value::Bool(self.enable_sprout)),
            (
                "warnings",
                Value::Array(self.storage_plan.warnings.iter().map(Value::str).collect()),
            ),
            (
                "steps",
                Value::Array(self.steps.iter().map(PlannedCommand::to_json).collect()),
            ),
        ])
    }

    pub fn format_text(&self) -> String {
        let mut out = format!(
            "Elysian-Realm install plan (profile={}, flake={}, root={}, philia093={})\n",
            self.profile, self.flake_ref, self.mount_root, self.enable_sprout
        );
        for (idx, step) in self.steps.iter().enumerate() {
            out.push_str(&format!(
                "  [{:02}] ({}/{}) {}\n",
                idx + 1,
                step.phase,
                step.step,
                step.argv.join(" ")
            ));
            if let Some(note) = &step.note {
                out.push_str(&format!("       # {note}\n"));
            }
        }
        out
    }
}

/// Execute an install plan only when both `apply` and `yes_erase_disks` are true.
pub fn execute_install(
    plan: &InstallPlan,
    apply: bool,
    yes_erase_disks: bool,
) -> Result<(), String> {
    if !apply {
        return Ok(());
    }
    if !yes_erase_disks {
        return Err("refusing destructive install without --apply --yes-erase-disks".into());
    }
    for step in &plan.steps {
        let Some((prog, args)) = step.argv.split_first() else {
            continue;
        };
        let status = Command::new(prog)
            .args(args)
            .status()
            .map_err(|e| format!("failed to execute {prog}: {e}"))?;
        if !status.success() {
            return Err(format!("step `{}` exited with status {status}", step.step));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::{CyreneProfileOptions, build_cyrene_spec};
    use crate::provision::{PlanOptions, build_plan};

    #[test]
    fn install_plan_defaults_sprout_off_and_guards_apply() {
        let spec = build_cyrene_spec(&CyreneProfileOptions::default());
        let sp = build_plan(&spec, &PlanOptions::default()).unwrap();
        let plan = InstallPlan::build("cyrene", ".#Cyrene", "/mnt", false, sp);
        assert!(!plan.enable_sprout);
        assert!(plan.steps.iter().any(|s| s.step == "nixos-install"));
        assert!(plan.steps.iter().any(|s| s.step == "bootloader-default"));
        assert!(execute_install(&plan, true, false).is_err());
    }
}
