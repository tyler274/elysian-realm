//! `styrolite`-style rootless OCI runtime hooks (`Apache-2.0` pattern).
//!
//! Validates OCI lifecycle hooks fail-closed (no shell wrappers, no traversal,
//! no secret-bearing env keys, bounded count/args/timeout) and emits ordered
//! argv-only execution plans.
//!
//! Attribution: design modeled on Edera's `styrolite` (Apache-2.0).

use crate::json;
use crate::oci::{is_secret_key_name, validate_oci_abs_path};

/// Maximum number of hooks permitted per OCI lifecycle stage.
pub const MAX_HOOKS_PER_STAGE: usize = 16;

/// Maximum argv elements permitted per hook.
pub const MAX_HOOK_ARGS: usize = 32;

/// Maximum env key names permitted per hook.
pub const MAX_HOOK_ENV_KEYS: usize = 32;

/// Maximum allowed timeout for any single OCI hook (seconds).
pub const MAX_HOOK_TIMEOUT_SECS: u32 = 60;

/// Shell and wrapper basenames forbidden as OCI runtime hook executables.
const FORBIDDEN_HOOK_SHELLS: &[&str] = &[
    "sh", "bash", "dash", "ash", "zsh", "ksh", "csh", "tcsh", "fish", "env", "eval", "exec",
];

/// OCI runtime lifecycle hook stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookStage {
    CreateRuntime,
    CreateContainer,
    StartContainer,
    Poststart,
    Poststop,
}

impl HookStage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CreateRuntime => "createRuntime",
            Self::CreateContainer => "createContainer",
            Self::StartContainer => "startContainer",
            Self::Poststart => "poststart",
            Self::Poststop => "poststop",
        }
    }
}

/// Pure, bounded timeout check shared with Kani proofs.
pub const fn is_valid_hook_timeout(timeout_secs: u32) -> bool {
    timeout_secs >= 1 && timeout_secs <= MAX_HOOK_TIMEOUT_SECS
}

/// Declarative rootless OCI runtime hook specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciHook {
    pub stage: HookStage,
    pub path: String,
    pub args: Vec<String>,
    pub env_keys: Vec<String>,
    pub timeout_secs: u32,
}

impl OciHook {
    pub fn validate(&self) -> Result<(), String> {
        validate_oci_abs_path(&self.path)?;
        let base = self.path.rsplit('/').next().unwrap_or(&self.path);
        if FORBIDDEN_HOOK_SHELLS.contains(&base) {
            return Err(format!(
                "OCI hook executable `{}` must not be a shell or wrapper",
                self.path
            ));
        }
        if !is_valid_hook_timeout(self.timeout_secs) {
            return Err(format!(
                "OCI hook timeout {}s out of range (1..={MAX_HOOK_TIMEOUT_SECS}s)",
                self.timeout_secs
            ));
        }
        if self.args.len() > MAX_HOOK_ARGS {
            return Err(format!(
                "OCI hook has too many args ({} > {MAX_HOOK_ARGS})",
                self.args.len()
            ));
        }
        for arg in &self.args {
            if arg.is_empty() || arg.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
                return Err("OCI hook arg contains empty or control byte".into());
            }
        }
        if self.env_keys.len() > MAX_HOOK_ENV_KEYS {
            return Err(format!(
                "OCI hook has too many env keys ({} > {MAX_HOOK_ENV_KEYS})",
                self.env_keys.len()
            ));
        }
        for k in &self.env_keys {
            if is_secret_key_name(k) {
                return Err(format!("OCI hook refuses secret-bearing env key `{k}`"));
            }
            if k.is_empty() || k.contains('=') || k.bytes().any(|b| b < 0x21 || b == 0x7f) {
                return Err(format!("OCI hook has invalid env key `{k}`"));
            }
        }
        Ok(())
    }
}

/// Ordered argv-only execution plan for a single OCI lifecycle stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookExecutionStep {
    pub order: usize,
    pub stage: HookStage,
    pub argv: Vec<String>,
    pub env_clear: bool,
    pub env_keys: Vec<String>,
    pub timeout_secs: u32,
}

impl HookExecutionStep {
    pub fn to_json(&self) -> json::Value {
        json::Value::obj([
            ("order", json::Value::Int(self.order as i64)),
            ("stage", json::Value::str(self.stage.as_str())),
            (
                "argv",
                json::Value::Array(self.argv.iter().map(json::Value::str).collect()),
            ),
            ("env_clear", json::Value::Bool(self.env_clear)),
            (
                "env_keys",
                json::Value::Array(self.env_keys.iter().map(json::Value::str).collect()),
            ),
            (
                "timeout_secs",
                json::Value::Int(i64::from(self.timeout_secs)),
            ),
        ])
    }
}

/// Validate and order hooks for `stage`, returning a scrubbed argv-only plan.
pub fn plan_stage_hooks(
    stage: HookStage,
    hooks: &[OciHook],
) -> Result<Vec<HookExecutionStep>, String> {
    let matching: Vec<&OciHook> = hooks.iter().filter(|h| h.stage == stage).collect();
    if matching.len() > MAX_HOOKS_PER_STAGE {
        return Err(format!(
            "too many hooks for stage `{}` ({} > {MAX_HOOKS_PER_STAGE})",
            stage.as_str(),
            matching.len()
        ));
    }
    let mut plan = Vec::with_capacity(matching.len());
    for (idx, h) in matching.into_iter().enumerate() {
        h.validate()?;
        let mut argv = Vec::with_capacity(1 + h.args.len());
        argv.push(h.path.clone());
        argv.extend(h.args.iter().cloned());
        plan.push(HookExecutionStep {
            order: idx,
            stage,
            argv,
            env_clear: true,
            env_keys: h.env_keys.clone(),
            timeout_secs: h.timeout_secs,
        });
    }
    Ok(plan)
}
