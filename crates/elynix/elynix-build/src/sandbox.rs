//! Deterministic sandbox policy, environment scrubbing, and namespace planning.

use std::collections::BTreeMap;
use std::fmt;

use elynix_compat::{DEFAULT_STORE_DIR, StorePath};
use elynix_drv::{Derivation, DrvError};

/// Errors returned while planning or verifying a sandboxed derivation build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    /// Derivation DAG check failed (cycle or missing input).
    Dag(DrvError),
    /// Output store path failed validation.
    InvalidOutputPath(String),
    /// Sandbox policy violated (e.g. root UID/GID or zero resource limits).
    InvalidPolicy(&'static str),
    /// Unsupported fixed-output hash algorithm.
    UnsupportedHashAlgo(String),
    /// Malformed expected hash string.
    InvalidExpectedHash(String),
    /// Produced FOD bytes or NAR digest did not match the expected hash.
    FodHashMismatch,
    /// NAR encoding failed during recursive FOD verification.
    Nar(String),
    /// Requested root derivation was missing from the supplied DAG.
    MissingRoot(String),
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dag(e) => write!(f, "derivation DAG error: {e}"),
            Self::InvalidOutputPath(p) => write!(f, "invalid output store path: {p}"),
            Self::InvalidPolicy(msg) => write!(f, "invalid sandbox policy: {msg}"),
            Self::UnsupportedHashAlgo(a) => write!(f, "unsupported FOD hash algo: {a}"),
            Self::InvalidExpectedHash(h) => write!(f, "invalid FOD hash: {h}"),
            Self::FodHashMismatch => write!(f, "fixed-output derivation hash mismatch"),
            Self::Nar(e) => write!(f, "NAR error during FOD check: {e}"),
            Self::MissingRoot(r) => write!(f, "missing root derivation: {r}"),
        }
    }
}

impl std::error::Error for BuildError {}

/// Declarative isolation and resource policy for one derivation sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPolicy {
    /// Store directory mounted read-only inside the sandbox.
    pub store_dir: String,
    /// Non-root UID assigned inside the user namespace.
    pub uid: u32,
    /// Non-root GID assigned inside the user namespace.
    pub gid: u32,
    /// Allow network access solely for fixed-output derivations.
    pub allow_fod_network: bool,
    /// Maximum virtual/RSS memory limit in bytes (`> 0`).
    pub max_memory_bytes: u64,
    /// Maximum PID count inside the PID namespace (`> 0`).
    pub max_pids: u32,
    /// Scratch tmpfs size for `/build` in bytes (`> 0`).
    pub tmpfs_bytes: u64,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            store_dir: DEFAULT_STORE_DIR.to_string(),
            uid: 1000,
            gid: 1000,
            allow_fod_network: true,
            max_memory_bytes: 8 * 1024 * 1024 * 1024,
            max_pids: 4096,
            tmpfs_bytes: 2 * 1024 * 1024 * 1024,
        }
    }
}

impl SandboxPolicy {
    /// Validate non-root identity and strictly positive resource limits.
    pub fn validate(&self) -> Result<(), BuildError> {
        if self.uid == 0 || self.gid == 0 {
            return Err(BuildError::InvalidPolicy("sandbox must run non-root"));
        }
        if self.max_memory_bytes == 0 || self.max_pids == 0 || self.tmpfs_bytes == 0 {
            return Err(BuildError::InvalidPolicy(
                "sandbox resource limits must be > 0",
            ));
        }
        if !self.store_dir.starts_with('/') || self.store_dir.contains("..") {
            return Err(BuildError::InvalidPolicy("invalid store_dir"));
        }
        Ok(())
    }
}

/// Deterministic, host-independent sandbox launch specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxSpec {
    /// True when the derivation is allowed to reach the network (FOD only).
    pub network_enabled: bool,
    /// True when user, mount, PID, IPC, and UTS namespaces must be isolated.
    pub isolate_namespaces: bool,
    /// True when `store_dir` must be bind-mounted read-only.
    pub read_only_store: bool,
    /// Non-root UID inside the sandbox.
    pub uid: u32,
    /// Non-root GID inside the sandbox.
    pub gid: u32,
    /// Rewritten deterministic environment map.
    pub env: BTreeMap<String, String>,
    /// Validated output store paths expected after build completion.
    pub expected_outputs: Vec<String>,
}

/// Scrubs host-leaking environment variables and returns a deterministic sandbox spec.
///
/// Non-fixed-output derivations are strictly denied network access regardless of
/// `policy.allow_fod_network`.
pub fn plan_sandbox(drv: &Derivation, policy: &SandboxPolicy) -> Result<SandboxSpec, BuildError> {
    policy.validate()?;

    let mut expected_outputs = Vec::with_capacity(drv.outputs.len());
    for out in &drv.outputs {
        if !out.path.is_empty() {
            StorePath::parse_in(&policy.store_dir, &out.path)
                .map_err(|_| BuildError::InvalidOutputPath(out.path.clone()))?;
            expected_outputs.push(out.path.clone());
        }
    }

    let mut env = BTreeMap::new();
    for entry in &drv.env {
        // Strip dynamic-linker and credential-forwarding variables unconditionally.
        if is_forbidden_env_key(&entry.key) {
            continue;
        }
        env.insert(entry.key.clone(), entry.value.clone());
    }
    env.insert("HOME".to_string(), "/homeless-shelter".to_string());
    env.insert("NIX_BUILD_TOP".to_string(), "/build".to_string());
    env.insert("TMPDIR".to_string(), "/build".to_string());
    env.insert("TZ".to_string(), "UTC".to_string());
    env.insert("SOURCE_DATE_EPOCH".to_string(), "315532800".to_string());
    env.insert("LC_ALL".to_string(), "C".to_string());

    let network_enabled = drv.is_fixed_output() && policy.allow_fod_network;

    Ok(SandboxSpec {
        network_enabled,
        isolate_namespaces: true,
        read_only_store: true,
        uid: policy.uid,
        gid: policy.gid,
        env,
        expected_outputs,
    })
}

/// Returns `true` for environment keys stripped from every sandbox build.
#[must_use]
pub fn is_forbidden_env_key(key: &str) -> bool {
    matches!(
        key,
        "LD_PRELOAD"
            | "LD_LIBRARY_PATH"
            | "SSH_AUTH_SOCK"
            | "AWS_SECRET_ACCESS_KEY"
            | "GITHUB_TOKEN"
    )
}
