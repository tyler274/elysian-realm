//! Mode 2 opt-in confined external release runner policy gate.
//!
//! Never executes unopted binaries or unconfined paths, and never commits
//! copyrighted binaries or vendor blobs to Git.

use crate::compatibility::{OsDomain, WorkloadKind};

/// Maximum CLI arguments passed to a confined external runner invocation.
pub const MAX_RUNNER_ARGS: usize = 64;
/// Maximum wall-clock timeout in milliseconds (5 minutes).
pub const MAX_RUNNER_RUNTIME_MS: u64 = 300_000;
/// Maximum memory budget in MiB (16 GiB).
pub const MAX_RUNNER_MEM_MIB: u32 = 16_384;
/// Maximum UTF-8 path length in bytes.
pub const MAX_RUNNER_PATH_BYTES: usize = 1_024;

/// Policy governing opt-in Mode 2 external binary execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalRunnerPolicy {
    /// Explicit caller opt-in (`false` by default in CI).
    pub opt_in: bool,
    /// Safe absolute sandbox root directory confining binary and prefix paths.
    pub sandbox_root: String,
    /// Whether sandboxed network access is permitted (`false` by default).
    pub allow_network: bool,
    /// Maximum runtime budget in milliseconds (`1..=MAX_RUNNER_RUNTIME_MS`).
    pub max_runtime_ms: u64,
    /// Maximum memory limit in MiB (`16..=MAX_RUNNER_MEM_MIB`).
    pub max_mem_mib: u32,
    /// Explicitly allowlisted OS domains.
    pub allowed_domains: Vec<OsDomain>,
}

/// Request submitted to the Mode 2 external runner gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalRunRequest<'a> {
    /// OS domain of the external binary.
    pub domain: OsDomain,
    /// Workload class being validated.
    pub workload: WorkloadKind,
    /// Absolute path to user-supplied unmodified binary inside `sandbox_root`.
    pub binary_path: &'a str,
    /// Optional prefix directory (e.g. Wine/Proton/AAGL) inside `sandbox_root`.
    pub prefix_path: Option<&'a str>,
    /// Argument count requested for execution.
    pub arg_count: usize,
    /// Whether the workload requires dedicated physical GPU silicon (`DAB-638`).
    pub requires_gpu_silicon: bool,
    /// Whether dedicated physical GPU silicon opt-in is attached.
    pub gpu_silicon_attached: bool,
}

/// Deterministic decision returned by [`evaluate_external_run`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunnerOutcome {
    /// Skipped safely because `policy.opt_in == false`.
    SkippedNotOptedIn,
    /// Blocked honestly pending attached GPU silicon (`DAB-638`).
    HardwareBlocked,
    /// Rejected due to sandbox confinement, domain, or resource policy violation.
    SandboxDenied(&'static str),
    /// All confinement and policy checks passed; caller may launch sandboxed run.
    ReadyToExecute,
}

fn is_safe_abs_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_RUNNER_PATH_BYTES
        || bytes[0] != b'/'
        || bytes.len() == 1
    {
        return false;
    }
    if path.contains("//") || path.contains('\\') || bytes.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return false;
    }
    if path.split('/').any(|s| s == "." || s == "..") {
        return false;
    }
    let first = path.split('/').find(|s| !s.is_empty()).unwrap_or("");
    if first.eq_ignore_ascii_case("boot")
        || first.eq_ignore_ascii_case("dev")
        || first.eq_ignore_ascii_case("etc")
        || first.eq_ignore_ascii_case("proc")
        || first.eq_ignore_ascii_case("sys")
        || first.eq_ignore_ascii_case("rpool")
    {
        return false;
    }
    if path
        .split('/')
        .nth(1)
        .is_some_and(|s| s.eq_ignore_ascii_case("var"))
        && path
            .split('/')
            .nth(2)
            .is_some_and(|s| s.eq_ignore_ascii_case("lib"))
        && path
            .split('/')
            .nth(3)
            .is_some_and(|s| s.eq_ignore_ascii_case("sbctl"))
    {
        return false;
    }
    true
}

/// Validates that `path` is safe, absolute, non-protected, and strictly inside `sandbox_root`.
#[must_use]
pub fn validate_confined_path(path: &str, sandbox_root: &str) -> bool {
    let root = sandbox_root.trim_end_matches('/');
    if !is_safe_abs_path(root) || !is_safe_abs_path(path) {
        return false;
    }
    if path == root {
        return false;
    }
    match path.strip_prefix(root) {
        Some(rest) => rest.starts_with('/') && rest.len() > 1,
        None => false,
    }
}

/// Evaluates whether an opt-in Mode 2 external run satisfies all confinement rules.
#[must_use]
pub fn evaluate_external_run(
    policy: &ExternalRunnerPolicy,
    req: &ExternalRunRequest<'_>,
) -> RunnerOutcome {
    if !policy.opt_in {
        return RunnerOutcome::SkippedNotOptedIn;
    }
    if req.requires_gpu_silicon && !req.gpu_silicon_attached {
        return RunnerOutcome::HardwareBlocked;
    }
    if !policy.allowed_domains.contains(&req.domain) {
        return RunnerOutcome::SandboxDenied("domain_not_allowed");
    }
    if policy.max_runtime_ms == 0 || policy.max_runtime_ms > MAX_RUNNER_RUNTIME_MS {
        return RunnerOutcome::SandboxDenied("invalid_runtime_budget");
    }
    if policy.max_mem_mib < 16 || policy.max_mem_mib > MAX_RUNNER_MEM_MIB {
        return RunnerOutcome::SandboxDenied("invalid_memory_budget");
    }
    if req.arg_count > MAX_RUNNER_ARGS {
        return RunnerOutcome::SandboxDenied("too_many_args");
    }
    if !validate_confined_path(req.binary_path, &policy.sandbox_root) {
        return RunnerOutcome::SandboxDenied("binary_outside_sandbox");
    }
    if let Some(prefix) = req.prefix_path
        && !validate_confined_path(prefix, &policy.sandbox_root)
    {
        return RunnerOutcome::SandboxDenied("prefix_outside_sandbox");
    }
    RunnerOutcome::ReadyToExecute
}
