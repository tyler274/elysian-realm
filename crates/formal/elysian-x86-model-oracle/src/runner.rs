//! Confined `x86-run` invocation and configuration validator (`M50.3`, `DAB-3415`).

use crate::X86OracleError;

/// Maximum instruction/cycle step budget allowed for a single `x86-run` execution.
pub const MAX_X86_RUN_STEPS: u64 = 10_000_000;
/// Maximum guest RAM allocation (MiB) allowed for a single `x86-run` execution.
pub const MAX_X86_RUN_MEM_MIB: u32 = 16_384;
/// Maximum wall-clock timeout (milliseconds) allowed for a single `x86-run` execution.
pub const MAX_X86_RUN_TIMEOUT_MS: u32 = 300_000;
/// Maximum number of guest command-line arguments forwarded to `x86-run`.
pub const MAX_X86_RUN_ARGS: usize = 64;
/// Maximum byte length of a single guest argument forwarded to `x86-run`.
pub const MAX_X86_RUN_ARG_BYTES: usize = 256;
/// Maximum byte length of `--box` and image paths passed to `x86-run`.
pub const MAX_X86_RUN_PATH_BYTES: usize = 1024;
/// Maximum number of virtual CPUs allowed for a single `x86-run` execution.
pub const MAX_X86_RUN_VCPUS: u16 = 64;

/// Host root prefixes that must never be exposed inside an `x86-run` `--box` or image path.
pub const FORBIDDEN_HOST_PREFIXES: &[&str] = &[
    "/boot",
    "/dev",
    "/etc",
    "/proc",
    "/sys",
    "/rpool",
    "/var/lib/sbctl",
];

/// Configuration for a Mode 2 confined `x86-run` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X86RunConfig {
    /// Explicit caller opt-in required before invoking an external `x86-run` binary.
    pub opt_in: bool,
    /// Allowed sandbox root directory that must contain `box_dir` and `kernel_image`.
    pub allowed_root: String,
    /// Confined `--box` working directory passed to `x86-run`.
    pub box_dir: String,
    /// Guest kernel image path passed to `x86-run`.
    pub kernel_image: String,
    /// Bounded simulation step budget (`1..=MAX_X86_RUN_STEPS`).
    pub max_steps: u64,
    /// Bounded guest RAM allocation in MiB (`1..=MAX_X86_RUN_MEM_MIB`).
    pub mem_mib: u32,
    /// Bounded wall-clock timeout in milliseconds (`1..=MAX_X86_RUN_TIMEOUT_MS`).
    pub timeout_ms: u32,
    /// Bounded guest vCPU count (`1..=MAX_X86_RUN_VCPUS`).
    pub vcpus: u16,
    /// Optional guest arguments forwarded after `--`.
    pub args: Vec<String>,
}

/// Decision produced by [`validate_x86_run_config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X86RunDecision {
    /// Skipped because `opt_in` is `false` (default deterministic Mode 1 posture).
    SkippedOptInRequired,
    /// Configuration satisfies all confinement and resource bounds.
    Authorized,
}

fn has_ascii_prefix_boundary(path: &str, prefix: &str) -> bool {
    let pb = path.as_bytes();
    let rb = prefix.as_bytes();
    if pb.len() < rb.len() {
        return false;
    }
    let mut i = 0usize;
    while i < rb.len() {
        if !pb[i].eq_ignore_ascii_case(&rb[i]) {
            return false;
        }
        i += 1;
    }
    pb.len() == rb.len() || pb[rb.len()] == b'/'
}

fn has_exact_prefix_boundary(path: &str, prefix: &str) -> bool {
    if path.len() < prefix.len() {
        return false;
    }
    path.as_bytes()[..prefix.len()] == *prefix.as_bytes()
        && (path.len() == prefix.len() || path.as_bytes()[prefix.len()] == b'/')
}

/// Validates that `path` is a canonical absolute path free of traversal,
/// control/DEL bytes, backslashes, duplicate slashes, dot segments, and
/// forbidden host root prefixes.
pub fn validate_confined_path(path: &str) -> Result<(), X86OracleError> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_X86_RUN_PATH_BYTES {
        return Err(X86OracleError::InvalidBoxPath);
    }
    if bytes[0] != b'/' || path == "/" {
        return Err(X86OracleError::InvalidBoxPath);
    }
    for &b in bytes {
        if b < 0x20 || b == 0x7F || b == b'\\' {
            return Err(X86OracleError::InvalidBoxPath);
        }
    }
    if path.contains("//") || path.contains("/./") || path.ends_with("/.") {
        return Err(X86OracleError::InvalidBoxPath);
    }
    for seg in path.split('/') {
        if seg == ".." || seg == "." {
            return Err(X86OracleError::InvalidBoxPath);
        }
    }
    for forbidden in FORBIDDEN_HOST_PREFIXES {
        if has_ascii_prefix_boundary(path, forbidden) {
            return Err(X86OracleError::ForbiddenHostPath);
        }
    }
    Ok(())
}

/// Validates an [`X86RunConfig`] against opt-in, path confinement, resource
/// bounds, and argument hygiene rules.
pub fn validate_x86_run_config(cfg: &X86RunConfig) -> Result<X86RunDecision, X86OracleError> {
    if !cfg.opt_in {
        return Ok(X86RunDecision::SkippedOptInRequired);
    }

    let root = cfg.allowed_root.trim_end_matches('/');
    let box_dir = cfg.box_dir.trim_end_matches('/');
    let kernel = cfg.kernel_image.trim_end_matches('/');

    validate_confined_path(root)?;
    validate_confined_path(box_dir)?;
    validate_confined_path(kernel)?;

    if !has_exact_prefix_boundary(box_dir, root) || box_dir == root {
        return Err(X86OracleError::InvalidBoxPath);
    }
    if !has_exact_prefix_boundary(kernel, box_dir) || kernel == box_dir {
        return Err(X86OracleError::InvalidBoxPath);
    }

    if cfg.max_steps == 0 || cfg.max_steps > MAX_X86_RUN_STEPS {
        return Err(X86OracleError::RunBoundExceeded);
    }
    if cfg.mem_mib == 0 || cfg.mem_mib > MAX_X86_RUN_MEM_MIB {
        return Err(X86OracleError::RunBoundExceeded);
    }
    if cfg.timeout_ms == 0 || cfg.timeout_ms > MAX_X86_RUN_TIMEOUT_MS {
        return Err(X86OracleError::RunBoundExceeded);
    }
    if cfg.vcpus == 0 || cfg.vcpus > MAX_X86_RUN_VCPUS {
        return Err(X86OracleError::RunBoundExceeded);
    }
    if cfg.args.len() > MAX_X86_RUN_ARGS {
        return Err(X86OracleError::RunBoundExceeded);
    }

    for arg in &cfg.args {
        if arg.len() > MAX_X86_RUN_ARG_BYTES {
            return Err(X86OracleError::RunBoundExceeded);
        }
        for &b in arg.as_bytes() {
            if b < 0x20 || b == 0x7F {
                return Err(X86OracleError::InvalidRunArg);
            }
        }
        if arg == "--box"
            || arg.starts_with("--box=")
            || arg == "--privileged"
            || arg == "--host-net"
        {
            return Err(X86OracleError::InvalidRunArg);
        }
    }

    Ok(X86RunDecision::Authorized)
}

/// Builds canonical argv tokens for an authorized `x86-run` invocation.
pub fn build_x86_run_argv(cfg: &X86RunConfig) -> Result<Vec<String>, X86OracleError> {
    if validate_x86_run_config(cfg)? != X86RunDecision::Authorized {
        return Err(X86OracleError::InvalidRunArg);
    }
    let mut argv = Vec::with_capacity(11 + cfg.args.len());
    argv.push("--box".to_string());
    argv.push(cfg.box_dir.trim_end_matches('/').to_string());
    argv.push("--steps".to_string());
    argv.push(cfg.max_steps.to_string());
    argv.push("--mem-mib".to_string());
    argv.push(cfg.mem_mib.to_string());
    argv.push("--timeout-ms".to_string());
    argv.push(cfg.timeout_ms.to_string());
    argv.push("--vcpus".to_string());
    argv.push(cfg.vcpus.to_string());
    argv.push("--kernel".to_string());
    argv.push(cfg.kernel_image.trim_end_matches('/').to_string());
    if !cfg.args.is_empty() {
        argv.push("--".to_string());
        for arg in &cfg.args {
            argv.push(arg.clone());
        }
    }
    Ok(argv)
}
