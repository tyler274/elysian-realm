//! Confined Mode 2 live SSH/QEMU L1/L2 QA probe runner (`std` feature).
//!
//! Never invokes a shell. Enforces canonical non-symlink allowlisted executable
//! paths, strict host/user/port/argument validation, denied host prefixes,
//! `env_clear()`, bounded stdout/stderr capture, and wall-clock timeouts with
//! explicit child termination and reaping.

use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::DevQaError;
use crate::metrics::{
    MAX_REPORT_JSON_BYTES, QaBaselineEntry, QaSample, SuiteScore, compare_against_baseline,
    parse_qa_report_json,
};
use crate::suite::ProbeSpec;

/// Allowlisted executable parent directories for Mode 2 live probes.
pub const ALLOWLISTED_BIN_DIRS: &[&str] = &["/usr/bin", "/bin", "/run/current-system/sw/bin"];
/// Allowlisted executable basenames for Mode 2 live probes.
pub const ALLOWLISTED_BIN_NAMES: &[&str] = &[
    "ssh",
    "qemu-system-x86_64",
    "qemu-system-aarch64",
    "elysian-dev-qa-probe",
];
/// Denied host path prefixes that Mode 2 probes must never reference.
pub const DENIED_PATH_PREFIXES: &[&str] =
    &["/etc/nixos", "/boot", "/root", "/var/lib/sbctl", "/rpool"];
/// Minimum unprivileged SSH/QEMU forwarding port.
pub const MIN_PORT: u16 = 1024;
/// Minimum allowed timeout in seconds.
pub const MIN_TIMEOUT_SECS: u64 = 1;
/// Maximum allowed timeout in seconds.
pub const MAX_TIMEOUT_SECS: u64 = 300;
/// Maximum bounded stdout/stderr capture length in bytes.
pub const MAX_CAPTURE_BYTES: usize = MAX_REPORT_JSON_BYTES;

/// Validated configuration for a Mode 2 live probe execution.
#[derive(Clone, Copy, Debug)]
pub struct RunnerConfig<'a> {
    /// Absolute canonical path to an allowlisted binary (`ssh`, `qemu-system-*`, or probe binary).
    pub binary_path: &'a str,
    /// Target host or loopback address (`[A-Za-z0-9.-]+`).
    pub host: &'a str,
    /// Target user (`[A-Za-z0-9_-]+`).
    pub user: &'a str,
    /// Target TCP port (`1024..=65535`).
    pub port: u16,
    /// Optional SSH identity file path (must be absolute, non-traversal, not under denied prefixes).
    pub identity_file: Option<&'a str>,
    /// Wall-clock timeout in seconds (`1..=300`).
    pub timeout_secs: u64,
    /// Maximum stdout/stderr capture bytes (`1..=MAX_CAPTURE_BYTES`).
    pub max_output_bytes: usize,
}

/// Verified outcome of a Mode 2 live probe execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiveRunOutcome {
    /// Parsed flat-JSON sample returned by the probe.
    pub sample: QaSample,
    /// Non-regressing comparison verdict against the baseline entry.
    pub score: SuiteScore,
}

/// Returns `true` when `path` falls under a denied host prefix.
#[must_use]
pub fn is_denied_prefix(path: &str) -> bool {
    DENIED_PATH_PREFIXES.iter().any(|prefix| {
        path == *prefix
            || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
    })
}

/// Returns `true` when `host` contains only `[A-Za-z0-9.-]` and no empty edge dots.
#[must_use]
pub fn is_safe_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 128
        && !host.starts_with('.')
        && !host.starts_with('-')
        && !host.ends_with('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Returns `true` when `user` contains only `[A-Za-z0-9_-]`.
#[must_use]
pub fn is_safe_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && !user.starts_with('-')
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Returns `true` when `arg` contains no shell metacharacters, whitespace, or control bytes.
#[must_use]
pub fn is_safe_probe_arg(arg: &str) -> bool {
    !arg.is_empty()
        && arg.len() <= 128
        && arg.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'=')
        })
}

/// Validates a non-traversal absolute path outside [`DENIED_PATH_PREFIXES`].
pub fn validate_isolated_path(path: &str) -> Result<(), DevQaError> {
    if !path.starts_with('/') || path.len() > 256 {
        return Err(DevQaError::DeniedPath);
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\') {
        return Err(DevQaError::InvalidControlChar);
    }
    if path.split('/').any(|seg| seg == "..") || is_denied_prefix(path) {
        return Err(DevQaError::DeniedPath);
    }
    Ok(())
}

/// Validates binary path against [`ALLOWLISTED_BIN_DIRS`] and [`ALLOWLISTED_BIN_NAMES`].
pub fn validate_binary_path_policy(path: &str) -> Result<(), DevQaError> {
    validate_isolated_path(path)?;
    let Some((dir, name)) = path.rsplit_once('/') else {
        return Err(DevQaError::DisallowedBinaryPath);
    };
    if !ALLOWLISTED_BIN_DIRS.contains(&dir) || !ALLOWLISTED_BIN_NAMES.contains(&name) {
        return Err(DevQaError::DisallowedBinaryPath);
    }
    Ok(())
}

/// Validates numeric port, timeout, and bounded output limits.
pub const fn validate_port_and_limits(
    port: u16,
    timeout_secs: u64,
    max_output_bytes: usize,
) -> Result<(), DevQaError> {
    if port < MIN_PORT {
        return Err(DevQaError::InvalidRunnerConfig);
    }
    if timeout_secs < MIN_TIMEOUT_SECS || timeout_secs > MAX_TIMEOUT_SECS {
        return Err(DevQaError::InvalidRunnerConfig);
    }
    if max_output_bytes == 0 || max_output_bytes > MAX_CAPTURE_BYTES {
        return Err(DevQaError::InvalidRunnerConfig);
    }
    Ok(())
}

/// Validates all confinement fields of `cfg`.
pub fn validate_runner_config(cfg: &RunnerConfig<'_>) -> Result<(), DevQaError> {
    validate_binary_path_policy(cfg.binary_path)?;
    if !is_safe_host(cfg.host) || !is_safe_user(cfg.user) {
        return Err(DevQaError::InvalidRunnerConfig);
    }
    validate_port_and_limits(cfg.port, cfg.timeout_secs, cfg.max_output_bytes)?;
    if let Some(id_path) = cfg.identity_file {
        validate_isolated_path(id_path)?;
    }
    Ok(())
}

fn read_bounded<R: Read>(mut reader: R, cap: usize) -> Result<Vec<u8>, DevQaError> {
    let limit = cap.checked_add(1).ok_or(DevQaError::OutputTooLarge)?;
    let mut buf = Vec::new();
    reader
        .by_ref()
        .take(limit as u64)
        .read_to_end(&mut buf)
        .map_err(|_| DevQaError::SubprocessFailed)?;
    if buf.len() > cap {
        return Err(DevQaError::OutputTooLarge);
    }
    Ok(buf)
}

/// Runs one confined Mode 2 live QA probe, parses strict flat-JSON stdout, and
/// scores the result against `budget`.
pub fn run_live_probe(
    cfg: &RunnerConfig<'_>,
    spec: &ProbeSpec,
    budget: &QaBaselineEntry,
) -> Result<LiveRunOutcome, DevQaError> {
    validate_runner_config(cfg)?;
    if !is_safe_probe_arg(spec.suite_arg) {
        return Err(DevQaError::DisallowedArgument);
    }

    let bin_path = Path::new(cfg.binary_path);
    let meta = fs::symlink_metadata(bin_path).map_err(|_| DevQaError::DisallowedBinaryPath)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(DevQaError::DisallowedBinaryPath);
    }

    if let Some(id_path) = cfg.identity_file {
        let id_meta = fs::symlink_metadata(id_path).map_err(|_| DevQaError::DeniedPath)?;
        if id_meta.file_type().is_symlink() || !id_meta.is_file() {
            return Err(DevQaError::DeniedPath);
        }
    }

    let mut cmd = Command::new(bin_path);
    cmd.env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if cfg.binary_path.ends_with("/ssh") {
        let port_str = cfg.port.to_string();
        let dest = format!("{}@{}", cfg.user, cfg.host);
        cmd.arg("-o")
            .arg("BatchMode=yes")
            .arg("-o")
            .arg("StrictHostKeyChecking=yes")
            .arg("-o")
            .arg("ConnectTimeout=10")
            .arg("-p")
            .arg(&port_str);
        if let Some(id_path) = cfg.identity_file {
            cmd.arg("-i").arg(id_path);
        }
        cmd.arg("--")
            .arg(&dest)
            .arg("elysian-dev-qa-probe")
            .arg("--suite")
            .arg(spec.suite_arg);
    } else {
        cmd.arg("--suite").arg(spec.suite_arg);
    }

    let mut child = cmd.spawn().map_err(|_| DevQaError::SubprocessFailed)?;
    let stdout = child.stdout.take().ok_or(DevQaError::SubprocessFailed)?;
    let stderr = child.stderr.take().ok_or(DevQaError::SubprocessFailed)?;
    let cap = cfg.max_output_bytes;

    // Drain stdout and stderr concurrently to avoid deadlocking on full OS pipes.
    let out_handle = thread::spawn(move || read_bounded(stdout, cap));
    let err_handle = thread::spawn(move || read_bounded(stderr, cap));

    let effective_timeout = cfg
        .timeout_secs
        .min(spec.timeout_secs.max(MIN_TIMEOUT_SECS));
    let deadline = Instant::now() + Duration::from_secs(effective_timeout);

    let wait_res = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(DevQaError::SubprocessTimeout);
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(DevQaError::SubprocessFailed);
            }
        }
    };

    let err_res = err_handle
        .join()
        .unwrap_or(Err(DevQaError::SubprocessFailed));
    let out_res = out_handle
        .join()
        .unwrap_or(Err(DevQaError::SubprocessFailed));

    // Surface pipe overflow ahead of child exit/SIGPIPE so callers see OutputTooLarge.
    if matches!(err_res, Err(DevQaError::OutputTooLarge))
        || matches!(out_res, Err(DevQaError::OutputTooLarge))
    {
        return Err(DevQaError::OutputTooLarge);
    }
    let status = wait_res?;
    let _err_bytes = err_res?;
    let out_bytes = out_res?;
    if !status.success() {
        return Err(DevQaError::SubprocessFailed);
    }

    let sample = parse_qa_report_json(&out_bytes)?;
    if sample.suite != spec.suite || sample.target != spec.target {
        return Err(DevQaError::InvalidFieldValue);
    }
    let score = compare_against_baseline(&sample, budget)?;
    Ok(LiveRunOutcome { sample, score })
}
