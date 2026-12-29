//! Mode 2 opt-in black-box external subprocess runner.
//!
//! Invokes an unmodified user-supplied external `simpipe` executable strictly
//! as a confined subprocess (`env_clear`, canonical non-symlink allowlisted
//! path, strict argv validation, read-only workload check, wall-clock timeout,
//! and bounded stdout/stderr reads). Never links, vendors, or embeds any
//! `GPL-3.0-or-later` code or data.

use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::confinement::{ConfinementPolicy, validate_binary_path_policy, validate_workload_mount};
use crate::error::OracleError;
use crate::metrics::{
    BaselineBudget, RegressionReport, SimpipeMetrics, compare_against_baseline, parse_metrics_json,
};
use crate::parity::verify_full_parity;
use crate::preset::{MAX_ARGS, OracleManifest};

/// Input parameters for a Mode 2 confined black-box invocation.
#[derive(Clone, Copy, Debug)]
pub struct RunRequest<'a> {
    /// Absolute canonical path to an external `simpipe` binary.
    pub binary_path: &'a str,
    /// Absolute canonical path to a static workload file on a read-only mount.
    pub workload_path: &'a str,
    /// Deterministic run manifest.
    pub manifest: OracleManifest<'a>,
    /// Strict confinement policy.
    pub policy: ConfinementPolicy,
    /// Optional baseline budget for immediate regression checking.
    pub budget: Option<BaselineBudget>,
}

/// Verified outcome of a Mode 2 confined black-box run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunOutcome {
    /// Parsed and parity-verified metrics.
    pub metrics: SimpipeMetrics,
    /// Optional baseline comparison result when a budget was provided.
    pub regression: Option<RegressionReport>,
}

/// Validates and checks whether `workload_path` sits on a read-only mount by
/// inspecting `/proc/self/mountinfo` using longest-prefix mount matching.
fn check_linux_ro_mount(path: &str) -> Result<bool, OracleError> {
    let Ok(mountinfo) = fs::read_to_string("/proc/self/mountinfo") else {
        return Err(OracleError::WorkloadNotReadOnly);
    };
    let mut best_len = 0usize;
    let mut best_is_ro = false;
    for line in mountinfo.lines() {
        let mut fields = line.split_whitespace();
        let _mount_id = fields.next();
        let _parent_id = fields.next();
        let _majmin = fields.next();
        let _root = fields.next();
        let Some(mount_point) = fields.next() else {
            continue;
        };
        let Some(opts) = fields.next() else {
            continue;
        };
        let matches = if mount_point == "/" {
            path.starts_with('/')
        } else {
            path == mount_point
                || (path.starts_with(mount_point)
                    && path.as_bytes().get(mount_point.len()) == Some(&b'/'))
        };
        if matches && mount_point.len() >= best_len {
            best_len = mount_point.len();
            best_is_ro = opts.split(',').any(|o| o == "ro");
        }
    }
    Ok(best_is_ro)
}

fn read_bounded<R: Read>(mut reader: R, cap: usize) -> Result<Vec<u8>, OracleError> {
    let limit = cap.checked_add(1).ok_or(OracleError::IntegerOverflow)?;
    let mut buf = Vec::new();
    reader
        .by_ref()
        .take(limit as u64)
        .read_to_end(&mut buf)
        .map_err(|_| OracleError::SubprocessFailed)?;
    if buf.len() > cap {
        return Err(OracleError::OutputTooLarge);
    }
    Ok(buf)
}

/// Executes an optional user-supplied external `simpipe` binary in a confined
/// black-box subprocess, validates JSON metrics, checks differential parity
/// against `elysian-riscv64-model`, and optionally checks a baseline budget.
pub fn run_external_oracle(req: &RunRequest<'_>) -> Result<RunOutcome, OracleError> {
    req.policy.validate()?;
    req.manifest.validate()?;

    let bin_path = Path::new(req.binary_path);
    let bin_meta = fs::symlink_metadata(bin_path).map_err(|_| OracleError::InvalidBinaryPath)?;
    let bin_is_symlink = bin_meta.file_type().is_symlink();
    let bin_is_regular = bin_meta.file_type().is_file();
    let bin_canonical = fs::canonicalize(bin_path).map_err(|_| OracleError::InvalidBinaryPath)?;
    let bin_is_canonical = bin_canonical.as_path() == bin_path;
    validate_binary_path_policy(
        req.binary_path,
        bin_is_symlink,
        bin_is_canonical,
        bin_is_regular,
    )?;

    let wl_path = Path::new(req.workload_path);
    let wl_meta = fs::symlink_metadata(wl_path).map_err(|_| OracleError::WorkloadPathInvalid)?;
    let wl_is_symlink = wl_meta.file_type().is_symlink();
    let wl_canonical = fs::canonicalize(wl_path).map_err(|_| OracleError::WorkloadPathInvalid)?;
    let wl_is_canonical = wl_canonical.as_path() == wl_path;
    let wl_is_ro = check_linux_ro_mount(req.workload_path)?;
    validate_workload_mount(req.workload_path, wl_is_symlink, wl_is_canonical, wl_is_ro)?;

    let mut argv_buf = [""; MAX_ARGS];
    let mut scratch = [0u8; 256];
    let argc = req
        .manifest
        .render_argv(req.workload_path, &mut argv_buf, &mut scratch)?;

    let mut child = Command::new(bin_canonical)
        .args(&argv_buf[..argc])
        .current_dir("/")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| OracleError::SubprocessFailed)?;

    let stdout = child.stdout.take().ok_or(OracleError::SubprocessFailed)?;
    let stderr = child.stderr.take().ok_or(OracleError::SubprocessFailed)?;

    let cap = req
        .policy
        .max_output_bytes
        .min(req.manifest.max_output_bytes);
    let out_thread = std::thread::spawn(move || read_bounded(stdout, cap));
    let err_thread = std::thread::spawn(move || read_bounded(stderr, cap));

    let timeout = Duration::from_secs(req.policy.timeout_secs.min(req.manifest.timeout_secs));
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_thread.join();
                    let _ = err_thread.join();
                    return Err(OracleError::SubprocessTimedOut);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_thread.join();
                let _ = err_thread.join();
                return Err(OracleError::SubprocessFailed);
            }
        }
    };

    let stdout_bytes = out_thread
        .join()
        .map_err(|_| OracleError::SubprocessFailed)??;
    let _stderr_bytes = err_thread
        .join()
        .map_err(|_| OracleError::SubprocessFailed)??;

    if !status.success() {
        return Err(OracleError::SubprocessFailed);
    }

    let metrics = parse_metrics_json(&stdout_bytes)?;
    verify_full_parity(&metrics)?;
    let regression = match req.budget {
        Some(budget) => Some(compare_against_baseline(&metrics, &budget)?),
        None => None,
    };

    Ok(RunOutcome {
        metrics,
        regression,
    })
}
