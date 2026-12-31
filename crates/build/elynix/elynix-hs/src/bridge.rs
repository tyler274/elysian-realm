//! Opt-in GHC 9.12+ subprocess bridge with strict path confinement, zero
//! ambient environment leakage (`env_clear()`), bounded wall time, and bounded
//! stdout/stderr capture.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use elynix_typed_ir::{MAX_PATH_BYTES, TypedModule};

use crate::schema::{HsBridgeError, MAX_WIRE_BYTES, parse_typed_module_json};

/// Minimum required GHC major version (`9.12+`).
pub const MIN_GHC_MAJOR: u32 = 9;
/// Minimum required GHC minor version (`9.12+`).
pub const MIN_GHC_MINOR: u32 = 12;
/// Hard ceiling on live GHC subprocess wall time in milliseconds (`CWE-400`).
pub const MAX_GHC_TIMEOUT_MS: u64 = 30_000;

/// Parsed GHC semantic version `(major, minor, patch)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GhcVersion {
    /// Major version component.
    pub major: u32,
    /// Minor version component.
    pub minor: u32,
    /// Patch version component.
    pub patch: u32,
}

/// Returns `true` when `(major, minor)` meets the minimum GHC 9.12 requirement.
#[must_use]
pub const fn is_supported_ghc_version(major: u32, minor: u32) -> bool {
    major > MIN_GHC_MAJOR || (major == MIN_GHC_MAJOR && minor >= MIN_GHC_MINOR)
}

/// Clamps a requested subprocess timeout to [`MAX_GHC_TIMEOUT_MS`].
#[must_use]
pub const fn clamp_timeout_ms(requested_ms: u64) -> u64 {
    if requested_ms > MAX_GHC_TIMEOUT_MS {
        MAX_GHC_TIMEOUT_MS
    } else if requested_ms == 0 {
        1
    } else {
        requested_ms
    }
}

/// Parses `ghc --numeric-version` output (e.g. `"9.12.1\n"`).
#[must_use]
pub fn parse_ghc_version(raw: &str) -> Option<GhcVersion> {
    let mut parts = raw.trim().split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts
        .next()
        .and_then(|p| p.parse::<u32>().ok())
        .unwrap_or(0);
    Some(GhcVersion {
        major,
        minor,
        patch,
    })
}

/// Availability status returned when probing an optional GHC 9.12+ toolchain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BridgeStatus {
    /// Supported GHC 9.12+ compiler found and ready for Mode 2 verification.
    Available {
        /// Detected GHC version.
        version: GhcVersion,
    },
    /// GHC binary absent; core CI remains green (`[toolchain-optional]`).
    ToolchainOptional {
        /// Human-readable reason.
        reason: String,
    },
    /// GHC binary found but older than 9.12.
    UnsupportedVersion {
        /// Detected GHC version.
        version: GhcVersion,
    },
}

/// Validates an absolute executable or script path passed to the bridge.
pub fn validate_bridge_path(path: &str) -> Result<(), HsBridgeError> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PATH_BYTES || bytes[0] != b'/' || path == "/" {
        return Err(HsBridgeError::InvalidPath(path.to_owned()));
    }
    if path.contains("//") || path.contains('\\') || bytes.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(HsBridgeError::InvalidPath(path.to_owned()));
    }
    for seg in path.split('/') {
        if seg == "." || seg == ".." {
            return Err(HsBridgeError::InvalidPath(path.to_owned()));
        }
    }
    let first = path.split('/').find(|s| !s.is_empty()).unwrap_or("");
    if first.eq_ignore_ascii_case("boot")
        || first.eq_ignore_ascii_case("dev")
        || first.eq_ignore_ascii_case("etc")
        || first.eq_ignore_ascii_case("proc")
        || first.eq_ignore_ascii_case("sys")
        || first.eq_ignore_ascii_case("rpool")
    {
        return Err(HsBridgeError::InvalidPath(path.to_owned()));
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
        return Err(HsBridgeError::InvalidPath(path.to_owned()));
    }
    Ok(())
}

/// Probes an optional GHC binary path without leaking ambient environment vars.
#[must_use]
pub fn probe_ghc(ghc_path: Option<&str>) -> BridgeStatus {
    let Some(path) = ghc_path else {
        return BridgeStatus::ToolchainOptional {
            reason: "[toolchain-optional] no GHC 9.12+ path configured".to_owned(),
        };
    };
    if let Err(err) = validate_bridge_path(path) {
        return BridgeStatus::ToolchainOptional {
            reason: format!("[toolchain-optional] rejected GHC path: {err}"),
        };
    }
    let mut cmd = Command::new(path);
    cmd.env_clear()
        .arg("--numeric-version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let output = match cmd.output() {
        Ok(out) => out,
        Err(e) => {
            return BridgeStatus::ToolchainOptional {
                reason: format!("[toolchain-optional] GHC unavailable: {e}"),
            };
        }
    };
    if !output.status.success() {
        return BridgeStatus::ToolchainOptional {
            reason: "[toolchain-optional] GHC --numeric-version exited non-zero".to_owned(),
        };
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let Some(version) = parse_ghc_version(&text) else {
        return BridgeStatus::ToolchainOptional {
            reason: "[toolchain-optional] could not parse GHC version".to_owned(),
        };
    };
    if is_supported_ghc_version(version.major, version.minor) {
        BridgeStatus::Available { version }
    } else {
        BridgeStatus::UnsupportedVersion { version }
    }
}

struct ChildGuard {
    child: Option<std::process::Child>,
}

impl ChildGuard {
    fn new(child: std::process::Child) -> Self {
        Self { child: Some(child) }
    }

    fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.child.as_mut().and_then(|c| c.stdout.take())
    }

    fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        self.child.as_mut().and_then(|c| c.stderr.take())
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.child.as_mut().expect("child present").try_wait()
    }

    fn disarm(&mut self) {
        self.child = None;
    }

    fn kill_and_reap(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

/// Executes an opt-in GHC emitter script with `env_clear()`, bounded wall time,
/// and bounded stdout/stderr capture, then strictly parses the emitted JSON.
///
/// A [`ChildGuard`] ensures the spawned child is killed and reaped on every
/// early-return path (missing pipe, timeout, wait error, or reader panic).
/// On timeout or wait error, reader threads are detached after killing/reaping
/// the direct child so an escaped grandchild holding a pipe FD cannot block
/// the caller indefinitely.
pub fn run_ghc_emitter(
    ghc_path: &str,
    script_path: &str,
    timeout_ms: u64,
) -> Result<TypedModule, HsBridgeError> {
    validate_bridge_path(ghc_path)?;
    validate_bridge_path(script_path)?;
    let limit = Duration::from_millis(clamp_timeout_ms(timeout_ms));

    let spawned = Command::new(ghc_path)
        .env_clear()
        .arg("-v0")
        .arg(script_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| HsBridgeError::Subprocess(format!("spawn failed: {e}")))?;
    let mut guard = ChildGuard::new(spawned);

    let stdout_pipe = guard
        .take_stdout()
        .ok_or_else(|| HsBridgeError::Subprocess("missing stdout pipe".to_owned()))?;
    let stderr_pipe = guard
        .take_stderr()
        .ok_or_else(|| HsBridgeError::Subprocess("missing stderr pipe".to_owned()))?;
    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        stdout_pipe
            .take((MAX_WIRE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map(|_| buf)
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        stderr_pipe.take(4096).read_to_end(&mut buf).map(|_| buf)
    });

    let start = Instant::now();
    let status = loop {
        match guard.try_wait() {
            Ok(Some(st)) => {
                guard.disarm();
                break st;
            }
            Ok(None) => {
                if start.elapsed() >= limit {
                    guard.kill_and_reap();
                    return Err(HsBridgeError::Subprocess(format!(
                        "GHC emitter timed out after {}ms",
                        limit.as_millis()
                    )));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                guard.kill_and_reap();
                return Err(HsBridgeError::Subprocess(format!("wait failed: {e}")));
            }
        }
    };

    let stdout_buf = out_reader
        .join()
        .map_err(|_| HsBridgeError::Subprocess("stdout reader panicked".to_owned()))?
        .map_err(|e| HsBridgeError::Subprocess(format!("stdout read: {e}")))?;
    let stderr_buf = err_reader
        .join()
        .map_err(|_| HsBridgeError::Subprocess("stderr reader panicked".to_owned()))?
        .map_err(|e| HsBridgeError::Subprocess(format!("stderr read: {e}")))?;

    if stdout_buf.len() > MAX_WIRE_BYTES {
        return Err(HsBridgeError::LimitExceeded(format!(
            "GHC stdout exceeds {MAX_WIRE_BYTES} bytes"
        )));
    }
    if !status.success() {
        let msg = String::from_utf8_lossy(&stderr_buf);
        return Err(HsBridgeError::Subprocess(format!(
            "exit {status}: {}",
            msg.trim()
        )));
    }
    let text = String::from_utf8(stdout_buf)
        .map_err(|_| HsBridgeError::InvalidJson("non-UTF-8 GHC stdout".to_owned()))?;
    parse_typed_module_json(&text)
}
