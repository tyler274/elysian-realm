//! Zero-SUID object-capability Unix-socket elevation policy and wire framing.
//!
//! Inspired by `edera-dev/capsudo-rs` (ISC license). Clean-room pure-safe Rust
//! implementation for Elysian-Realm (`DAB-655`, `M8.8a`).

use std::collections::BTreeMap;

/// Wire magic identifying an Elysia capability-elevation request frame.
pub const CAPSUDO_MAGIC: [u8; 4] = *b"ECSD";
/// Wire protocol version.
pub const CAPSUDO_VERSION: u8 = 1;
/// Maximum number of argv entries permitted in a single capability request.
pub const MAX_CAPSUDO_ARGS: usize = 64;
/// Maximum byte length of a single argument or env value.
pub const MAX_CAPSUDO_STR_BYTES: usize = 4096;

/// Shell and interpreter basenames never allowed in a capability grant.
const FORBIDDEN_SHELLS: &[&str] = &[
    "sh", "bash", "dash", "ash", "zsh", "ksh", "csh", "tcsh", "fish", "env", "eval", "exec",
];

/// Environment keys unconditionally rejected even if requested in an allowlist.
const FORBIDDEN_ENV_KEYS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "IFS",
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PYTHONINSPECT",
    "PYTHONPATH",
];

/// Secret-bearing CLI flag names rejected anywhere in capability argv.
const FORBIDDEN_SECRET_FLAGS: &[&str] = &[
    "--passphrase",
    "--password",
    "--raw-key",
    "--key-bytes",
    "--key-hex",
    "--key-b64",
    "--secret",
    "--token",
];

/// Errors returned by capability validation or framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapsudoError {
    /// Socket path or executable path is empty, relative, contains `..`, or control chars.
    InvalidPath,
    /// Executable is a forbidden shell/wrapper.
    ForbiddenExecutable,
    /// Requested executable does not match the capability's pinned executable.
    ExecutableMismatch,
    /// Too many arguments or argument length exceeds bounds.
    ArgLimitExceeded,
    /// Argument contains control characters or a secret-bearing flag.
    ForbiddenArg,
    /// Argument is not permitted by the capability's allowlist.
    ArgNotAllowlisted,
    /// Environment variable key is forbidden or not allowlisted.
    EnvNotAllowlisted,
    /// Working directory does not match the capability policy.
    CwdDenied,
    /// Encoded frame is malformed or truncated.
    InvalidFrame,
}

/// Check that `path` is a clean absolute Unix path without `..` or control chars.
#[inline]
#[must_use]
pub fn is_clean_abs_path(path: &str) -> bool {
    !path.is_empty()
        && path.starts_with('/')
        && !path.contains("..")
        && !path.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
}

/// Check whether `exe` basename is a forbidden shell/wrapper (trimming trailing slashes).
#[inline]
#[must_use]
pub fn is_forbidden_shell(exe: &str) -> bool {
    let trimmed = exe.trim_end_matches('/');
    let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
    FORBIDDEN_SHELLS.contains(&base)
}

/// Check whether an argument carries a forbidden secret-bearing flag.
#[inline]
#[must_use]
pub fn is_forbidden_secret_arg(arg: &str) -> bool {
    let key = arg.split_once('=').map_or(arg, |(k, _)| k);
    FORBIDDEN_SECRET_FLAGS.contains(&key)
}

/// Check whether an environment key is allowed by `allowlist` and not forbidden.
#[must_use]
pub fn is_env_key_allowed(key: &str, allowlist: &[&str]) -> bool {
    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return false;
    }
    if FORBIDDEN_ENV_KEYS.contains(&key) {
        return false;
    }
    let upper = key.to_ascii_uppercase();
    if upper.contains("PASSWORD")
        || upper.contains("PASSPHRASE")
        || upper.contains("SECRET")
        || upper.contains("TOKEN")
    {
        return false;
    }
    allowlist.contains(&key)
}

/// Check whether a single argument matches the allowlist (exact or prefix ending with `=`).
#[must_use]
pub fn is_arg_allowed(arg: &str, allowlist: &[&str]) -> bool {
    if arg.len() > MAX_CAPSUDO_STR_BYTES
        || arg.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
        || is_forbidden_secret_arg(arg)
    {
        return false;
    }
    allowlist.iter().any(|rule| {
        if rule.ends_with('=') {
            arg.starts_with(rule)
        } else {
            arg == *rule
        }
    })
}

/// Check whether argument count stays within `[0, min(max_args, MAX_CAPSUDO_ARGS)]`.
#[inline]
#[must_use]
pub const fn check_arg_count(count: usize, max_args: usize) -> bool {
    let limit = if max_args > MAX_CAPSUDO_ARGS {
        MAX_CAPSUDO_ARGS
    } else {
        max_args
    };
    count <= limit
}

/// Scoped zero-SUID Unix-socket elevation capability grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapsudoCapability {
    /// Absolute path to the capability daemon's Unix domain socket.
    pub socket_path: String,
    /// Pinned absolute executable path.
    pub executable: String,
    /// Allowlisted exact arguments (or `--flag=` prefixes).
    pub allowed_args: Vec<String>,
    /// Allowlisted environment variable keys (all others rejected).
    pub allowed_env_keys: Vec<String>,
    /// Optional pinned working directory (when `Some`, caller cwd must match).
    pub pinned_cwd: Option<String>,
    /// Maximum argv length allowed (`<= MAX_CAPSUDO_ARGS`).
    pub max_args: usize,
}

impl CapsudoCapability {
    /// Validate the capability grant itself before accepting any requests.
    pub fn validate(&self) -> Result<(), CapsudoError> {
        if !is_clean_abs_path(&self.socket_path) || !is_clean_abs_path(&self.executable) {
            return Err(CapsudoError::InvalidPath);
        }
        if is_forbidden_shell(&self.executable) {
            return Err(CapsudoError::ForbiddenExecutable);
        }
        if let Some(ref cwd) = self.pinned_cwd
            && !is_clean_abs_path(cwd)
        {
            return Err(CapsudoError::InvalidPath);
        }
        if self.max_args > MAX_CAPSUDO_ARGS {
            return Err(CapsudoError::ArgLimitExceeded);
        }
        Ok(())
    }
}

/// Caller request submitted over a `capsudo` Unix socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapsudoRequest {
    /// Requested absolute executable path (must match `cap.executable`).
    pub executable: String,
    /// Argv entries (must all match `cap.allowed_args`).
    pub args: Vec<String>,
    /// Requested environment overrides (must all match `cap.allowed_env_keys`).
    pub env: BTreeMap<String, String>,
    /// Optional requested working directory.
    pub cwd: Option<String>,
}

/// Validate `req` strictly against `cap` (fail-closed).
pub fn validate_capsudo_request(
    cap: &CapsudoCapability,
    req: &CapsudoRequest,
) -> Result<(), CapsudoError> {
    cap.validate()?;
    if req.executable != cap.executable {
        return Err(CapsudoError::ExecutableMismatch);
    }
    if !check_arg_count(req.args.len(), cap.max_args) {
        return Err(CapsudoError::ArgLimitExceeded);
    }
    let arg_refs: Vec<&str> = cap.allowed_args.iter().map(String::as_str).collect();
    for arg in &req.args {
        if is_forbidden_secret_arg(arg) {
            return Err(CapsudoError::ForbiddenArg);
        }
        if !is_arg_allowed(arg, &arg_refs) {
            return Err(CapsudoError::ArgNotAllowlisted);
        }
    }
    let env_refs: Vec<&str> = cap.allowed_env_keys.iter().map(String::as_str).collect();
    for (k, v) in &req.env {
        if !is_env_key_allowed(k, &env_refs) {
            return Err(CapsudoError::EnvNotAllowlisted);
        }
        if v.len() > MAX_CAPSUDO_STR_BYTES || v.bytes().any(|b| b == 0) {
            return Err(CapsudoError::EnvNotAllowlisted);
        }
    }
    if let Some(ref pinned) = cap.pinned_cwd {
        match req.cwd {
            Some(ref c) if c == pinned => {}
            _ => return Err(CapsudoError::CwdDenied),
        }
    } else if let Some(ref c) = req.cwd
        && !is_clean_abs_path(c)
    {
        return Err(CapsudoError::CwdDenied);
    }
    Ok(())
}

impl CapsudoRequest {
    /// Encode a length-prefixed capability request frame (version 1 header + executable + argv,
    /// followed by optional `cwd` and `env` trailer).
    pub fn encode(&self) -> Result<Vec<u8>, CapsudoError> {
        if self.args.len() > MAX_CAPSUDO_ARGS {
            return Err(CapsudoError::ArgLimitExceeded);
        }
        if self.executable.len() > MAX_CAPSUDO_STR_BYTES {
            return Err(CapsudoError::InvalidPath);
        }
        if self.env.len() > MAX_CAPSUDO_ARGS {
            return Err(CapsudoError::ArgLimitExceeded);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&CAPSUDO_MAGIC);
        out.push(CAPSUDO_VERSION);
        out.push(self.args.len() as u8);
        out.extend_from_slice(&(self.executable.len() as u16).to_le_bytes());
        out.extend_from_slice(self.executable.as_bytes());
        for a in &self.args {
            if a.len() > MAX_CAPSUDO_STR_BYTES {
                return Err(CapsudoError::ArgLimitExceeded);
            }
            out.extend_from_slice(&(a.len() as u16).to_le_bytes());
            out.extend_from_slice(a.as_bytes());
        }
        // Optional cwd + env trailer (kept compatible with minimal v1 frames on decode).
        match self.cwd {
            Some(ref cwd) => {
                if cwd.len() > MAX_CAPSUDO_STR_BYTES {
                    return Err(CapsudoError::InvalidPath);
                }
                out.push(1);
                out.extend_from_slice(&(cwd.len() as u16).to_le_bytes());
                out.extend_from_slice(cwd.as_bytes());
            }
            None => out.push(0),
        }
        out.push(self.env.len() as u8);
        for (k, v) in &self.env {
            if k.len() > MAX_CAPSUDO_STR_BYTES || v.len() > MAX_CAPSUDO_STR_BYTES {
                return Err(CapsudoError::EnvNotAllowlisted);
            }
            out.extend_from_slice(&(k.len() as u16).to_le_bytes());
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(&(v.len() as u16).to_le_bytes());
            out.extend_from_slice(v.as_bytes());
        }
        Ok(out)
    }

    /// Decode and validate a length-prefixed capability request frame (supports minimal frames
    /// without trailer and full frames carrying `cwd` and `env`).
    pub fn decode(bytes: &[u8]) -> Result<Self, CapsudoError> {
        if bytes.len() < 8 {
            return Err(CapsudoError::InvalidFrame);
        }
        if bytes[0..4] != CAPSUDO_MAGIC || bytes[4] != CAPSUDO_VERSION {
            return Err(CapsudoError::InvalidFrame);
        }
        let argc = bytes[5] as usize;
        if argc > MAX_CAPSUDO_ARGS {
            return Err(CapsudoError::ArgLimitExceeded);
        }
        let exe_len = u16::from_le_bytes([bytes[6], bytes[7]]) as usize;
        if exe_len == 0 || exe_len > MAX_CAPSUDO_STR_BYTES {
            return Err(CapsudoError::InvalidFrame);
        }
        let mut pos = 8usize;
        let exe_end = pos.checked_add(exe_len).ok_or(CapsudoError::InvalidFrame)?;
        let exe_bytes = bytes.get(pos..exe_end).ok_or(CapsudoError::InvalidFrame)?;
        let executable = core::str::from_utf8(exe_bytes)
            .map_err(|_| CapsudoError::InvalidFrame)?
            .to_string();
        pos = exe_end;
        let mut args = Vec::with_capacity(argc);
        for _ in 0..argc {
            let len_end = pos.checked_add(2).ok_or(CapsudoError::InvalidFrame)?;
            let lb = bytes.get(pos..len_end).ok_or(CapsudoError::InvalidFrame)?;
            let alen = u16::from_le_bytes([lb[0], lb[1]]) as usize;
            if alen > MAX_CAPSUDO_STR_BYTES {
                return Err(CapsudoError::ArgLimitExceeded);
            }
            pos = len_end;
            let aend = pos.checked_add(alen).ok_or(CapsudoError::InvalidFrame)?;
            let ab = bytes.get(pos..aend).ok_or(CapsudoError::InvalidFrame)?;
            let s = core::str::from_utf8(ab)
                .map_err(|_| CapsudoError::InvalidFrame)?
                .to_string();
            args.push(s);
            pos = aend;
        }
        if pos == bytes.len() {
            return Ok(Self {
                executable,
                args,
                env: BTreeMap::new(),
                cwd: None,
            });
        }
        let has_cwd = *bytes.get(pos).ok_or(CapsudoError::InvalidFrame)?;
        pos = pos.checked_add(1).ok_or(CapsudoError::InvalidFrame)?;
        let cwd = match has_cwd {
            0 => None,
            1 => {
                let len_end = pos.checked_add(2).ok_or(CapsudoError::InvalidFrame)?;
                let lb = bytes.get(pos..len_end).ok_or(CapsudoError::InvalidFrame)?;
                let clen = u16::from_le_bytes([lb[0], lb[1]]) as usize;
                if clen == 0 || clen > MAX_CAPSUDO_STR_BYTES {
                    return Err(CapsudoError::InvalidFrame);
                }
                pos = len_end;
                let cend = pos.checked_add(clen).ok_or(CapsudoError::InvalidFrame)?;
                let cb = bytes.get(pos..cend).ok_or(CapsudoError::InvalidFrame)?;
                pos = cend;
                Some(
                    core::str::from_utf8(cb)
                        .map_err(|_| CapsudoError::InvalidFrame)?
                        .to_string(),
                )
            }
            _ => return Err(CapsudoError::InvalidFrame),
        };
        let envc = *bytes.get(pos).ok_or(CapsudoError::InvalidFrame)? as usize;
        if envc > MAX_CAPSUDO_ARGS {
            return Err(CapsudoError::InvalidFrame);
        }
        pos = pos.checked_add(1).ok_or(CapsudoError::InvalidFrame)?;
        let mut env = BTreeMap::new();
        for _ in 0..envc {
            let klen_end = pos.checked_add(2).ok_or(CapsudoError::InvalidFrame)?;
            let klb = bytes.get(pos..klen_end).ok_or(CapsudoError::InvalidFrame)?;
            let klen = u16::from_le_bytes([klb[0], klb[1]]) as usize;
            if klen == 0 || klen > MAX_CAPSUDO_STR_BYTES {
                return Err(CapsudoError::InvalidFrame);
            }
            pos = klen_end;
            let kend = pos.checked_add(klen).ok_or(CapsudoError::InvalidFrame)?;
            let kb = bytes.get(pos..kend).ok_or(CapsudoError::InvalidFrame)?;
            let key = core::str::from_utf8(kb)
                .map_err(|_| CapsudoError::InvalidFrame)?
                .to_string();
            pos = kend;

            let vlen_end = pos.checked_add(2).ok_or(CapsudoError::InvalidFrame)?;
            let vlb = bytes.get(pos..vlen_end).ok_or(CapsudoError::InvalidFrame)?;
            let vlen = u16::from_le_bytes([vlb[0], vlb[1]]) as usize;
            if vlen > MAX_CAPSUDO_STR_BYTES {
                return Err(CapsudoError::InvalidFrame);
            }
            pos = vlen_end;
            let vend = pos.checked_add(vlen).ok_or(CapsudoError::InvalidFrame)?;
            let vb = bytes.get(pos..vend).ok_or(CapsudoError::InvalidFrame)?;
            let val = core::str::from_utf8(vb)
                .map_err(|_| CapsudoError::InvalidFrame)?
                .to_string();
            pos = vend;
            if env.insert(key, val).is_some() {
                return Err(CapsudoError::InvalidFrame);
            }
        }
        if pos != bytes.len() {
            return Err(CapsudoError::InvalidFrame);
        }
        Ok(Self {
            executable,
            args,
            env,
            cwd,
        })
    }
}
