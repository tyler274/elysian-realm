//! Sovereign algorithm allowlists, username sanitization, constant-time byte
//! comparison, and Ed25519 key-only authentication policy (`DAB-522`).

use alloc::vec::Vec;

use crate::wire::{SSH_MAX_USERNAME_LEN, SshError, WireReader, WireWriter};

/// RFC 8709 Ed25519 public key length in bytes.
pub const ED25519_KEY_LEN: usize = 32;
/// RFC 8709 Ed25519 signature length in bytes.
pub const ED25519_SIG_LEN: usize = 64;

/// Allowed key exchange algorithms (post-quantum hybrid preferred).
pub const ALLOWED_KEX: &[&str] = &["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"];
/// Allowed host and user public-key algorithms (Ed25519 only).
pub const ALLOWED_HOST_KEYS: &[&str] = &["ssh-ed25519"];
/// Allowed AEAD transport ciphers.
pub const ALLOWED_CIPHERS: &[&str] = &["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"];
/// Allowed EtM MAC algorithms (implicit for AEAD ciphers).
pub const ALLOWED_MACS: &[&str] = &["hmac-sha2-256-etm@openssh.com"];

/// Returns `true` when `alg` is on [`ALLOWED_KEX`].
#[must_use]
pub fn is_allowed_kex(alg: &str) -> bool {
    ALLOWED_KEX.contains(&alg)
}

/// Returns `true` when `alg` is on [`ALLOWED_HOST_KEYS`].
#[must_use]
pub fn is_allowed_host_key(alg: &str) -> bool {
    ALLOWED_HOST_KEYS.contains(&alg)
}

/// Returns `true` when `alg` is on [`ALLOWED_CIPHERS`].
#[must_use]
pub fn is_allowed_cipher(alg: &str) -> bool {
    ALLOWED_CIPHERS.contains(&alg)
}

/// Returns `true` when `alg` is on [`ALLOWED_MACS`].
#[must_use]
pub fn is_allowed_mac(alg: &str) -> bool {
    ALLOWED_MACS.contains(&alg)
}

/// Selects the first algorithm in `client_list` that appears in `allowlist`.
pub fn negotiate_first_match<'a>(
    client_list: &[alloc::string::String],
    allowlist: &[&'a str],
) -> Result<&'a str, SshError> {
    for offered in client_list {
        for &allowed in allowlist {
            if offered == allowed {
                return Ok(allowed);
            }
        }
    }
    Err(SshError::ForbiddenAlgorithm)
}

/// Constant-time equality comparison for fixed or variable byte slices.
#[must_use]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Validates an SSH username (`[A-Za-z0-9._-]{1,64}`, no leading `-`, no `..`).
pub fn validate_username(user: &str) -> Result<(), SshError> {
    if user.is_empty() || user.len() > SSH_MAX_USERNAME_LEN {
        return Err(SshError::AuthDenied);
    }
    if user.starts_with('-') || user.contains("..") {
        return Err(SshError::AuthDenied);
    }
    if !user
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(SshError::AuthDenied);
    }
    Ok(())
}

/// Enforces mandatory Ed25519 key-only authentication: rejects `password`,
/// `keyboard-interactive`, `none`, `hostbased`, and any unknown method.
pub fn validate_ed25519_auth_method(method: &str) -> Result<(), SshError> {
    match method {
        "publickey" => Ok(()),
        "password" => Err(SshError::PasswordAuthForbidden),
        "keyboard-interactive" => Err(SshError::KeyboardInteractiveForbidden),
        _ => Err(SshError::AuthDenied),
    }
}

/// Encodes a raw 32-byte Ed25519 public key into its RFC 8709 wire blob.
pub fn encode_ed25519_pubkey_wire(key: &[u8; ED25519_KEY_LEN]) -> Result<Vec<u8>, SshError> {
    if key.iter().all(|&b| b == 0) {
        return Err(SshError::InvalidPublicKey);
    }
    let mut w = WireWriter::new();
    w.write_string(b"ssh-ed25519")?;
    w.write_string(key)?;
    Ok(w.into_bytes())
}

/// Validates and extracts a 32-byte Ed25519 public key from an RFC 8709 wire
/// blob, rejecting weak algorithms, wrong lengths, trailing bytes, and
/// degenerate all-zero keys.
pub fn validate_ed25519_pubkey_blob(blob: &[u8]) -> Result<[u8; ED25519_KEY_LEN], SshError> {
    let mut r = WireReader::new(blob);
    let alg = r.read_utf8().map_err(|_| SshError::InvalidPublicKey)?;
    if alg != "ssh-ed25519" {
        return Err(SshError::WeakKeyAlgorithm);
    }
    let key_bytes = r.read_string().map_err(|_| SshError::InvalidPublicKey)?;
    r.finish().map_err(|_| SshError::InvalidPublicKey)?;
    if key_bytes.len() != ED25519_KEY_LEN {
        return Err(SshError::InvalidPublicKey);
    }
    if key_bytes.iter().all(|&b| b == 0) {
        return Err(SshError::InvalidPublicKey);
    }
    let mut out = [0u8; ED25519_KEY_LEN];
    out.copy_from_slice(key_bytes);
    Ok(out)
}

/// Validates and extracts a 64-byte Ed25519 signature from an RFC 8709 wire
/// blob, rejecting weak algorithms, wrong lengths, trailing bytes, and
/// degenerate all-zero signatures.
pub fn validate_ed25519_signature_blob(blob: &[u8]) -> Result<[u8; ED25519_SIG_LEN], SshError> {
    let mut r = WireReader::new(blob);
    let alg = r.read_utf8().map_err(|_| SshError::InvalidSignature)?;
    if alg != "ssh-ed25519" {
        return Err(SshError::WeakKeyAlgorithm);
    }
    let sig_bytes = r.read_string().map_err(|_| SshError::InvalidSignature)?;
    r.finish().map_err(|_| SshError::InvalidSignature)?;
    if sig_bytes.len() != ED25519_SIG_LEN {
        return Err(SshError::InvalidSignature);
    }
    if sig_bytes.iter().all(|&b| b == 0) {
        return Err(SshError::InvalidSignature);
    }
    let mut out = [0u8; ED25519_SIG_LEN];
    out.copy_from_slice(sig_bytes);
    Ok(out)
}

/// Pluggable Ed25519 signature verification trait (zero C dependencies).
pub trait Ed25519Verifier {
    /// Returns `true` iff `sig` is a valid Ed25519 signature over `msg` by `pubkey`.
    fn verify(
        &self,
        pubkey: &[u8; ED25519_KEY_LEN],
        msg: &[u8],
        sig: &[u8; ED25519_SIG_LEN],
    ) -> bool;
}

/// Deterministic mock verifier for offline protocol testing (NEVER used for
/// production cryptographic authentication).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MockEd25519Verifier {
    /// Expected signature byte pattern accepted by the mock test harness.
    pub accept: bool,
}

impl Ed25519Verifier for MockEd25519Verifier {
    fn verify(
        &self,
        pubkey: &[u8; ED25519_KEY_LEN],
        msg: &[u8],
        sig: &[u8; ED25519_SIG_LEN],
    ) -> bool {
        self.accept
            && !msg.is_empty()
            && pubkey.iter().any(|&b| b != 0)
            && sig.iter().any(|&b| b != 0)
    }
}
