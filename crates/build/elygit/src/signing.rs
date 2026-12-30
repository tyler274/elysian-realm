// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! DCO 1.1 `Signed-off-by` helpers and pure-Rust OpenSSH ED25519 commit
//! signing and verification via `ssh-key` (zero C / zero `gpg` binary).

use crate::CliError;
use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey, SshSig};

/// Git SSH signature namespace used by `git commit -S` with `gpg.format=ssh`.
pub const GIT_SSH_SIG_NAMESPACE: &str = "git";

/// Returns `true` if `message` contains a non-empty `Signed-off-by:` trailer line.
#[must_use]
pub fn has_dco_signoff(message: &str) -> bool {
    message.lines().any(|line| {
        line.strip_prefix("Signed-off-by:")
            .is_some_and(|rest| rest.trim().contains('<') && rest.trim().contains('>'))
    })
}

/// Appends `Signed-off-by: <name> <<email>>` to `message` unless that exact
/// trailer line is already present.
#[must_use]
pub fn append_dco_signoff(message: &str, name: &str, email: &str) -> String {
    let trailer = format!("Signed-off-by: {name} <{email}>");
    if message.lines().any(|l| l.trim_end() == trailer) {
        let mut out = message.to_owned();
        if !out.ends_with('\n') {
            out.push('\n');
        }
        return out;
    }
    let mut out = message.trim_end_matches('\n').to_owned();
    if !out.is_empty() {
        out.push_str("\n\n");
    }
    out.push_str(&trailer);
    out.push('\n');
    out
}

/// Signs raw unsigned Git commit bytes with an OpenSSH ED25519 private key in
/// the canonical `"git"` namespace using SHA-512, returning the PEM armor block.
pub fn sign_commit_ssh(unsigned_commit: &[u8], key: &PrivateKey) -> Result<String, CliError> {
    if !key.algorithm().is_ed25519() {
        return Err(CliError::Signing(
            "only ED25519 SSH signing keys are supported".into(),
        ));
    }
    let sig = key
        .sign(GIT_SSH_SIG_NAMESPACE, HashAlg::Sha512, unsigned_commit)
        .map_err(|e| CliError::Signing(e.to_string()))?;
    sig.to_pem(LineEnding::LF)
        .map_err(|e| CliError::Signing(e.to_string()))
}

/// Formats a PEM SSH signature as a Git `gpgsig` header block (with one leading
/// space on continuation lines, matching `git commit -S`).
#[must_use]
pub fn format_gpgsig_header(sig_pem: &str) -> String {
    let mut out = String::new();
    let trimmed = sig_pem.trim_end_matches('\n');
    for (idx, line) in trimmed.lines().enumerate() {
        if idx == 0 {
            out.push_str("gpgsig ");
        } else {
            out.push(' ');
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Inserts a formatted `gpgsig` header immediately before the blank line
/// separating commit headers from the commit message body.
pub fn embed_gpgsig(unsigned_commit: &[u8], sig_pem: &str) -> Result<Vec<u8>, CliError> {
    let sep = unsigned_commit
        .windows(2)
        .position(|w| w == b"\n\n")
        .ok_or_else(|| CliError::Format("commit object missing header/body separator".into()))?;
    let header_block = format_gpgsig_header(sig_pem);
    let mut out = Vec::with_capacity(unsigned_commit.len() + header_block.len());
    out.extend_from_slice(&unsigned_commit[..sep + 1]);
    out.extend_from_slice(header_block.as_bytes());
    out.extend_from_slice(&unsigned_commit[sep + 1..]);
    Ok(out)
}

/// Strips any `gpgsig` header from raw commit object bytes, returning the
/// extracted PEM block (if any) and the exact signed payload bytes.
#[must_use]
pub fn extract_gpgsig_and_payload(raw_commit: &[u8]) -> (Option<String>, Vec<u8>) {
    let mut out = Vec::with_capacity(raw_commit.len());
    let mut sig_lines: Vec<String> = Vec::new();
    let mut in_sig = false;
    let mut in_body = false;

    let mut start = 0usize;
    while start < raw_commit.len() {
        let mut end = start;
        while end < raw_commit.len() && raw_commit[end] != b'\n' {
            end += 1;
        }
        if end < raw_commit.len() {
            end += 1;
        }
        let line = &raw_commit[start..end];
        start = end;

        if in_body {
            out.extend_from_slice(line);
            continue;
        }
        if line == b"\n" {
            in_sig = false;
            in_body = true;
            out.extend_from_slice(line);
            continue;
        }
        if in_sig {
            if let Some(rest) = line.strip_prefix(b" ") {
                sig_lines.push(String::from_utf8_lossy(rest).into_owned());
                continue;
            }
            in_sig = false;
        }
        if let Some(rest) = line.strip_prefix(b"gpgsig ") {
            in_sig = true;
            sig_lines.push(String::from_utf8_lossy(rest).into_owned());
            continue;
        }
        out.extend_from_slice(line);
    }

    let sig = if sig_lines.is_empty() {
        None
    } else {
        Some(sig_lines.concat())
    };
    (sig, out)
}

/// Verifies an embedded ED25519 SSH signature in raw commit bytes against
/// `allowed_keys`, returning the matched SHA-256 key fingerprint.
pub fn verify_commit_ssh(
    raw_commit: &[u8],
    allowed_keys: &[PublicKey],
) -> Result<String, CliError> {
    let (Some(sig_pem), payload) = extract_gpgsig_and_payload(raw_commit) else {
        return Err(CliError::CheckFailed("commit has no gpgsig header".into()));
    };
    let sig = SshSig::from_pem(sig_pem.trim())
        .map_err(|e| CliError::CheckFailed(format!("invalid SSH signature PEM: {e}")))?;
    if sig.namespace() != GIT_SSH_SIG_NAMESPACE {
        return Err(CliError::CheckFailed(
            "SSH signature namespace is not 'git'".into(),
        ));
    }
    for key in allowed_keys {
        if !key.algorithm().is_ed25519() {
            continue;
        }
        if key.verify(GIT_SSH_SIG_NAMESPACE, &payload, &sig).is_ok() {
            return Ok(key.fingerprint(HashAlg::Sha256).to_string());
        }
    }
    Err(CliError::CheckFailed(
        "commit SSH signature verification failed".into(),
    ))
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use ssh_key::private::Ed25519Keypair;

    #[test]
    fn dco_signoff_is_idempotent_and_detected() {
        let m1 = append_dco_signoff("feat: add cli", "Alice", "alice@example.org");
        assert!(has_dco_signoff(&m1));
        assert_eq!(
            m1,
            "feat: add cli\n\nSigned-off-by: Alice <alice@example.org>\n"
        );
        let m2 = append_dco_signoff(&m1, "Alice", "alice@example.org");
        assert_eq!(m2, m1);
        assert!(!has_dco_signoff("feat: no trailer\n"));
    }

    #[test]
    fn ed25519_ssh_sign_embed_extract_and_verify_roundtrip() {
        let keypair = Ed25519Keypair::from_seed(&[42u8; 32]);
        let privkey = PrivateKey::from(keypair);
        let pubkey = privkey.public_key().clone();
        let other = PrivateKey::from(Ed25519Keypair::from_seed(&[7u8; 32]))
            .public_key()
            .clone();

        let unsigned = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
author Alice <alice@example.org> 1700000000 +0000\n\
committer Alice <alice@example.org> 1700000000 +0000\n\n\
init\n\nSigned-off-by: Alice <alice@example.org>\n";
        let sig_pem = sign_commit_ssh(unsigned, &privkey).expect("sign works");
        let signed = embed_gpgsig(unsigned, &sig_pem).expect("embed works");

        let (extracted, payload) = extract_gpgsig_and_payload(&signed);
        assert_eq!(payload, unsigned);
        assert!(extracted.is_some());

        let fp = verify_commit_ssh(&signed, &[pubkey]).expect("verify succeeds");
        assert!(fp.starts_with("SHA256:"));
        assert!(verify_commit_ssh(&signed, &[other]).is_err());

        let mut tampered = signed.clone();
        if let Some(pos) = tampered.windows(4).position(|w| w == b"init") {
            tampered[pos] = b'I';
        }
        assert!(verify_commit_ssh(&tampered, &[privkey.public_key().clone()]).is_err());
    }
}
