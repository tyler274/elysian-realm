//! Pure-Rust commit parsing (`gitoxide`) and ED25519 SSH signature verification
//! (`ssh-key`) for fail-closed pre-receive checks (`DAB-1014`).

use std::path::Path;
use std::process::Command;

use gix_hash::ObjectId;
use gix_object::CommitRef;
use ssh_key::{PublicKey, SshSig};

use crate::policy::{
    PreReceiveVerdict, evaluate_pre_receive_raw, has_dco_signoff, is_protected_ref,
    is_valid_ref_name,
};

/// All-zero SHA-1 object ID representing ref creation or deletion.
pub const ZERO_OID_SHA1: &str = "0000000000000000000000000000000000000000";

/// Git SSH signature namespace used by `git commit -S` with `gpg.format=ssh`.
pub const GIT_SSH_SIG_NAMESPACE: &str = "git";

/// Detailed result returned by the pre-receive verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreReceiveResult {
    /// Policy verdict code.
    pub verdict: PreReceiveVerdict,
    /// Optional commit OID associated with a rejection.
    pub commit_oid: Option<String>,
    /// Matched signer key fingerprint when signature verification succeeded.
    pub signer_fingerprint: Option<String>,
}

impl PreReceiveResult {
    fn accept(signer_fingerprint: Option<String>) -> Self {
        Self {
            verdict: PreReceiveVerdict::Accept,
            commit_oid: None,
            signer_fingerprint,
        }
    }

    fn reject(verdict: PreReceiveVerdict, commit_oid: Option<String>) -> Self {
        Self {
            verdict,
            commit_oid,
            signer_fingerprint: None,
        }
    }
}

/// Strips the `gpgsig` header from raw commit object bytes, returning the
/// detached signature PEM (if present) and the exact signed payload bytes.
#[must_use]
pub fn extract_gpgsig_and_payload(raw_commit: &[u8]) -> (Option<String>, Vec<u8>) {
    let mut out = Vec::with_capacity(raw_commit.len());
    let mut sig_lines: Vec<String> = Vec::new();
    let mut in_sig = false;
    let mut in_body = false;

    let mut start = 0usize;
    while start < raw_commit.len() {
        let end = raw_commit[start..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(raw_commit.len(), |pos| start + pos + 1);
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
            if let Some(stripped) = line.strip_prefix(b" ") {
                sig_lines.push(String::from_utf8_lossy(stripped).into_owned());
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

/// Verifies an embedded OpenSSH signature block against `allowed_keys`.
///
/// Returns `Some(sha256_fingerprint)` when a matching ED25519 key verifies the
/// signed commit payload in the `"git"` namespace.
#[must_use]
pub fn verify_ssh_signature_bytes(
    sig_pem: &str,
    signed_payload: &[u8],
    allowed_keys: &[PublicKey],
) -> Option<String> {
    let sig = SshSig::from_pem(sig_pem.trim()).ok()?;
    if sig.namespace() != GIT_SSH_SIG_NAMESPACE {
        return None;
    }
    for key in allowed_keys {
        if !key.algorithm().is_ed25519() {
            continue;
        }
        if key
            .verify(GIT_SSH_SIG_NAMESPACE, signed_payload, &sig)
            .is_ok()
        {
            return Some(key.fingerprint(ssh_key::HashAlg::Sha256).to_string());
        }
    }
    None
}

/// Verifies one raw Git commit object parsed via `gitoxide` (`gix-object`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn verify_commit_bytes(
    raw_commit: &[u8],
    allowed_keys: &[PublicKey],
    is_protected: bool,
    is_delete: bool,
    is_fast_forward: bool,
    actor_authorized: bool,
    ref_name: &str,
    commit_oid: Option<String>,
) -> PreReceiveResult {
    let ref_valid = is_valid_ref_name(ref_name);
    if !ref_valid || !actor_authorized || (is_protected && (is_delete || !is_fast_forward)) {
        let code = evaluate_pre_receive_raw(
            false,
            false,
            false,
            is_protected,
            is_delete,
            is_fast_forward,
            actor_authorized,
            ref_valid,
        );
        return PreReceiveResult::reject(PreReceiveVerdict::from_u8(code), commit_oid);
    }

    let Ok(parsed) = CommitRef::from_bytes(raw_commit) else {
        return PreReceiveResult::reject(PreReceiveVerdict::RejectBadSignature, commit_oid);
    };
    let message = String::from_utf8_lossy(parsed.message.as_ref());
    let has_dco = has_dco_signoff(&message);

    let (sig_opt, signed_payload) = extract_gpgsig_and_payload(raw_commit);
    let sig_present = sig_opt.is_some();
    let signer_fp = sig_opt
        .as_deref()
        .and_then(|pem| verify_ssh_signature_bytes(pem, &signed_payload, allowed_keys));
    let sig_verified = signer_fp.is_some();

    let code = evaluate_pre_receive_raw(
        sig_present,
        sig_verified,
        has_dco,
        is_protected,
        is_delete,
        is_fast_forward,
        actor_authorized,
        ref_valid,
    );
    let verdict = PreReceiveVerdict::from_u8(code);
    if verdict.is_accepted() {
        PreReceiveResult::accept(signer_fp)
    } else {
        PreReceiveResult::reject(verdict, commit_oid)
    }
}

/// Returns `true` when `oid` is all zeroes (ref creation or deletion sentinel).
#[must_use]
pub fn is_zero_oid(oid: &str) -> bool {
    !oid.is_empty() && oid.bytes().all(|b| b == b'0')
}

/// Validates a hex-encoded Git object ID (SHA-1 or SHA-256) using `gitoxide`.
#[must_use]
pub fn parse_object_id(oid: &str) -> Option<ObjectId> {
    ObjectId::from_hex(oid.as_bytes()).ok()
}

/// Verifies every commit introduced by pushing `old_oid -> new_oid` on
/// `ref_name` inside `repo_dir`.
#[must_use]
pub fn verify_push_range_in_repo(
    repo_dir: &Path,
    old_oid: &str,
    new_oid: &str,
    ref_name: &str,
    allowed_keys: &[PublicKey],
    actor_authorized: bool,
) -> PreReceiveResult {
    let ref_valid = is_valid_ref_name(ref_name);
    let is_protected = is_protected_ref(ref_name);
    let is_delete = is_zero_oid(new_oid);
    let is_create = is_zero_oid(old_oid);

    if !ref_valid || parse_object_id(old_oid).is_none() || parse_object_id(new_oid).is_none() {
        return PreReceiveResult::reject(PreReceiveVerdict::RejectBadRefName, None);
    }
    if !actor_authorized {
        return PreReceiveResult::reject(PreReceiveVerdict::RejectUntrustedActor, None);
    }
    if is_delete {
        let code = evaluate_pre_receive_raw(
            true,
            true,
            true,
            is_protected,
            true,
            false,
            actor_authorized,
            ref_valid,
        );
        let verdict = PreReceiveVerdict::from_u8(code);
        return if verdict.is_accepted() {
            PreReceiveResult::accept(None)
        } else {
            PreReceiveResult::reject(verdict, None)
        };
    }

    let is_fast_forward = if is_create {
        true
    } else {
        Command::new("git")
            .arg("-C")
            .arg(repo_dir)
            .args(["merge-base", "--is-ancestor", old_oid, new_oid])
            .status()
            .is_ok_and(|s| s.success())
    };

    if is_protected && !is_fast_forward {
        return PreReceiveResult::reject(
            PreReceiveVerdict::RejectNonFastForwardProtected,
            Some(new_oid.to_owned()),
        );
    }

    let range = if is_create {
        new_oid.to_owned()
    } else {
        format!("{old_oid}..{new_oid}")
    };
    let Ok(output) = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(["rev-list", &range])
        .output()
    else {
        return PreReceiveResult::reject(PreReceiveVerdict::RejectEmptyRange, None);
    };
    if !output.status.success() {
        return PreReceiveResult::reject(PreReceiveVerdict::RejectEmptyRange, None);
    }
    let commits: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if commits.is_empty() {
        return PreReceiveResult::reject(PreReceiveVerdict::RejectEmptyRange, None);
    }

    let mut last_fp = None;
    for oid in commits {
        let Ok(cat) = Command::new("git")
            .arg("-C")
            .arg(repo_dir)
            .args(["cat-file", "commit", &oid])
            .output()
        else {
            return PreReceiveResult::reject(PreReceiveVerdict::RejectBadSignature, Some(oid));
        };
        if !cat.status.success() {
            return PreReceiveResult::reject(PreReceiveVerdict::RejectBadSignature, Some(oid));
        }
        let res = verify_commit_bytes(
            &cat.stdout,
            allowed_keys,
            is_protected,
            false,
            is_fast_forward,
            actor_authorized,
            ref_name,
            Some(oid),
        );
        if !res.verdict.is_accepted() {
            return res;
        }
        last_fp = res.signer_fingerprint;
    }

    PreReceiveResult::accept(last_fp)
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn extract_gpgsig_preserves_signed_payload() {
        let raw = b"tree 0123456789abcdef0123456789abcdef01234567\n\
author Alice <a@example.org> 0 +0000\n\
committer Alice <a@example.org> 0 +0000\n\
gpgsig -----BEGIN SSH SIGNATURE-----\n\
 AAAA\n\
 -----END SSH SIGNATURE-----\n\
\n\
feat: test\n\nSigned-off-by: Alice <a@example.org>\n";
        let (sig, payload) = extract_gpgsig_and_payload(raw);
        let sig_str = sig.expect("signature should be extracted");
        assert!(sig_str.contains("BEGIN SSH SIGNATURE"));
        assert!(!String::from_utf8_lossy(&payload).contains("gpgsig"));
        assert!(String::from_utf8_lossy(&payload).contains("Signed-off-by: Alice"));
    }

    #[test]
    fn unsigned_commit_rejected_fail_closed() {
        let raw = b"tree 0123456789abcdef0123456789abcdef01234567\n\
author Alice <a@example.org> 0 +0000\n\
committer Alice <a@example.org> 0 +0000\n\
\n\
feat: test\n\nSigned-off-by: Alice <a@example.org>\n";
        let res = verify_commit_bytes(raw, &[], true, false, true, true, "refs/heads/main", None);
        assert_eq!(res.verdict, PreReceiveVerdict::RejectUnsigned);
    }

    #[test]
    fn zero_oid_sentinel_check() {
        assert!(is_zero_oid(ZERO_OID_SHA1));
        assert!(!is_zero_oid("0123456789abcdef0123456789abcdef01234567"));
        assert!(!is_zero_oid(""));
    }
}
