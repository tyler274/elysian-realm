//! Hardened pure-Rust SSH configuration and key validation built on `russh` + `ssh-key`.
//!
//! Architecture:
//! - [`policy`]: pure-safe, zero-I/O, zero-dependency policy and rate-limit state
//!   machine (verified under Miri Tree Borrows and zero-`kani::assume` Kani).
//! - [`kani_proofs`]: formal verification harnesses for [`policy`].
//! - [`build_russh_server_config`]: constructs a hardened `russh::server::Config`
//!   enforcing post-quantum KEX (`mlkem768x25519-sha256`), AEAD ciphers, EtM MACs,
//!   zero compression, and key-only Ed25519/FIDO2 auth.
//! - [`parse_and_validate_authorized_keys`]: combines [`policy::validate_authorized_key_line`]
//!   with full OpenSSH parsing via `ssh_key::AuthorizedKeys`.

#[cfg(kani)]
pub mod kani_proofs;
pub mod policy;

use crate::ssh::policy::{
    AllowedKeyKind, AuthorizedKeyLineError, CYRENE_SSH_PORT, PolicyError, SshPolicy,
    validate_authorized_key_line,
};
use russh::keys::Algorithm as RusshAlgorithm;
use russh::{MethodKind, MethodSet, Preferred, SshId, cipher, compression, kex, mac};
use ssh_key::{Algorithm as SshKeyAlgorithm, AuthorizedKeys, PublicKey};
use std::borrow::Cow;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

/// Server banner advertised by the hardened Elysian-Realm SSH service.
pub const SERVER_ID: &str = "SSH-2.0-ElysianRealm";

/// Construct a dual-stack bind address for Cyrene (default port `42069`).
pub fn bind_addr_for_policy(policy: &SshPolicy) -> Result<SocketAddr, PolicyError> {
    policy.validate()?;
    Ok(SocketAddr::new(
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        policy.port,
    ))
}

/// Default Cyrene SSH bind address (`[::]:42069`).
pub fn default_cyrene_bind_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), CYRENE_SSH_PORT)
}

/// Build a hardened [`russh::server::Config`] derived strictly from [`SshPolicy`].
///
/// Fails closed if `policy.validate()` rejects the configuration.
pub fn build_russh_server_config(policy: &SshPolicy) -> Result<russh::server::Config, PolicyError> {
    policy.validate()?;

    let mut method_list = vec![MethodKind::PublicKey];
    if policy.allow_password_auth {
        method_list.push(MethodKind::Password);
    }
    if policy.allow_keyboard_interactive {
        method_list.push(MethodKind::KeyboardInteractive);
    }
    if policy.allow_hostbased_auth {
        method_list.push(MethodKind::HostBased);
    }
    if policy.allow_gssapi_auth {
        method_list.push(MethodKind::GssapiWithMic);
    }
    let methods = MethodSet::from(method_list.as_slice());

    let preferred_kex = if policy.require_pq_kex {
        Cow::Owned(vec![kex::MLKEM768X25519_SHA256])
    } else {
        Cow::Owned(vec![kex::MLKEM768X25519_SHA256, kex::CURVE25519])
    };

    let preferred = Preferred {
        kex: preferred_kex,
        key: Cow::Owned(vec![RusshAlgorithm::Ed25519, RusshAlgorithm::SkEd25519]),
        host_key_certificates: Cow::Borrowed(&[]),
        cipher: Cow::Owned(vec![cipher::CHACHA20_POLY1305, cipher::AES_256_GCM]),
        mac: Cow::Owned(vec![mac::HMAC_SHA256_ETM, mac::HMAC_SHA512_ETM]),
        compression: Cow::Owned(vec![compression::NONE]),
    };

    Ok(russh::server::Config {
        server_id: SshId::Standard(Cow::Borrowed(SERVER_ID)),
        methods,
        auth_rejection_time: Duration::from_millis(500),
        auth_rejection_time_initial: Some(Duration::from_millis(250)),
        max_auth_attempts: usize::from(policy.max_auth_failures),
        inactivity_timeout: Some(Duration::from_secs(600)),
        keepalive_interval: Some(Duration::from_secs(60)),
        keepalive_max: 3,
        preferred,
        ..russh::server::Config::default()
    })
}

/// Classify a parsed `ssh_key::PublicKey` under the strict key-only policy.
pub fn classify_ssh_public_key(key: &PublicKey) -> AllowedKeyKind {
    match key.algorithm() {
        SshKeyAlgorithm::Ed25519 => AllowedKeyKind::Ed25519,
        SshKeyAlgorithm::SkEd25519 => AllowedKeyKind::SkEd25519,
        _ => AllowedKeyKind::Rejected,
    }
}

/// Validate and parse an OpenSSH `authorized_keys` file fail-closed.
///
/// Every non-empty, non-comment line must pass both the pure-safe policy check
/// ([`validate_authorized_key_line`]) and full `ssh_key::AuthorizedKeys` decoding.
pub fn parse_and_validate_authorized_keys(
    contents: &str,
    policy: &SshPolicy,
) -> Result<Vec<PublicKey>, String> {
    policy.validate().map_err(|e| e.as_str().to_string())?;

    let mut checked_kinds = Vec::new();
    for (idx, raw_line) in contents.lines().enumerate() {
        match validate_authorized_key_line(raw_line, policy) {
            Ok(kind) => checked_kinds.push((idx + 1, kind)),
            Err(AuthorizedKeyLineError::EmptyOrComment) => continue,
            Err(err) => {
                return Err(format!(
                    "authorized_keys line {} rejected by policy: {err:?}",
                    idx + 1
                ));
            }
        }
    }

    let mut keys = Vec::with_capacity(checked_kinds.len());
    for (idx, entry_res) in AuthorizedKeys::new(contents).enumerate() {
        let entry = entry_res.map_err(|e| format!("authorized_keys parse error: {e}"))?;
        let pubkey = entry.public_key().clone();
        let kind = classify_ssh_public_key(&pubkey);
        if kind == AllowedKeyKind::Rejected {
            return Err(format!(
                "authorized_keys entry {} uses unsupported key algorithm {}",
                idx + 1,
                pubkey.algorithm()
            ));
        }
        keys.push(pubkey);
    }

    if keys.len() != checked_kinds.len() {
        return Err(format!(
            "authorized_keys count mismatch between policy scan ({}) and ssh-key parser ({})",
            checked_kinds.len(),
            keys.len()
        ));
    }

    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_config_enforces_pq_kex_and_key_only_auth() {
        let policy = SshPolicy::default();
        assert_eq!(default_cyrene_bind_addr().port(), 42069);
        assert_eq!(bind_addr_for_policy(&policy).unwrap().port(), 42069);

        let cfg = build_russh_server_config(&policy).unwrap();
        assert_eq!(cfg.max_auth_attempts, 5);
        assert!(cfg.methods.contains(&MethodKind::PublicKey));
        assert!(!cfg.methods.contains(&MethodKind::Password));
        assert!(!cfg.methods.contains(&MethodKind::KeyboardInteractive));
        assert!(!cfg.methods.contains(&MethodKind::HostBased));
        assert!(!cfg.methods.contains(&MethodKind::GssapiWithMic));
        assert_eq!(cfg.preferred.kex.as_ref(), &[kex::MLKEM768X25519_SHA256]);
        assert_eq!(cfg.preferred.compression.as_ref(), &[compression::NONE]);
        assert_eq!(
            cfg.preferred.key.as_ref(),
            &[RusshAlgorithm::Ed25519, RusshAlgorithm::SkEd25519]
        );
        assert_eq!(
            cfg.preferred.cipher.as_ref(),
            &[cipher::CHACHA20_POLY1305, cipher::AES_256_GCM]
        );
        assert_eq!(
            cfg.preferred.mac.as_ref(),
            &[mac::HMAC_SHA256_ETM, mac::HMAC_SHA512_ETM]
        );

        let bad = SshPolicy {
            port: 0,
            ..SshPolicy::default()
        };
        assert_eq!(bind_addr_for_policy(&bad), Err(PolicyError::ZeroPort));
        assert!(build_russh_server_config(&bad).is_err());
    }

    #[test]
    fn server_config_allows_curve25519_only_when_pq_not_required() {
        let policy = SshPolicy {
            require_pq_kex: false,
            ..SshPolicy::default()
        };
        let cfg = build_russh_server_config(&policy).unwrap();
        assert_eq!(
            cfg.preferred.kex.as_ref(),
            &[kex::MLKEM768X25519_SHA256, kex::CURVE25519]
        );
    }

    #[test]
    fn authorized_keys_rejects_disallowed_options_and_accepts_valid_ed25519() {
        let policy = SshPolicy::default();
        // Generate a real Ed25519 public key strictly from deterministic test bytes.
        let pk_bytes = [7u8; 32];
        let ed_pk = ssh_key::public::Ed25519PublicKey(pk_bytes);
        let pubkey = PublicKey::new(ssh_key::public::KeyData::Ed25519(ed_pk), "test@cyrene");
        let line = pubkey.to_openssh().unwrap();

        let parsed = parse_and_validate_authorized_keys(&format!("# header\n\n{line}\n"), &policy)
            .expect("valid ed25519 key should pass");
        assert_eq!(parsed.len(), 1);
        assert_eq!(classify_ssh_public_key(&parsed[0]), AllowedKeyKind::Ed25519);

        let with_cmd = format!("command=\"/bin/sh\" {line}");
        assert!(parse_and_validate_authorized_keys(&with_cmd, &policy).is_err());
    }
}
