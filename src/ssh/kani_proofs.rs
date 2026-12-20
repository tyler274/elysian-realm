//! Zero-`kani::assume` formal verification proofs for `crate::ssh::policy`.

use crate::ssh::policy::{
    AllowedKeyKind, AuthDecision, AuthDenyReason, AuthMethod, AuthRateLimiter, CYRENE_SSH_PORT,
    Fido2Flags, KexAlgorithm, RemoteInstallSshProfile, SshPolicy, classify_key_type,
    is_safe_sftp_virtual_path_bytes, is_safe_ssh_host_bytes, is_safe_ssh_user_bytes,
    validate_authorized_key_line_bytes,
};

fn any_key_kind() -> AllowedKeyKind {
    match kani::any::<u8>() % 3 {
        0 => AllowedKeyKind::Ed25519,
        1 => AllowedKeyKind::SkEd25519,
        _ => AllowedKeyKind::Rejected,
    }
}

fn any_auth_method() -> AuthMethod {
    match kani::any::<u8>() % 6 {
        0 => AuthMethod::None,
        1 => AuthMethod::PublicKey {
            kind: any_key_kind(),
            fido2: Fido2Flags::from_wire_byte(kani::any::<u8>()),
        },
        2 => AuthMethod::Password,
        3 => AuthMethod::KeyboardInteractive,
        4 => AuthMethod::HostBased,
        _ => AuthMethod::GssapiWithMic,
    }
}

fn any_kex() -> KexAlgorithm {
    match kani::any::<u8>() % 3 {
        0 => KexAlgorithm::MlKem768X25519Sha256,
        1 => KexAlgorithm::Curve25519Sha256,
        _ => KexAlgorithm::LegacyOrUnknown,
    }
}

fn any_policy() -> SshPolicy {
    SshPolicy {
        port: kani::any::<u16>(),
        allow_password_auth: kani::any::<bool>(),
        allow_keyboard_interactive: kani::any::<bool>(),
        allow_hostbased_auth: kani::any::<bool>(),
        allow_gssapi_auth: kani::any::<bool>(),
        require_fido2_up: kani::any::<bool>(),
        require_fido2_uv: kani::any::<bool>(),
        require_pq_kex: kani::any::<bool>(),
        allow_authorized_key_commands: kani::any::<bool>(),
        max_auth_failures: kani::any::<u8>(),
        lockout_secs: kani::any::<u64>(),
    }
}

#[kani::proof]
fn proof_ssh_default_policy_fail_closed() {
    let p = SshPolicy::default();
    assert_eq!(p.port, CYRENE_SSH_PORT);
    assert!(!p.allow_password_auth);
    assert!(!p.allow_keyboard_interactive);
    assert!(!p.allow_hostbased_auth);
    assert!(!p.allow_gssapi_auth);
    assert!(p.require_fido2_up);
    assert!(p.require_fido2_uv);
    assert!(p.require_pq_kex);
    assert!(!p.allow_authorized_key_commands);
    assert!(p.validate().is_ok());
}

#[kani::proof]
fn proof_password_and_fido2_up_uv_enforcement() {
    let p = any_policy();
    let method = any_auth_method();
    let rl = AuthRateLimiter {
        failures: kani::any::<u8>(),
        max_failures: kani::any::<u8>(),
        lockout_secs: kani::any::<u64>(),
        locked_until_secs: if kani::any::<bool>() {
            Some(kani::any::<u64>())
        } else {
            None
        },
    };
    let now = kani::any::<u64>();
    let decision = p.evaluate_auth(method, &rl, now);

    if rl.is_locked(now) {
        assert_eq!(decision, AuthDecision::Deny(AuthDenyReason::RateLimited));
        return;
    }
    if decision == AuthDecision::Allow {
        match method {
            AuthMethod::None => panic!("AuthMethod::None must never be allowed"),
            AuthMethod::Password => {
                assert!(p.allow_password_auth);
            }
            AuthMethod::KeyboardInteractive => {
                assert!(p.allow_keyboard_interactive);
            }
            AuthMethod::HostBased => {
                assert!(p.allow_hostbased_auth);
            }
            AuthMethod::GssapiWithMic => {
                assert!(p.allow_gssapi_auth);
            }
            AuthMethod::PublicKey { kind, fido2 } => match kind {
                AllowedKeyKind::Ed25519 => {}
                AllowedKeyKind::SkEd25519 => {
                    assert!(!p.require_fido2_up || fido2.user_presence);
                    assert!(!p.require_fido2_uv || fido2.user_verification);
                }
                AllowedKeyKind::Rejected => panic!("Rejected key kind must never be allowed"),
            },
        }
    }
}

#[kani::proof]
fn proof_pq_kex_rejects_legacy_and_classical() {
    let p = any_policy();
    let kex = any_kex();
    let res = p.check_kex(kex);
    if kex.is_legacy() {
        assert!(res.is_err());
    }
    if p.require_pq_kex && !kex.is_pq() {
        assert!(res.is_err());
    }
    if res.is_ok() {
        assert!(!kex.is_legacy());
        assert!(!p.require_pq_kex || kex.is_pq());
    }
}

#[kani::proof]
fn proof_rate_limiter_monotonic_and_overflow_free() {
    let max_failures = kani::any::<u8>();
    let lockout_secs = kani::any::<u64>();
    let t1 = kani::any::<u64>();
    let t2 = kani::any::<u64>();

    let mut rl = AuthRateLimiter::new(max_failures, lockout_secs);
    rl.record_failure(t1);
    let until_1 = rl.locked_until_secs;
    assert_eq!(rl.failures, 1);

    rl.record_failure(t2);
    let until_2 = rl.locked_until_secs;
    if let Some(u1) = until_1 {
        assert!(until_2.is_some());
        assert!(until_2.unwrap() >= u1);
    }

    if rl.is_locked(t2) {
        assert_eq!(rl.record_success(t2), Err(AuthDenyReason::RateLimited));
        assert!(rl.is_locked(t2));
    }
}

#[kani::proof]
#[kani::unwind(12)]
fn proof_authorized_keys_validator_panic_free() {
    let p = any_policy();
    // Arbitrary symbolic bytes (0x00..=0xff) cover all control chars, whitespace,
    // comments, delimiters, non-ASCII, and multi-token inputs without kani::assume.
    let raw: [u8; 10] = kani::any();
    let len = (kani::any::<u8>() as usize) % (raw.len() + 1);
    if let Ok(kind) = validate_authorized_key_line_bytes(&raw[..len], &p) {
        assert!(kind != AllowedKeyKind::Rejected);
    }
}

#[kani::proof]
#[kani::unwind(34)]
fn proof_classify_key_type_symbolic() {
    let raw: [u8; 32] = kani::any();
    let len = (kani::any::<u8>() as usize) % (raw.len() + 1);
    let kind = classify_key_type(&raw[..len]);
    match kind {
        AllowedKeyKind::Ed25519 => {
            assert!(len == 11);
        }
        AllowedKeyKind::SkEd25519 => {
            assert!(len == 26);
        }
        AllowedKeyKind::Rejected => {}
    }
}

#[kani::proof]
#[kani::unwind(14)]
fn proof_sftp_virtual_path_rejects_traversal() {
    let raw: [u8; 12] = kani::any();
    let len = (kani::any::<u8>() as usize) % (raw.len() + 1);
    let b = &raw[..len];
    if is_safe_sftp_virtual_path_bytes(b) {
        let mut j = 0usize;
        while j < b.len() {
            assert!(b[j] >= 0x20 && b[j] != 0x7f && b[j] != b'\\');
            j += 1;
        }
        // No standalone ".." segment may survive validation.
        let mut k = 0usize;
        let mut start = 0usize;
        while k < b.len() {
            if b[k] == b'/' {
                let seg = &b[start..k];
                assert!(!(seg.len() == 2 && seg[0] == b'.' && seg[1] == b'.'));
                start = k + 1;
            }
            k += 1;
        }
        let tail = &b[start..];
        assert!(!(tail.len() == 2 && tail[0] == b'.' && tail[1] == b'.'));
    }
}

#[kani::proof]
#[kani::unwind(14)]
fn proof_remote_install_profile_fail_closed() {
    let def = RemoteInstallSshProfile::default();
    assert_eq!(def.port, CYRENE_SSH_PORT);
    assert!(def.require_pq_kex);
    assert!(def.strict_host_key_checking);
    assert!(def.batch_mode);
    assert!(!def.allow_password_fallback);
    assert!(!def.enable_agent_forwarding);
    assert!(def.validate().is_ok());

    let p = RemoteInstallSshProfile {
        port: kani::any::<u16>(),
        require_pq_kex: kani::any::<bool>(),
        strict_host_key_checking: kani::any::<bool>(),
        batch_mode: kani::any::<bool>(),
        allow_password_fallback: kani::any::<bool>(),
        enable_agent_forwarding: kani::any::<bool>(),
    };
    if p.validate().is_ok() {
        assert!(p.port > 0);
        assert!(!p.allow_password_fallback);
        assert!(p.strict_host_key_checking);
        assert!(!p.enable_agent_forwarding);
    }

    let raw_user: [u8; 12] = kani::any();
    let ulen = (kani::any::<u8>() as usize) % (raw_user.len() + 1);
    let user = &raw_user[..ulen];
    if is_safe_ssh_user_bytes(user) {
        assert!(!user.is_empty());
        assert!(user[0] != b'-');
    }

    let raw_host: [u8; 12] = kani::any();
    let hlen = (kani::any::<u8>() as usize) % (raw_host.len() + 1);
    let host = &raw_host[..hlen];
    if is_safe_ssh_host_bytes(host) {
        assert!(!host.is_empty());
        assert!(host[0] != b'-');
    }
}
