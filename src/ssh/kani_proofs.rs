//! Zero-`kani::assume` formal verification proofs for `crate::ssh::policy`.

use crate::ssh::policy::{
    AllowedKeyKind, AuthDecision, AuthDenyReason, AuthMethod, AuthRateLimiter, CYRENE_SSH_PORT,
    Fido2Flags, KexAlgorithm, SshPolicy, validate_authorized_key_line,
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
#[kani::unwind(16)]
fn proof_authorized_keys_validator_panic_free() {
    let p = any_policy();
    let sample = match kani::any::<u8>() % 5 {
        0 => "ssh-ed25519 A",
        1 => "ssh-rsa A",
        2 => "command=x A",
        3 => "verify-req ",
        _ => "",
    };
    let res = validate_authorized_key_line(sample, &p);
    if let Ok(kind) = res {
        assert!(kind != AllowedKeyKind::Rejected);
    }
}
