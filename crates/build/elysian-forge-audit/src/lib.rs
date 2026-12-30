//! Pure-safe `#![no_std]`, `#![forbid(unsafe_code)]` Purple-Team security
//! auditor for Milestone M29 IronTomb + `elygit` Shadow Dogfood (`DAB-1485`,
//! `M29.5`, `DAB-1213`).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod audit_gate;
pub mod git_audit;
pub mod irontomb_audit;
pub mod shadow_audit;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use audit_gate::{AtomicForgeAuditGate, ForgeGateSnapshot};
pub use git_audit::{
    MAX_DECOMPRESSED_BYTES, MAX_DELTA_DEPTH, MAX_PACK_OBJECTS, MAX_REPO_PATH_BYTES,
    check_commit_attestation, check_pack_delta_bounds, validate_repo_rel_path,
};
pub use irontomb_audit::{
    ALLOWED_FORGE_STATE_PREFIX, MAX_FTS5_OPERATORS, MAX_FTS5_QUERY_BYTES,
    check_forge_storage_mount, check_web_request_csrf, validate_fts5_query,
};
pub use shadow_audit::{
    EventOrigin, MAX_UNTRUSTED_TEXT_BYTES, WriteLayer, check_outbound_write_allowed,
    check_sync_echo_loop, validate_untrusted_text,
};

/// Fail-closed error variants emitted by `elysian-forge-audit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForgeAuditError {
    /// Packfile object count exceeded [`MAX_PACK_OBJECTS`] or was zero.
    PackLimitExceeded,
    /// Delta chain exceeded [`MAX_DELTA_DEPTH`].
    DeltaDepthExceeded,
    /// Decompressed object size or expansion ratio indicated a zip-bomb.
    ZipBombRejected,
    /// Repository-relative path failed traversal, control-byte, or `.git` checks.
    UnsafeGitPath,
    /// Missing, non-ED25519, or unverified SSH commit signature.
    SignatureInvalid,
    /// Missing DCO 1.1 `Signed-off-by:` trailer.
    DcoMissing,
    /// Outbound write-back attempted while `shadow_mode = true`.
    ShadowOutboundBlocked,
    /// Replayed or local-origin mirror event rejected to prevent echo loops.
    EchoLoopDetected,
    /// Mirrored `UntrustedText` failed length, NUL, or script-tag checks.
    UntrustedTextRejected,
    /// SQLite/FTS5 query failed parameterization, bounds, or operator checks.
    UnsafeFts5Query,
    /// Mutating web request lacked same-origin verification or CSRF token.
    CsrfRejected,
    /// Backing ZFS mount guard (`findmnt`) for `/agents/elysian/forge/` failed.
    ForgeMountMissing,
    /// Forge storage path escaped `/agents/elysian/forge/` or used traversal.
    UnsafeForgePath,
    /// Finding cannot be recorded after gate was sealed cutover-ready.
    GateAlreadySealed,
    /// Cutover cannot be sealed ready while blocking P0/P1 findings remain.
    CutoverBlocked,
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn elygit_pack_path_and_attestation_fail_closed() {
        assert!(check_pack_delta_bounds(10, 5, 2048, 4096).is_ok());
        assert_eq!(
            check_pack_delta_bounds(0, 0, 10, 10),
            Err(ForgeAuditError::PackLimitExceeded)
        );
        assert_eq!(
            check_pack_delta_bounds(MAX_PACK_OBJECTS + 1, 0, 10, 10),
            Err(ForgeAuditError::PackLimitExceeded)
        );
        assert_eq!(
            check_pack_delta_bounds(1, MAX_DELTA_DEPTH + 1, 10, 10),
            Err(ForgeAuditError::DeltaDepthExceeded)
        );
        assert_eq!(
            check_pack_delta_bounds(1, 0, 1024, 1024 * 101),
            Err(ForgeAuditError::ZipBombRejected)
        );
        assert_eq!(
            check_pack_delta_bounds(1, 0, 0, 1),
            Err(ForgeAuditError::ZipBombRejected)
        );

        assert!(validate_repo_rel_path("crates/build/elygit/src/lib.rs").is_ok());
        for bad in [
            "",
            "/etc/passwd",
            "src/../secret",
            "src/./lib.rs",
            ".git/config",
            ".GIT/hooks/pre-commit",
            "foo/.git~1/config",
            "src\\main.rs",
            "bad\0name",
            "dir/",
        ] {
            assert_eq!(
                validate_repo_rel_path(bad),
                Err(ForgeAuditError::UnsafeGitPath),
                "expected reject for {bad:?}"
            );
        }

        assert!(check_commit_attestation(true, true, true, true).is_ok());
        assert_eq!(
            check_commit_attestation(false, true, true, true),
            Err(ForgeAuditError::SignatureInvalid)
        );
        assert_eq!(
            check_commit_attestation(true, false, true, true),
            Err(ForgeAuditError::SignatureInvalid)
        );
        assert_eq!(
            check_commit_attestation(true, true, false, true),
            Err(ForgeAuditError::SignatureInvalid)
        );
        assert_eq!(
            check_commit_attestation(true, true, true, false),
            Err(ForgeAuditError::DcoMissing)
        );
    }

    #[test]
    fn shadow_isolation_echo_loop_and_untrusted_text() {
        assert_eq!(
            check_outbound_write_allowed(true, true, WriteLayer::Policy),
            Err(ForgeAuditError::ShadowOutboundBlocked)
        );
        assert_eq!(
            check_outbound_write_allowed(true, true, WriteLayer::Transport),
            Err(ForgeAuditError::ShadowOutboundBlocked)
        );
        assert!(check_outbound_write_allowed(true, false, WriteLayer::Transport).is_ok());
        assert!(check_outbound_write_allowed(false, true, WriteLayer::Transport).is_ok());

        assert_eq!(
            check_sync_echo_loop(EventOrigin::LocalShadowMirror, 10, 1),
            Err(ForgeAuditError::EchoLoopDetected)
        );
        assert_eq!(
            check_sync_echo_loop(EventOrigin::AuthoritativeUpstream, 5, 5),
            Err(ForgeAuditError::EchoLoopDetected)
        );
        assert!(check_sync_echo_loop(EventOrigin::AuthoritativeUpstream, 6, 5).is_ok());

        assert!(validate_untrusted_text("normal mirrored issue body").is_ok());
        assert_eq!(
            validate_untrusted_text("hello <ScRiPt>alert(1)</script>"),
            Err(ForgeAuditError::UntrustedTextRejected)
        );
        assert_eq!(
            validate_untrusted_text("nul\0byte"),
            Err(ForgeAuditError::UntrustedTextRejected)
        );
    }

    #[test]
    fn irontomb_fts5_csrf_mount_and_gate() {
        assert!(validate_fts5_query("verus AND kani", true).is_ok());
        assert_eq!(
            validate_fts5_query("verus", false),
            Err(ForgeAuditError::UnsafeFts5Query)
        );
        assert_eq!(
            validate_fts5_query("verus; DROP TABLE issues", true),
            Err(ForgeAuditError::UnsafeFts5Query)
        );
        assert_eq!(
            validate_fts5_query(
                "a AND b AND c AND d AND e AND f AND g AND h AND i AND j",
                true
            ),
            Err(ForgeAuditError::UnsafeFts5Query)
        );

        assert!(check_web_request_csrf(false, false, false).is_ok());
        assert_eq!(
            check_web_request_csrf(true, false, true),
            Err(ForgeAuditError::CsrfRejected)
        );
        assert_eq!(
            check_web_request_csrf(true, true, false),
            Err(ForgeAuditError::CsrfRejected)
        );
        assert!(check_web_request_csrf(true, true, true).is_ok());

        assert!(check_forge_storage_mount("/agents/elysian/forge/irontomb.db", true).is_ok());
        assert_eq!(
            check_forge_storage_mount("/agents/elysian/forge/irontomb.db", false),
            Err(ForgeAuditError::ForgeMountMissing)
        );
        assert_eq!(
            check_forge_storage_mount("/var/lib/forge/irontomb.db", true),
            Err(ForgeAuditError::UnsafeForgePath)
        );
        assert_eq!(
            check_forge_storage_mount("/agents/elysian/forge/../escape.db", true),
            Err(ForgeAuditError::UnsafeForgePath)
        );

        let gate = AtomicForgeAuditGate::new();
        assert_eq!(gate.record_blocking_finding(), Ok(1));
        assert_eq!(
            gate.seal_cutover_ready(),
            Err(ForgeAuditError::CutoverBlocked)
        );
        assert_eq!(
            gate.snapshot(),
            ForgeGateSnapshot {
                p0_p1_findings: 1,
                blocked: true,
                cutover_ready: false,
            }
        );
    }
}
