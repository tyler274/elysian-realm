//! Least-privilege action-scoped elevation broker (`DAB-526`).
//!
//! Guarantees:
//! - Zero ambient root: `caller_uid == 0` or `ambient_root_requested == true`
//!   is unconditionally denied.
//! - Every minted [`ElevationToken`] is bound to a single [`ElevationScope`],
//!   caller UID, exact target bytes (bounded inline buffer, no hash collision
//!   risk), and a bounded TTL (`1..=MAX_ELEVATION_TTL_SECS`).
//! - Explicit HITL arming latch: each `arm_hitl()` call authorizes at most one
//!   concurrent `mint_token()` via atomic `compare_exchange`.
//! - Single-use nonce consumption: each token nonce is stored in a bounded
//!   fixed-size atomic slot table (`MAX_NONCE_SLOTS`) and burned atomically on
//!   first `consume_token()` via `compare_exchange(nonce, 0, AcqRel, Acquire)`.
//! - Absorbing kill-switch revocation: once `revoke_all()` is called, no token
//!   can be minted or consumed again.

#[cfg(not(all(loom, test)))]
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(all(loom, test))]
use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::policy::{validate_identifier, validate_mount_path};

/// Root UID unconditionally rejected by the elevation broker (zero ambient root).
pub const AMBIENT_ROOT_UID: u32 = 0;

/// Minimum allowed elevation token lifetime (seconds).
pub const MIN_ELEVATION_TTL_SECS: u64 = 1;

/// Maximum allowed elevation token lifetime (seconds).
pub const MAX_ELEVATION_TTL_SECS: u64 = 300;

/// Bounded number of concurrent active unconsumed elevation nonces.
pub const MAX_NONCE_SLOTS: usize = 16;

/// Maximum target string length bound inline inside an [`ElevationToken`].
pub const MAX_SCOPE_TARGET_LEN: usize = 128;

/// Narrow, action-scoped privilege capabilities (no wildcard or ambient root variant).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElevationScope {
    /// Partition a verified scratch disk during LiveUSB installation.
    InstallPartitionDisk,
    /// Create a new encrypted OpenZFS pool on a validated scratch target.
    InstallCreateZfsPool,
    /// Enroll Secure Boot keys (`PK`/`KEK`/`db`) for signed UKI boot.
    InstallEnrollSecureBoot,
    /// Configure an HTTPS-only package/image mirror.
    InstallConfigureMirror,
    /// Import a pool strictly read-only for forensic recovery.
    RecoveryReadOnlyImport,
    /// Execute a double-confirmed mutating recovery repair step.
    RecoveryRepairAction,
    /// Load key material into an encrypted recovery pool.
    RecoveryUnlockPool,
}

impl ElevationScope {
    /// Returns `true` if this scope mutates disk, pool, mirror, or firmware state.
    #[must_use]
    pub const fn is_mutating(self) -> bool {
        !matches!(self, Self::RecoveryReadOnlyImport)
    }

    /// Returns `true` if explicit human-in-the-loop confirmation is mandatory.
    #[must_use]
    pub const fn requires_hitl(self) -> bool {
        // Fail closed: every scoped elevation minted by the broker requires HITL.
        true
    }

    /// Stable machine-readable scope label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InstallPartitionDisk => "install.partition-disk",
            Self::InstallCreateZfsPool => "install.create-zfs-pool",
            Self::InstallEnrollSecureBoot => "install.enroll-secure-boot",
            Self::InstallConfigureMirror => "install.configure-mirror",
            Self::RecoveryReadOnlyImport => "recovery.readonly-import",
            Self::RecoveryRepairAction => "recovery.repair-action",
            Self::RecoveryUnlockPool => "recovery.unlock-pool",
        }
    }
}

/// Fail-closed errors returned by [`ElevationBroker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElevationError {
    /// Ambient root (`caller_uid == 0` or `ambient_root_requested == true`) is forbidden.
    AmbientRootForbidden,
    /// Explicit HITL confirmation flag or latch was not armed.
    HitlNotConfirmed,
    /// Requested TTL was zero, exceeded `MAX_ELEVATION_TTL_SECS`, or overflowed timestamp math.
    InvalidTtl,
    /// Target identifier or path failed strict sanitization or exceeded `MAX_SCOPE_TARGET_LEN`.
    InvalidTarget,
    /// Consuming caller UID did not match the UID bound in the token.
    CallerMismatch,
    /// Requested action scope did not match the scope bound in the token.
    ScopeMismatch,
    /// Requested target bytes did not match the target bound in the token.
    TargetMismatch,
    /// Token has expired or the clock moved backwards before `issued_at_secs`.
    TokenExpired,
    /// Monotonic nonce generator reached `u64::MAX` (fail-closed exhaustion).
    NonceExhausted,
    /// Nonce is zero, unknown, or has already been consumed (replay blocked).
    NonceReplay,
    /// Bounded active nonce slot table is full.
    TableFull,
    /// Broker revocation kill-switch has been tripped.
    Revoked,
}

/// Operator/caller request to mint a single-use scoped [`ElevationToken`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElevationRequest<'a> {
    /// Non-zero caller UID requesting scoped elevation.
    pub caller_uid: u32,
    /// Must always be `false`; requesting ambient root fails closed.
    pub ambient_root_requested: bool,
    /// Exact action scope authorized by this token.
    pub scope: ElevationScope,
    /// Exact pool, dataset, device, or mount target bound to this token.
    pub target: &'a str,
    /// Token lifetime in seconds (`1..=MAX_ELEVATION_TTL_SECS`).
    pub ttl_secs: u64,
    /// Monotonic issue timestamp in seconds.
    pub issued_at_secs: u64,
    /// Caller-asserted HITL confirmation (broker also requires its atomic HITL latch).
    pub hitl_confirmed: bool,
}

/// Single-use, action-scoped, bounded-TTL elevation token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElevationToken {
    /// Strictly positive monotonic nonce consumed exactly once.
    pub nonce: u64,
    /// Non-zero caller UID bound to this token.
    pub caller_uid: u32,
    /// Exact authorized scope.
    pub scope: ElevationScope,
    target_buf: [u8; MAX_SCOPE_TARGET_LEN],
    target_len: usize,
    /// Monotonic issuance timestamp (seconds).
    pub issued_at_secs: u64,
    /// Exclusive expiration timestamp (seconds).
    pub expires_at_secs: u64,
}

impl ElevationToken {
    /// Returns the exact target bytes bound to this token.
    #[must_use]
    pub fn target_bytes(&self) -> &[u8] {
        let len = if self.target_len <= MAX_SCOPE_TARGET_LEN {
            self.target_len
        } else {
            0
        };
        &self.target_buf[..len]
    }

    /// Returns `true` iff `target` matches the bound target bytes exactly.
    #[must_use]
    pub fn target_matches(&self, target: &str) -> bool {
        let expected = self.target_bytes();
        let actual = target.as_bytes();
        if expected.is_empty() || expected.len() != actual.len() {
            return false;
        }
        let mut diff = 0u8;
        let mut i = 0usize;
        while i < expected.len() {
            diff |= expected[i] ^ actual[i];
            i += 1;
        }
        diff == 0
    }

    /// Returns `true` if `now_secs` is outside `[issued_at_secs, expires_at_secs)`.
    ///
    /// Clock regressions (`now_secs < issued_at_secs`) and inverted ranges fail closed.
    #[must_use]
    pub const fn is_expired(&self, now_secs: u64) -> bool {
        if self.expires_at_secs <= self.issued_at_secs {
            return true;
        }
        now_secs < self.issued_at_secs || now_secs >= self.expires_at_secs
    }
}

/// Validates a target bound to an elevation token (reusing policy validators).
pub fn validate_target(target: &str) -> Result<(), ElevationError> {
    if target.is_empty() || target.len() > MAX_SCOPE_TARGET_LEN {
        return Err(ElevationError::InvalidTarget);
    }
    let res = if target.starts_with('/') {
        validate_mount_path(target)
    } else {
        validate_identifier(target)
    };
    res.map_err(|_| ElevationError::InvalidTarget)
}

/// Pure policy checker for ambient-root, HITL, TTL overflow, and expiry rules.
///
/// Returns the validated exclusive expiration timestamp on success.
pub const fn pure_check_token_policy(
    caller_uid: u32,
    ambient_root_requested: bool,
    hitl_confirmed: bool,
    ttl_secs: u64,
    issued_at_secs: u64,
    now_secs: u64,
) -> Result<u64, ElevationError> {
    if caller_uid == AMBIENT_ROOT_UID || ambient_root_requested {
        return Err(ElevationError::AmbientRootForbidden);
    }
    if !hitl_confirmed {
        return Err(ElevationError::HitlNotConfirmed);
    }
    if ttl_secs < MIN_ELEVATION_TTL_SECS || ttl_secs > MAX_ELEVATION_TTL_SECS {
        return Err(ElevationError::InvalidTtl);
    }
    let Some(expires_at_secs) = issued_at_secs.checked_add(ttl_secs) else {
        return Err(ElevationError::InvalidTtl);
    };
    if now_secs < issued_at_secs || now_secs >= expires_at_secs {
        return Err(ElevationError::TokenExpired);
    }
    Ok(expires_at_secs)
}

fn copy_target_buf(target: &str) -> ([u8; MAX_SCOPE_TARGET_LEN], usize) {
    let mut buf = [0u8; MAX_SCOPE_TARGET_LEN];
    let bytes = target.as_bytes();
    let len = bytes.len().min(MAX_SCOPE_TARGET_LEN);
    let mut i = 0usize;
    while i < len {
        buf[i] = bytes[i];
        i += 1;
    }
    (buf, len)
}

/// Lock-free, bounded-memory broker enforcing least-privilege scoped elevation.
pub struct ElevationBroker {
    next_nonce: AtomicU64,
    revoked: AtomicBool,
    hitl_latch: AtomicBool,
    slots: [AtomicU64; MAX_NONCE_SLOTS],
}

impl Default for ElevationBroker {
    fn default() -> Self {
        Self::new()
    }
}

impl ElevationBroker {
    /// Creates a fresh elevation broker with zero active tokens and unarmed HITL latch.
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_nonce: AtomicU64::new(1),
            revoked: AtomicBool::new(false),
            hitl_latch: AtomicBool::new(false),
            slots: core::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Arms the single-use HITL confirmation latch if the broker has not been revoked.
    pub fn arm_hitl(&self) -> Result<(), ElevationError> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(ElevationError::Revoked);
        }
        self.hitl_latch.store(true, Ordering::Release);
        if self.revoked.load(Ordering::Acquire) {
            self.hitl_latch.store(false, Ordering::Release);
            return Err(ElevationError::Revoked);
        }
        Ok(())
    }

    /// Absorbing kill-switch: revokes minting and consumption permanently and clears HITL.
    pub fn revoke_all(&self) {
        self.revoked.store(true, Ordering::Release);
        self.hitl_latch.store(false, Ordering::Release);
        for slot in &self.slots {
            slot.store(0, Ordering::Release);
        }
    }

    /// Returns `true` if the absorbing revocation latch has been tripped.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    /// Returns `true` if an unconsumed HITL confirmation latch is currently armed.
    #[must_use]
    pub fn is_hitl_armed(&self) -> bool {
        self.hitl_latch.load(Ordering::Acquire)
    }

    /// Mints a single-use, bounded-TTL, action-scoped token.
    pub fn mint_token(&self, req: &ElevationRequest<'_>) -> Result<ElevationToken, ElevationError> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(ElevationError::Revoked);
        }
        let expires_at_secs = pure_check_token_policy(
            req.caller_uid,
            req.ambient_root_requested,
            req.hitl_confirmed,
            req.ttl_secs,
            req.issued_at_secs,
            req.issued_at_secs,
        )?;
        validate_target(req.target)?;

        // Consume the atomic HITL latch so one confirmation mints at most one token.
        if req.scope.requires_hitl()
            && self
                .hitl_latch
                .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return Err(ElevationError::HitlNotConfirmed);
        }

        // Allocate a strictly increasing non-zero nonce; fail closed on exhaustion.
        let nonce = {
            let mut cur = self.next_nonce.load(Ordering::Acquire);
            loop {
                if cur == 0 || cur == u64::MAX {
                    return Err(ElevationError::NonceExhausted);
                }
                match self.next_nonce.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break cur,
                    Err(actual) => cur = actual,
                }
            }
        };

        // Publish nonce into a bounded free slot.
        let mut installed_slot: Option<usize> = None;
        for (idx, slot) in self.slots.iter().enumerate() {
            if slot
                .compare_exchange(0, nonce, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                installed_slot = Some(idx);
                break;
            }
        }
        let Some(slot_idx) = installed_slot else {
            return Err(ElevationError::TableFull);
        };

        // Re-check revocation after slot publication to close the mint/revoke race.
        if self.revoked.load(Ordering::Acquire) {
            let _ = self.slots[slot_idx].compare_exchange(
                nonce,
                0,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            return Err(ElevationError::Revoked);
        }

        let (target_buf, target_len) = copy_target_buf(req.target);
        Ok(ElevationToken {
            nonce,
            caller_uid: req.caller_uid,
            scope: req.scope,
            target_buf,
            target_len,
            issued_at_secs: req.issued_at_secs,
            expires_at_secs,
        })
    }

    /// Atomically verifies and consumes `token` for exactly one scoped action.
    ///
    /// Returns `Ok(())` at most once across all threads for a given minted nonce.
    pub fn consume_token(
        &self,
        token: &ElevationToken,
        expected_caller_uid: u32,
        expected_scope: ElevationScope,
        expected_target: &str,
        now_secs: u64,
    ) -> Result<(), ElevationError> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(ElevationError::Revoked);
        }
        if expected_caller_uid == AMBIENT_ROOT_UID || token.caller_uid == AMBIENT_ROOT_UID {
            return Err(ElevationError::AmbientRootForbidden);
        }
        if token.nonce == 0 {
            return Err(ElevationError::NonceReplay);
        }
        if token.caller_uid != expected_caller_uid {
            return Err(ElevationError::CallerMismatch);
        }
        if token.scope != expected_scope {
            return Err(ElevationError::ScopeMismatch);
        }
        if !token.target_matches(expected_target) {
            return Err(ElevationError::TargetMismatch);
        }
        if token.is_expired(now_secs) {
            return Err(ElevationError::TokenExpired);
        }

        let mut consumed = false;
        for slot in &self.slots {
            if slot
                .compare_exchange(token.nonce, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                consumed = true;
                break;
            }
        }
        if !consumed {
            return Err(if self.revoked.load(Ordering::Acquire) {
                ElevationError::Revoked
            } else {
                ElevationError::NonceReplay
            });
        }
        if self.revoked.load(Ordering::Acquire) {
            return Err(ElevationError::Revoked);
        }
        Ok(())
    }
}
