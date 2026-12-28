//! Secure Boot `PK`/`KEK`/`db`/`dbx` state machine and SBAT revocation checks.

use std::collections::{BTreeMap, BTreeSet};

use crate::boot::UefiError;

/// Maximum digests stored in any single Secure Boot signature database (`CWE-400`).
pub const MAX_DB_ENTRIES: usize = 64;

/// UEFI 2.10+ Secure Boot operating mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureBootMode {
    /// Setup Mode: no `PK` enrolled; enrollment permitted.
    Setup,
    /// User Mode: `PK` enrolled; enforcing `db`/`dbx` verification.
    User,
    /// Audit Mode: logging policy violations without blocking execution.
    Audit,
    /// Deployed Mode: hardened enforcing mode preventing transition to Audit.
    Deployed,
}

/// Result of evaluating an EFI image digest and SBAT entries against policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyDecision {
    /// Image is allowed to execute.
    Allow,
    /// Image violated policy in Audit Mode (logged, not halted).
    AuditViolation,
    /// Image denied by `dbx`, missing `db` match, or SBAT revocation.
    Deny,
}

/// SBAT component generation entry (`component,generation`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SbatComponent {
    /// Component identifier (e.g. `"philia093"` or `"systemd-boot"`).
    pub name: String,
    /// Monotonic security generation number.
    pub generation: u32,
}

/// Bounded SHA-256 Authenticode digest database (`db` or `dbx`).
#[derive(Clone, Debug, Default)]
pub struct SignatureDb {
    digests: BTreeSet<[u8; 32]>,
}

impl SignatureDb {
    /// Creates an empty signature database.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            digests: BTreeSet::new(),
        }
    }

    /// Inserts a digest while enforcing [`MAX_DB_ENTRIES`].
    pub fn insert(&mut self, digest: [u8; 32]) -> Result<(), UefiError> {
        if !self.digests.contains(&digest) && self.digests.len() >= MAX_DB_ENTRIES {
            return Err(UefiError::OutOfResources("signature db entry limit"));
        }
        self.digests.insert(digest);
        Ok(())
    }

    /// Returns `true` if `digest` is present.
    #[must_use]
    pub fn contains(&self, digest: &[u8; 32]) -> bool {
        self.digests.contains(digest)
    }

    /// Returns the number of enrolled digests.
    #[must_use]
    pub fn len(&self) -> usize {
        self.digests.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.digests.is_empty()
    }
}

/// UEFI Secure Boot variable database and mode state machine.
#[derive(Clone, Debug)]
pub struct SecureBootState {
    mode: SecureBootMode,
    pk: Option<[u8; 32]>,
    kek: SignatureDb,
    db: SignatureDb,
    dbx: SignatureDb,
    sbat_min_gen: BTreeMap<String, u32>,
}

impl Default for SecureBootState {
    fn default() -> Self {
        Self::new_setup()
    }
}

impl SecureBootState {
    /// Creates a fresh Secure Boot state in Setup Mode (`PK` unset).
    #[must_use]
    pub const fn new_setup() -> Self {
        Self {
            mode: SecureBootMode::Setup,
            pk: None,
            kek: SignatureDb::new(),
            db: SignatureDb::new(),
            dbx: SignatureDb::new(),
            sbat_min_gen: BTreeMap::new(),
        }
    }

    /// Returns the active Secure Boot mode.
    #[must_use]
    pub const fn mode(&self) -> SecureBootMode {
        self.mode
    }

    /// Enrolls the Platform Key (`PK`), transitioning `Setup -> User`.
    pub fn enroll_pk(&mut self, pk_digest: [u8; 32]) -> Result<(), UefiError> {
        if self.mode != SecureBootMode::Setup {
            return Err(UefiError::Unsupported(
                "PK already enrolled outside Setup mode",
            ));
        }
        self.pk = Some(pk_digest);
        self.mode = SecureBootMode::User;
        Ok(())
    }

    /// Clears `PK` using an authenticated matching `PK` signature, returning to `Setup`.
    pub fn clear_pk(&mut self, signer_digest: &[u8; 32]) -> Result<(), UefiError> {
        let Some(ref active_pk) = self.pk else {
            return Err(UefiError::Unsupported("no PK enrolled"));
        };
        if active_pk != signer_digest {
            return Err(UefiError::SecurityViolation("PK clear signer mismatch"));
        }
        self.pk = None;
        self.mode = SecureBootMode::Setup;
        Ok(())
    }

    /// Transitions `User | Audit -> Deployed` (hardened irreversible until PK clear).
    pub fn enter_deployed_mode(&mut self) -> Result<(), UefiError> {
        match self.mode {
            SecureBootMode::User | SecureBootMode::Audit => {
                self.mode = SecureBootMode::Deployed;
                Ok(())
            }
            SecureBootMode::Setup | SecureBootMode::Deployed => Err(UefiError::Unsupported(
                "invalid transition to Deployed mode",
            )),
        }
    }

    /// Transitions `User -> Audit` (disallowed in `Deployed` mode).
    pub fn enter_audit_mode(&mut self) -> Result<(), UefiError> {
        if self.mode != SecureBootMode::User {
            return Err(UefiError::Unsupported(
                "Audit mode only reachable from User mode",
            ));
        }
        self.mode = SecureBootMode::Audit;
        Ok(())
    }

    /// Enrolls a KEK digest (`PK`-signed when out of Setup Mode).
    pub fn enroll_kek(&mut self, digest: [u8; 32], pk_signed: bool) -> Result<(), UefiError> {
        if self.mode != SecureBootMode::Setup && !pk_signed {
            return Err(UefiError::SecurityViolation(
                "KEK update requires PK signature",
            ));
        }
        self.kek.insert(digest)
    }

    /// Enrolls an allowed image digest in `db` (`KEK`-signed when out of Setup Mode).
    pub fn enroll_db(&mut self, digest: [u8; 32], kek_signed: bool) -> Result<(), UefiError> {
        if self.mode != SecureBootMode::Setup && !kek_signed {
            return Err(UefiError::SecurityViolation(
                "db update requires KEK signature",
            ));
        }
        self.db.insert(digest)
    }

    /// Revokes an image digest in `dbx` (`KEK`-signed when out of Setup Mode).
    pub fn revoke_dbx(&mut self, digest: [u8; 32], kek_signed: bool) -> Result<(), UefiError> {
        if self.mode != SecureBootMode::Setup && !kek_signed {
            return Err(UefiError::SecurityViolation(
                "dbx update requires KEK signature",
            ));
        }
        self.dbx.insert(digest)
    }

    /// Advances the minimum allowed SBAT generation (monotonic non-decreasing).
    pub fn set_sbat_min_generation(
        &mut self,
        component: &str,
        min_gen: u32,
    ) -> Result<(), UefiError> {
        if component.is_empty() {
            return Err(UefiError::InvalidParameter("empty SBAT component name"));
        }
        if let Some(&prev) = self.sbat_min_gen.get(component)
            && min_gen < prev
        {
            return Err(UefiError::SecurityViolation(
                "SBAT generation rollback rejected",
            ));
        }
        self.sbat_min_gen.insert(component.to_owned(), min_gen);
        Ok(())
    }

    /// Evaluates an EFI image digest + SBAT entries against Secure Boot policy.
    /// `dbx` and SBAT revocations always win over `db`.
    #[must_use]
    pub fn verify_image(
        &self,
        authenticode_sha256: &[u8; 32],
        sbat_entries: &[SbatComponent],
    ) -> VerifyDecision {
        if self.mode == SecureBootMode::Setup {
            return VerifyDecision::Allow;
        }
        let sbat_revoked = sbat_entries.iter().any(|entry| {
            self.sbat_min_gen
                .get(&entry.name)
                .is_some_and(|&min| entry.generation < min)
        });
        let allowed = !self.dbx.contains(authenticode_sha256)
            && self.db.contains(authenticode_sha256)
            && !sbat_revoked;
        if allowed {
            VerifyDecision::Allow
        } else if self.mode == SecureBootMode::Audit {
            VerifyDecision::AuditViolation
        } else {
            VerifyDecision::Deny
        }
    }
}
