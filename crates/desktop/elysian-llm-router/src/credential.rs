// SPDX-License-Identifier: MIT OR Apache-2.0
//! Opaque credential handles with redacted formatting and zeroized secret storage.

use crate::{ProviderKind, RouterError};
use core::fmt;

/// Maximum raw credential length stored inside a [`SecretSlot`].
pub const MAX_CREDENTIAL_LEN: usize = 256;

/// Capability scope bits bound to a [`CredentialHandle`].
pub struct CredentialScope;

impl CredentialScope {
    /// Local loopback / Unix-socket providers.
    pub const LOCAL: u8 = 1 << 0;
    /// OpenRouter remote provider.
    pub const OPENROUTER: u8 = 1 << 1;
    /// Multi-account pool provider.
    pub const ACCOUNT_POOL: u8 = 1 << 2;
    /// Custom OpenAI-compatible provider.
    pub const CUSTOM_COMPAT: u8 = 1 << 3;
    /// Explicitly approved for `PrivateRepo` zero-retention remote calls.
    pub const PRIVATE_REPO: u8 = 1 << 4;

    /// Returns the required base scope bit for `kind`.
    #[must_use]
    pub const fn for_provider(kind: ProviderKind) -> u8 {
        match kind {
            ProviderKind::Ollama | ProviderKind::Candle | ProviderKind::Vllm => Self::LOCAL,
            ProviderKind::OpenRouter => Self::OPENROUTER,
            ProviderKind::AccountPool => Self::ACCOUNT_POOL,
            ProviderKind::CustomCompat => Self::CUSTOM_COMPAT,
        }
    }
}

/// Opaque credential handle carrying metadata only (zero secret material).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CredentialHandle {
    id: u64,
    scope_mask: u8,
    provider_kind: ProviderKind,
    expires_at_s: u64,
    revoked: bool,
}

impl CredentialHandle {
    /// Constructs a new opaque handle.
    #[must_use]
    pub const fn new(
        id: u64,
        scope_mask: u8,
        provider_kind: ProviderKind,
        expires_at_s: u64,
    ) -> Self {
        Self {
            id,
            scope_mask,
            provider_kind,
            expires_at_s,
            revoked: false,
        }
    }

    /// Returns the opaque numeric handle ID.
    #[must_use]
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// Returns the bound provider kind.
    #[must_use]
    pub const fn provider_kind(&self) -> ProviderKind {
        self.provider_kind
    }

    /// Returns the scope bitmask.
    #[must_use]
    pub const fn scope_mask(&self) -> u8 {
        self.scope_mask
    }

    /// Returns the expiry timestamp in seconds since epoch.
    #[must_use]
    pub const fn expires_at_s(&self) -> u64 {
        self.expires_at_s
    }

    /// Returns whether this handle has been revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Monotonically revokes this handle.
    pub fn revoke(&mut self) {
        self.revoked = true;
    }

    /// Checks whether this handle authorizes a call at `now_s` to `target` with `required_scope`.
    pub const fn authorize(
        &self,
        now_s: u64,
        required_scope: u8,
        target: ProviderKind,
    ) -> Result<(), RouterError> {
        if self.revoked {
            return Err(RouterError::CredentialRevoked);
        }
        if now_s >= self.expires_at_s {
            return Err(RouterError::CredentialExpired);
        }
        if !self.provider_kind.same_variant(target) {
            return Err(RouterError::CredentialScopeMismatch);
        }
        if (self.scope_mask & required_scope) != required_scope {
            return Err(RouterError::CredentialScopeMismatch);
        }
        Ok(())
    }
}

impl fmt::Debug for CredentialHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialHandle")
            .field("id", &self.id)
            .field("provider", &self.provider_kind)
            .field("scope", &format_args!("0x{:02x}", self.scope_mask))
            .field("revoked", &self.revoked)
            .finish()
    }
}

impl fmt::Display for CredentialHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cred#{}(redacted)", self.id)
    }
}

/// Safe zeroizing secret container with strictly redacted `Debug`/`Display`.
pub struct SecretSlot {
    handle: CredentialHandle,
    bytes: [u8; MAX_CREDENTIAL_LEN],
    len: usize,
}

impl SecretSlot {
    /// Creates a new secret slot from raw bytes, returning its opaque handle.
    pub fn new(handle: CredentialHandle, secret: &[u8]) -> Result<Self, RouterError> {
        if secret.is_empty() || secret.len() > MAX_CREDENTIAL_LEN {
            return Err(RouterError::InvalidCredentialLength);
        }
        let mut bytes = [0u8; MAX_CREDENTIAL_LEN];
        bytes[..secret.len()].copy_from_slice(secret);
        Ok(Self {
            handle,
            bytes,
            len: secret.len(),
        })
    }

    /// Returns the opaque handle (never exposes secret bytes).
    #[must_use]
    pub const fn handle(&self) -> CredentialHandle {
        self.handle
    }

    /// Revokes the handle and scrubs all stored secret bytes in place.
    pub fn revoke_and_zeroize(&mut self) {
        self.handle.revoke();
        self.zeroize();
    }

    /// Overwrites stored secret bytes with zeroes.
    fn zeroize(&mut self) {
        self.bytes.fill(0);
        core::hint::black_box(&self.bytes);
        self.len = 0;
    }

    /// Returns `true` if all stored secret bytes have been scrubbed.
    #[must_use]
    pub fn is_zeroized(&self) -> bool {
        self.len == 0 && self.bytes.iter().all(|&b| b == 0)
    }
}

impl Drop for SecretSlot {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for SecretSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretSlot")
            .field("handle", &self.handle)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl fmt::Display for SecretSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.handle)
    }
}

/// In-memory vault storing opaque credential handles and zeroizable secret slots.
#[derive(Default)]
pub struct CredentialVault {
    slots: Vec<SecretSlot>,
    next_id: u64,
}

impl CredentialVault {
    /// Creates an empty credential vault.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: Vec::new(),
            next_id: 1,
        }
    }

    /// Inserts a secret and returns its opaque [`CredentialHandle`].
    pub fn insert(
        &mut self,
        provider_kind: ProviderKind,
        scope_mask: u8,
        expires_at_s: u64,
        secret: &[u8],
    ) -> Result<CredentialHandle, RouterError> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let handle = CredentialHandle::new(id, scope_mask, provider_kind, expires_at_s);
        let slot = SecretSlot::new(handle, secret)?;
        self.slots.push(slot);
        Ok(handle)
    }

    /// Revokes and zeroizes the slot identified by `handle_id`.
    pub fn revoke(&mut self, handle_id: u64) -> Result<(), RouterError> {
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.handle.id == handle_id)
            .ok_or(RouterError::NotFound)?;
        slot.revoke_and_zeroize();
        Ok(())
    }

    /// Returns the opaque handle for `handle_id`, if present.
    #[must_use]
    pub fn handle(&self, handle_id: u64) -> Option<CredentialHandle> {
        self.slots
            .iter()
            .find(|s| s.handle.id == handle_id)
            .map(SecretSlot::handle)
    }
}

impl fmt::Debug for CredentialVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialVault")
            .field("count", &self.slots.len())
            .finish()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn credential_redacts_secret_in_debug_and_display() {
        let sentinel = b"sk-test-opaque-placeholder-do-not-leak-98765";
        let mut vault = CredentialVault::new();
        let h = vault
            .insert(
                ProviderKind::OpenRouter,
                CredentialScope::OPENROUTER,
                1_000,
                sentinel,
            )
            .unwrap();
        let dbg = format!("{h:?} {vault:?} {:?}", vault.slots[0]);
        let disp = format!("{h} {}", vault.slots[0]);
        assert!(!dbg.contains("sk-test-opaque"));
        assert!(!disp.contains("sk-test-opaque"));
        assert!(dbg.contains("<redacted>"));
        assert!(disp.contains("redacted"));

        vault.revoke(h.id()).unwrap();
        assert!(vault.slots[0].is_zeroized());
        assert_eq!(
            vault.handle(h.id()).unwrap().authorize(
                10,
                CredentialScope::OPENROUTER,
                ProviderKind::OpenRouter
            ),
            Err(RouterError::CredentialRevoked)
        );
    }

    #[test]
    fn credential_enforces_expiry_provider_and_scope() {
        let h = CredentialHandle::new(
            7,
            CredentialScope::OPENROUTER,
            ProviderKind::OpenRouter,
            500,
        );
        assert!(
            h.authorize(499, CredentialScope::OPENROUTER, ProviderKind::OpenRouter)
                .is_ok()
        );
        assert_eq!(
            h.authorize(500, CredentialScope::OPENROUTER, ProviderKind::OpenRouter),
            Err(RouterError::CredentialExpired)
        );
        assert_eq!(
            h.authorize(100, CredentialScope::OPENROUTER, ProviderKind::CustomCompat),
            Err(RouterError::CredentialScopeMismatch)
        );
        assert_eq!(
            h.authorize(
                100,
                CredentialScope::OPENROUTER | CredentialScope::PRIVATE_REPO,
                ProviderKind::OpenRouter
            ),
            Err(RouterError::CredentialScopeMismatch)
        );
    }
}
