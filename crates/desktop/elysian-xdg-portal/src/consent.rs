//! Explicit bounded consent store gating privileged portal operations.

use std::collections::BTreeMap;

use crate::{MAX_PORTAL_CONSENTS, PortalError};

/// Maximum length of a sanitized portal application identifier.
pub const MAX_APP_ID_BYTES: usize = 128;

/// Portal capability scope requiring explicit user consent.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ConsentScope {
    /// `FileChooser` access.
    FileChooser,
    /// `ScreenCast` stream capture.
    ScreenCast,
    /// `OpenURI` external launch.
    OpenUri,
    /// `Inhibit` suspend/idle/logout lock.
    Inhibit,
}

/// User decision recorded in [`ConsentStore`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentDecision {
    /// Permit a single request and consume the entry.
    AllowOnce,
    /// Permit repeated requests for the lifetime of this daemon session.
    AllowSession,
    /// Explicitly deny access.
    Deny,
}

/// Validate an XDG application identifier (`app_id`).
pub fn validate_app_id(app_id: &str) -> Result<(), PortalError> {
    if app_id.is_empty() || app_id.len() > MAX_APP_ID_BYTES {
        return Err(PortalError::InvalidInput(format!(
            "app_id length out of bounds: {}",
            app_id.len()
        )));
    }
    if !app_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
    {
        return Err(PortalError::InvalidInput(format!(
            "invalid characters in app_id: {app_id}"
        )));
    }
    Ok(())
}

/// Bounded map of explicit consent grants keyed by `(app_id, scope, resource)`.
#[derive(Clone, Debug, Default)]
pub struct ConsentStore {
    grants: BTreeMap<(String, ConsentScope, String), ConsentDecision>,
}

impl ConsentStore {
    /// Construct an empty consent store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of stored consent decisions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.grants.len()
    }

    /// Return `true` when no consent decisions are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }

    /// Record an explicit consent decision enforcing [`MAX_PORTAL_CONSENTS`].
    pub fn record(
        &mut self,
        app_id: &str,
        scope: ConsentScope,
        resource: &str,
        decision: ConsentDecision,
    ) -> Result<(), PortalError> {
        validate_app_id(app_id)?;
        let key = (app_id.to_string(), scope, resource.to_string());
        if !self.grants.contains_key(&key) && self.grants.len() >= MAX_PORTAL_CONSENTS {
            return Err(PortalError::CapacityExceeded("MAX_PORTAL_CONSENTS"));
        }
        self.grants.insert(key, decision);
        Ok(())
    }

    /// Authorize one operation, consuming `AllowOnce` grants immediately.
    pub fn authorize(
        &mut self,
        app_id: &str,
        scope: ConsentScope,
        resource: &str,
    ) -> Result<(), PortalError> {
        validate_app_id(app_id)?;
        let key = (app_id.to_string(), scope, resource.to_string());
        match self.grants.get(&key).copied() {
            Some(ConsentDecision::AllowSession) => Ok(()),
            Some(ConsentDecision::AllowOnce) => {
                self.grants.remove(&key);
                Ok(())
            }
            Some(ConsentDecision::Deny) => {
                Err(PortalError::DeniedFailClosed("explicit user denial"))
            }
            None => Err(PortalError::ConsentRequired("no grant recorded")),
        }
    }
}
