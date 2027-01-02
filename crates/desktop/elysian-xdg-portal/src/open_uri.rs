//! Allowlisted `org.freedesktop.portal.OpenURI` validator.

use crate::PortalError;

/// Maximum permitted URI byte length.
pub const MAX_URI_BYTES: usize = 2_048;

/// Allowed external URI schemes.
pub const ALLOWED_URI_SCHEMES: &[&str] = &["https", "http", "mailto"];

/// Validated external URI ready for handler dispatch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedUri {
    /// Lowercase allowlisted scheme.
    pub scheme: String,
    /// Original validated URI string.
    pub uri: String,
}

/// Strict scheme-allowlisting `OpenURI` backend.
#[derive(Clone, Debug, Default)]
pub struct OpenUriBackend {
    opened_count: u64,
}

impl OpenUriBackend {
    /// Construct a new `OpenURI` backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of validated URIs accepted.
    #[must_use]
    pub const fn opened_count(&self) -> u64 {
        self.opened_count
    }

    /// Validate `uri` strictly against [`ALLOWED_URI_SCHEMES`].
    pub fn validate(&self, uri: &str) -> Result<ValidatedUri, PortalError> {
        if uri.is_empty() || uri.len() > MAX_URI_BYTES {
            return Err(PortalError::SchemeRejected("URI empty or too long".into()));
        }
        if uri
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'"')
        {
            return Err(PortalError::SchemeRejected(
                "control, whitespace, quote, or backslash in URI".into(),
            ));
        }
        let Some((raw_scheme, rest)) = uri.split_once(':') else {
            return Err(PortalError::SchemeRejected("missing URI scheme".into()));
        };
        let scheme = raw_scheme.to_ascii_lowercase();
        if !ALLOWED_URI_SCHEMES.contains(&scheme.as_str()) {
            return Err(PortalError::SchemeRejected(format!(
                "disallowed URI scheme: {scheme}"
            )));
        }
        if matches!(scheme.as_str(), "https" | "http") {
            let Some(after_slashes) = rest.strip_prefix("//") else {
                return Err(PortalError::SchemeRejected(
                    "http/https URI must include authority '//'".into(),
                ));
            };
            let authority = after_slashes.split(['/', '?', '#']).next().unwrap_or("");
            if authority.is_empty() {
                return Err(PortalError::SchemeRejected(
                    "http/https URI must include a non-empty host authority".into(),
                ));
            }
        }
        if rest.is_empty() {
            return Err(PortalError::SchemeRejected("empty URI body".into()));
        }
        Ok(ValidatedUri {
            scheme,
            uri: uri.to_string(),
        })
    }

    /// Validate and record an `OpenURI` request.
    pub fn open(&mut self, uri: &str) -> Result<ValidatedUri, PortalError> {
        let validated = self.validate(uri)?;
        self.opened_count = self.opened_count.saturating_add(1);
        Ok(validated)
    }
}
