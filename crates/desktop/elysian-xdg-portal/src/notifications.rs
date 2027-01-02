//! Bounded `org.freedesktop.portal.Notification` backend with sanitization.

use std::collections::BTreeMap;

use crate::{MAX_NOTIFICATIONS, PortalError};

/// Maximum sanitized byte length of a notification title.
pub const MAX_NOTIFY_TITLE_BYTES: usize = 128;

/// Maximum sanitized byte length of a notification body.
pub const MAX_NOTIFY_BODY_BYTES: usize = 1_024;

/// Notification priority / urgency level.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Urgency {
    /// Low urgency.
    Low,
    /// Normal urgency.
    Normal,
    /// High / critical urgency.
    Critical,
}

impl Urgency {
    /// Parse a lowercase urgency string.
    pub fn parse(raw: &str) -> Result<Self, PortalError> {
        match raw.trim() {
            "low" => Ok(Self::Low),
            "normal" => Ok(Self::Normal),
            "critical" => Ok(Self::Critical),
            other => Err(PortalError::InvalidInput(format!(
                "invalid urgency: {other}"
            ))),
        }
    }

    /// Lowercase urgency label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Normal => "normal",
            Self::Critical => "critical",
        }
    }
}

/// Stored sanitized notification entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationEntry {
    /// Caller-provided or generated notification ID.
    pub id: String,
    /// Sanitized title string.
    pub title: String,
    /// Sanitized body string.
    pub body: String,
    /// Urgency level.
    pub urgency: Urgency,
}

/// Bounded in-memory notification broker.
#[derive(Clone, Debug, Default)]
pub struct NotificationBackend {
    items: BTreeMap<String, NotificationEntry>,
}

impl NotificationBackend {
    /// Construct an empty notification backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of active notifications.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Return `true` when there are no active notifications.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Insert or replace a sanitized notification enforcing [`MAX_NOTIFICATIONS`].
    pub fn add(
        &mut self,
        id: &str,
        title: &str,
        body: &str,
        urgency: Urgency,
    ) -> Result<NotificationEntry, PortalError> {
        let clean_id = sanitize_text(id, 64);
        if clean_id.is_empty() {
            return Err(PortalError::InvalidInput(
                "notification id must be non-empty".into(),
            ));
        }
        if !self.items.contains_key(&clean_id) && self.items.len() >= MAX_NOTIFICATIONS {
            return Err(PortalError::CapacityExceeded("MAX_NOTIFICATIONS"));
        }
        let entry = NotificationEntry {
            id: clean_id.clone(),
            title: sanitize_text(title, MAX_NOTIFY_TITLE_BYTES),
            body: sanitize_text(body, MAX_NOTIFY_BODY_BYTES),
            urgency,
        };
        self.items.insert(clean_id, entry.clone());
        Ok(entry)
    }

    /// Remove an active notification by ID.
    pub fn remove(&mut self, id: &str) -> Result<NotificationEntry, PortalError> {
        self.items
            .remove(id)
            .ok_or_else(|| PortalError::NotFound(id.to_string()))
    }

    /// Iterate over all active notifications.
    pub fn list(&self) -> impl Iterator<Item = &NotificationEntry> {
        self.items.values()
    }
}

fn sanitize_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    for ch in raw.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7f {
            continue;
        }
        if out.len().saturating_add(ch.len_utf8()) > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}
