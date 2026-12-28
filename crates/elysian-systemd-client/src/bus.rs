//! Pure-safe `sd_bus_*` validators and refcounted message queue model.

use std::collections::VecDeque;

use crate::ClientError;

/// Maximum D-Bus destination/interface/member length (`CWE-400`).
pub const MAX_BUS_NAME_LEN: usize = 255;
/// Maximum serialized D-Bus message payload queued per connection (`CWE-400`).
pub const MAX_BUS_MSG_BYTES: usize = 65_536;
/// Maximum queued outbound D-Bus messages per connection (`CWE-400`).
pub const MAX_BUS_QUEUE: usize = 128;

/// Validates a D-Bus well-known or unique bus name.
#[must_use]
pub fn is_valid_bus_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_BUS_NAME_LEN {
        return false;
    }
    if let Some(rest) = name.strip_prefix(':') {
        return !rest.is_empty()
            && rest.split('.').all(|seg| {
                !seg.is_empty()
                    && seg
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            });
    }
    let mut parts = name.split('.');
    let mut count = 0usize;
    for seg in &mut parts {
        if seg.is_empty() {
            return false;
        }
        let first = seg.as_bytes()[0];
        if first.is_ascii_digit() {
            return false;
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return false;
        }
        count += 1;
    }
    count >= 2
}

/// Validates a D-Bus object path (e.g. `"/org/freedesktop/systemd1"`).
#[must_use]
pub fn is_valid_object_path(path: &str) -> bool {
    if path.is_empty() || path.len() > MAX_BUS_NAME_LEN || !path.starts_with('/') {
        return false;
    }
    if path == "/" {
        return true;
    }
    if path.ends_with('/') || path.contains("//") {
        return false;
    }
    path[1..]
        .split('/')
        .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

/// Validates a D-Bus interface name (dot-separated identifiers without `-`).
#[must_use]
pub fn is_valid_interface(iface: &str) -> bool {
    if iface.is_empty() || iface.len() > MAX_BUS_NAME_LEN {
        return false;
    }
    let mut count = 0usize;
    for seg in iface.split('.') {
        if seg.is_empty() || seg.as_bytes()[0].is_ascii_digit() {
            return false;
        }
        if !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return false;
        }
        count += 1;
    }
    count >= 2
}

/// Validates a D-Bus member name (single identifier, no leading digit).
#[must_use]
pub fn is_valid_member(member: &str) -> bool {
    !member.is_empty()
        && member.len() <= MAX_BUS_NAME_LEN
        && !member.as_bytes()[0].is_ascii_digit()
        && member
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Outbound validated D-Bus method-call message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BusMessage {
    /// Destination bus name.
    pub destination: String,
    /// Target object path.
    pub path: String,
    /// Target interface name.
    pub interface: String,
    /// Method member name.
    pub member: String,
    /// Serialized payload bytes.
    pub payload: Vec<u8>,
}

/// Refcounted in-memory `sd_bus` connection state.
#[derive(Clone, Debug)]
pub struct SdBus {
    refs: u32,
    open: bool,
    outbox: VecDeque<BusMessage>,
}

impl Default for SdBus {
    fn default() -> Self {
        Self::new_open()
    }
}

impl SdBus {
    /// Creates an open bus handle with reference count `1`.
    #[must_use]
    pub const fn new_open() -> Self {
        Self {
            refs: 1,
            open: true,
            outbox: VecDeque::new(),
        }
    }

    /// Increments the reference count (`sd_bus_ref`).
    pub fn add_ref(&mut self) -> Result<u32, ClientError> {
        let next = self
            .refs
            .checked_add(1)
            .ok_or(ClientError::LimitExceeded("sd_bus refcount overflow"))?;
        self.refs = next;
        Ok(next)
    }

    /// Decrements the reference count (`sd_bus_unref`), returning `true` when dropped to `0`.
    pub fn unref(&mut self) -> bool {
        self.refs = self.refs.saturating_sub(1);
        if self.refs == 0 {
            self.open = false;
            true
        } else {
            false
        }
    }

    /// Closes the connection (`sd_bus_close`).
    pub fn close(&mut self) {
        self.open = false;
    }

    /// Returns whether the bus connection is currently open (`sd_bus_is_open`).
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.open
    }

    /// Queues a validated method call (`sd_bus_call_method` transport model).
    pub fn send_method_call(
        &mut self,
        destination: &str,
        path: &str,
        interface: &str,
        member: &str,
        payload: &[u8],
    ) -> Result<(), ClientError> {
        if !self.open {
            return Err(ClientError::Closed("bus connection is closed"));
        }
        if !is_valid_bus_name(destination) {
            return Err(ClientError::InvalidInput("invalid D-Bus destination"));
        }
        if !is_valid_object_path(path) {
            return Err(ClientError::InvalidInput("invalid D-Bus object path"));
        }
        if !is_valid_interface(interface) {
            return Err(ClientError::InvalidInput("invalid D-Bus interface"));
        }
        if !is_valid_member(member) {
            return Err(ClientError::InvalidInput("invalid D-Bus member"));
        }
        if payload.len() > MAX_BUS_MSG_BYTES {
            return Err(ClientError::LimitExceeded("D-Bus payload exceeds limit"));
        }
        if self.outbox.len() >= MAX_BUS_QUEUE {
            return Err(ClientError::LimitExceeded("D-Bus outbox full"));
        }
        self.outbox.push_back(BusMessage {
            destination: destination.to_owned(),
            path: path.to_owned(),
            interface: interface.to_owned(),
            member: member.to_owned(),
            payload: payload.to_vec(),
        });
        Ok(())
    }

    /// Pops the oldest queued outbound message.
    pub fn pop_outbound(&mut self) -> Option<BusMessage> {
        self.outbox.pop_front()
    }
}
