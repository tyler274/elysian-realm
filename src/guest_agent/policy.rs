//! Per-VM clipboard and Hyper-V Enhanced Session policy enforcement (fail-closed).

/// Hard upper bound on any clipboard payload handled by the guest agent (16 MiB).
pub const MAX_CLIPBOARD_BYTES: usize = 16 * 1024 * 1024;

/// Default per-VM clipboard payload limit (1 MiB).
pub const DEFAULT_CLIPBOARD_BYTES: usize = 1024 * 1024;

/// Allowed clipboard transfer direction for a VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardDirection {
    /// Clipboard sharing disabled (fail-closed default).
    Disabled,
    /// Only host -> guest pastes allowed.
    HostToGuest,
    /// Only guest -> host copies allowed.
    GuestToHost,
    /// Both directions allowed.
    Bidirectional,
}

impl ClipboardDirection {
    /// Parse a CLI/config direction slug.
    pub fn parse(s: &str) -> Result<Self, PolicyError> {
        match s {
            "disabled" | "off" | "none" => Ok(Self::Disabled),
            "host-to-guest" | "h2g" => Ok(Self::HostToGuest),
            "guest-to-host" | "g2h" => Ok(Self::GuestToHost),
            "bidirectional" | "both" => Ok(Self::Bidirectional),
            _ => Err(PolicyError::InvalidDirection),
        }
    }

    /// Stable kebab-case slug for JSON/CLI output.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::HostToGuest => "host-to-guest",
            Self::GuestToHost => "guest-to-host",
            Self::Bidirectional => "bidirectional",
        }
    }

    /// True if `req` is permitted under `self`.
    #[inline]
    #[must_use]
    pub const fn permits(self, req: TransferFlow) -> bool {
        matches!(
            (self, req),
            (Self::Bidirectional, _)
                | (Self::HostToGuest, TransferFlow::HostToGuest)
                | (Self::GuestToHost, TransferFlow::GuestToHost)
        )
    }
}

/// Direction of an individual clipboard transfer request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferFlow {
    /// Copy originated on the host and targets the guest.
    HostToGuest,
    /// Copy originated in the guest and targets the host.
    GuestToHost,
}

/// Allowed clipboard MIME categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ClipboardMime {
    /// UTF-8 plain text (`text/plain;charset=utf-8`).
    TextPlainUtf8 = 1,
    /// PNG raster image (`image/png`).
    ImagePng = 2,
    /// File URI list (`text/uri-list`).
    UriList = 3,
}

impl ClipboardMime {
    /// Decode from wire discriminant.
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::TextPlainUtf8),
            2 => Some(Self::ImagePng),
            3 => Some(Self::UriList),
            _ => None,
        }
    }

    /// Canonical MIME string.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TextPlainUtf8 => "text/plain;charset=utf-8",
            Self::ImagePng => "image/png",
            Self::UriList => "text/uri-list",
        }
    }
}

/// Policy rejection reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// Unrecognized clipboard direction string.
    InvalidDirection,
    /// Transfer direction denied by VM policy.
    DirectionDenied,
    /// MIME type denied by VM policy (`allow_images` / `allow_files` false).
    MimeDenied,
    /// Payload size exceeds the VM limit or [`MAX_CLIPBOARD_BYTES`].
    PayloadTooLarge,
    /// Hyper-V Enhanced Session RDP denied by VM policy.
    EnhancedSessionDenied,
}

/// Per-VM clipboard and enhanced-session security policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmClipboardPolicy {
    /// Logical VM identifier.
    pub vm_id: String,
    /// Permitted clipboard transfer direction.
    pub direction: ClipboardDirection,
    /// Maximum single-transfer byte length (capped at [`MAX_CLIPBOARD_BYTES`]).
    pub max_payload_bytes: usize,
    /// Whether `image/png` clipboard payloads are permitted.
    pub allow_images: bool,
    /// Whether `text/uri-list` file drag/paste references are permitted.
    pub allow_files: bool,
    /// Whether Hyper-V Enhanced Session RDP over `vsock:3389` is permitted.
    pub allow_rdp_enhanced_session: bool,
}

impl VmClipboardPolicy {
    /// Fail-closed default policy denying all clipboard and enhanced-session sharing.
    #[must_use]
    pub fn deny_all(vm_id: impl Into<String>) -> Self {
        Self {
            vm_id: vm_id.into(),
            direction: ClipboardDirection::Disabled,
            max_payload_bytes: DEFAULT_CLIPBOARD_BYTES,
            allow_images: false,
            allow_files: false,
            allow_rdp_enhanced_session: false,
        }
    }

    /// True if at least one clipboard direction is enabled.
    #[inline]
    #[must_use]
    pub const fn allows_any_clipboard(&self) -> bool {
        !matches!(self.direction, ClipboardDirection::Disabled)
    }

    /// Validate a clipboard transfer against this VM policy.
    pub fn check_transfer(
        &self,
        flow: TransferFlow,
        mime: ClipboardMime,
        payload_len: usize,
    ) -> Result<(), PolicyError> {
        if !self.direction.permits(flow) {
            return Err(PolicyError::DirectionDenied);
        }
        let limit = self.max_payload_bytes.min(MAX_CLIPBOARD_BYTES);
        if payload_len > limit {
            return Err(PolicyError::PayloadTooLarge);
        }
        match mime {
            ClipboardMime::TextPlainUtf8 => Ok(()),
            ClipboardMime::ImagePng if self.allow_images => Ok(()),
            ClipboardMime::UriList if self.allow_files => Ok(()),
            ClipboardMime::ImagePng | ClipboardMime::UriList => Err(PolicyError::MimeDenied),
        }
    }
}

/// Look up a VM policy by ID, failing closed to [`VmClipboardPolicy::deny_all`] if absent.
#[must_use]
pub fn resolve_vm_policy<'a>(
    policies: &'a [VmClipboardPolicy],
    vm_id: &str,
) -> std::borrow::Cow<'a, VmClipboardPolicy> {
    if let Some(found) = policies.iter().find(|p| p.vm_id == vm_id) {
        std::borrow::Cow::Borrowed(found)
    } else {
        std::borrow::Cow::Owned(VmClipboardPolicy::deny_all(vm_id))
    }
}
