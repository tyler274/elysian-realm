//! Distribution-profile and `CC-BY-NC-4.0` voice-backend license gating.

use crate::RenderError;

/// Target distribution profile controlling which TTS model weights are legal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DistributionProfile {
    /// Non-commercial release permitting `OmniVoice` (`CC-BY-NC-4.0`) with attribution.
    NonCommercial,
    /// Commercial release strictly forbidding `CC-BY-NC-4.0` weights.
    Commercial,
}

/// TTS synthesis backend selected for rendering approved book cues.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoiceBackend {
    /// `k2-fsa/OmniVoice` (`CC-BY-NC-4.0`, non-commercial opt-in with attribution).
    OmniVoiceCcByNc,
    /// `Voicebox` (`Apache-2.0`, permitted across all profiles).
    VoiceboxApache2,
    /// Designed original voice fallback (permitted across all profiles).
    DesignedOriginalFallback,
}

impl VoiceBackend {
    /// Canonical lowercase backend name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OmniVoiceCcByNc => "omnivoice-cc-by-nc-4.0",
            Self::VoiceboxApache2 => "voicebox-apache-2.0",
            Self::DesignedOriginalFallback => "designed-original-fallback",
        }
    }

    /// Returns `true` iff this backend carries a non-commercial license.
    #[must_use]
    pub const fn is_non_commercial_only(self) -> bool {
        matches!(self, Self::OmniVoiceCcByNc)
    }
}

/// Result of resolving a voice backend with optional commercial fallback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackendSelection {
    /// Resolved synthesis backend guaranteed compatible with the profile.
    pub backend: VoiceBackend,
    /// `true` iff a `Commercial` request fell back away from `CC-BY-NC-4.0`.
    pub fallback_used: bool,
}

/// Strict license gate: returns `Err` if the requested backend violates the
/// distribution profile or lacks required attribution.
pub const fn check_voice_backend_allowed(
    profile: DistributionProfile,
    requested: VoiceBackend,
    attribution_present: bool,
) -> Result<VoiceBackend, RenderError> {
    match (profile, requested) {
        (DistributionProfile::Commercial, VoiceBackend::OmniVoiceCcByNc) => {
            Err(RenderError::LicenseBlocked)
        }
        (DistributionProfile::NonCommercial, VoiceBackend::OmniVoiceCcByNc) => {
            if attribution_present {
                Ok(VoiceBackend::OmniVoiceCcByNc)
            } else {
                Err(RenderError::MissingAttribution)
            }
        }
        (_, backend) => Ok(backend),
    }
}

/// Resolves a voice backend, automatically routing `Commercial` requests for
/// `OmniVoiceCcByNc` to [`VoiceBackend::DesignedOriginalFallback`].
pub const fn resolve_voice_backend_with_fallback(
    profile: DistributionProfile,
    requested: VoiceBackend,
    attribution_present: bool,
) -> Result<BackendSelection, RenderError> {
    match check_voice_backend_allowed(profile, requested, attribution_present) {
        Ok(backend) => Ok(BackendSelection {
            backend,
            fallback_used: false,
        }),
        Err(RenderError::LicenseBlocked) => Ok(BackendSelection {
            backend: VoiceBackend::DesignedOriginalFallback,
            fallback_used: true,
        }),
        Err(other) => Err(other),
    }
}
