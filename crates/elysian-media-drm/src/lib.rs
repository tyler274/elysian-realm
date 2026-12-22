//! Pure-safe, zero-dependency EME/CDM negotiation, HDCP content-type policy,
//! and least-privilege CDM sandbox evaluator for Elysian Realm.
//!
//! Performs zero DRM circumvention, never bundles proprietary CDM binaries,
//! and strictly distinguishes software CDM (`Widevine` L3) from hardware TEE
//! (`Widevine` L1).

#![no_std]
#![forbid(unsafe_code)]

#[cfg(kani)]
mod kani_proofs;

/// EME key system requested by a browser playback session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySystem {
    /// Open W3C ClearKey key system (no hardware TEE required).
    ClearKey,
    /// Proprietary Widevine CDM (supplied externally when `allowUnfree = true`).
    Widevine,
}

/// Honest CDM robustness tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityLevel {
    /// Software-only CDM (Widevine L3). Never claims hardware TEE protection.
    SwCdmL3,
    /// Hardware-backed Trusted Execution Environment (Widevine L1).
    HwTeeL1,
}

/// Video codec requested for hardware-accelerated decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VideoCodec {
    /// H.264 / AVC.
    H264,
    /// H.265 / HEVC.
    H265,
    /// VP9.
    Vp9,
    /// AV1.
    Av1,
}

/// Target streaming service profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentService {
    /// YouTube (supports HW decode across AV1/VP9/H.264/H.265, `Type 0` max).
    YouTube,
    /// Disney+ (requires Widevine; 4K/HDR strictly requires L1 + HDCP `Type 1`).
    DisneyPlus,
}

/// DRM/KMS `HDCP Content Type` connector property value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HdcpContentType {
    /// `Type 0` (compatible with HDCP 1.4, 2.2, or 2.3).
    Type0,
    /// `Type 1` (strictly requires HDCP 2.2 or 2.3; never HDCP 1.4).
    Type1,
}

/// Negotiated HDCP link version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HdcpVersion {
    /// HDCP 1.4 (sufficient only for `Type 0`).
    V1_4,
    /// HDCP 2.2 (sufficient for `Type 0` and `Type 1`).
    V2_2,
    /// HDCP 2.3 (sufficient for `Type 0` and `Type 1`).
    V2_3,
}

/// DRM/KMS `Content Protection` connector state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HdcpState {
    /// Protection not requested (`0`).
    Undesired,
    /// Protection requested, handshake not yet verified (`1`).
    Desired,
    /// Protection active and authenticated at `version` (`2`).
    Enabled(HdcpVersion),
}

/// Requested output resolution class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolutionTier {
    /// Up to 720p SDR.
    Hd720p,
    /// Up to 1080p SDR.
    FullHd1080p,
    /// 4K UHD / HDR.
    Uhd4kHdr,
}

/// Inputs to [`negotiate_playback`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaybackRequest {
    /// Streaming service profile.
    pub service: ContentService,
    /// Requested key system.
    pub key_system: KeySystem,
    /// Available CDM security level on this host.
    pub cdm_level: SecurityLevel,
    /// Requested video codec.
    pub codec: VideoCodec,
    /// Requested resolution tier.
    pub resolution: ResolutionTier,
    /// Current DRM connector HDCP state.
    pub hdcp_state: HdcpState,
    /// Whether `allowUnfree` permitted external Widevine installation.
    pub widevine_installed: bool,
}

/// Granted playback parameters after fail-closed policy evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaybackGrant {
    /// Effective resolution tier (may cap down to 720p under L3 software CDM).
    pub granted_resolution: ResolutionTier,
    /// Required HDCP content type for the granted stream.
    pub content_type: HdcpContentType,
    /// Effective security tier honestly reported (never upgraded from L3 to L1).
    pub effective_level: SecurityLevel,
    /// Whether hardware decode is eligible for this codec.
    pub hw_decode: bool,
}

/// Policy rejection reasons returned by [`negotiate_playback`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// Widevine was requested but is not installed (e.g., `allowUnfree = false`).
    WidevineUnavailable,
    /// Disney+ does not accept ClearKey for protected playback.
    UnsupportedKeySystem,
    /// `Type 1` content strictly requires HDCP 2.2 or 2.3 in `Enabled` state.
    HdcpType1Required,
    /// 4K/HDR protected content strictly requires hardware TEE (`HwTeeL1`).
    HardwareTeeRequired,
}

/// Returns `true` if `state` satisfies the required `content_type`.
pub const fn hdcp_satisfies(state: HdcpState, content_type: HdcpContentType) -> bool {
    matches!(
        (state, content_type),
        (
            HdcpState::Enabled(HdcpVersion::V2_2 | HdcpVersion::V2_3),
            HdcpContentType::Type1
        ) | (HdcpState::Enabled(_), HdcpContentType::Type0)
    )
}

/// Evaluates an EME/CDM playback request without spoofing TEE or bypassing HDCP.
pub const fn negotiate_playback(req: PlaybackRequest) -> Result<PlaybackGrant, PolicyError> {
    if matches!(req.key_system, KeySystem::Widevine) && !req.widevine_installed {
        return Err(PolicyError::WidevineUnavailable);
    }

    match req.service {
        ContentService::YouTube => {
            // YouTube supports ClearKey or Widevine with HW decode across
            // AV1/VP9/H.264/H.265 and never requires HDCP Type 1.
            Ok(PlaybackGrant {
                granted_resolution: req.resolution,
                content_type: HdcpContentType::Type0,
                effective_level: req.cdm_level,
                hw_decode: matches!(
                    req.codec,
                    VideoCodec::Av1 | VideoCodec::Vp9 | VideoCodec::H264 | VideoCodec::H265
                ),
            })
        }
        ContentService::DisneyPlus => {
            if !matches!(req.key_system, KeySystem::Widevine) {
                return Err(PolicyError::UnsupportedKeySystem);
            }
            if matches!(req.resolution, ResolutionTier::Uhd4kHdr) {
                if !matches!(req.cdm_level, SecurityLevel::HwTeeL1) {
                    return Err(PolicyError::HardwareTeeRequired);
                }
                if !hdcp_satisfies(req.hdcp_state, HdcpContentType::Type1) {
                    return Err(PolicyError::HdcpType1Required);
                }
                return Ok(PlaybackGrant {
                    granted_resolution: ResolutionTier::Uhd4kHdr,
                    content_type: HdcpContentType::Type1,
                    effective_level: SecurityLevel::HwTeeL1,
                    hw_decode: true,
                });
            }
            // Software CDM (L3) honestly caps output to 720p SDR and never
            // claims hardware TEE or 4K/HDR playback.
            let granted = match req.cdm_level {
                SecurityLevel::SwCdmL3 => ResolutionTier::Hd720p,
                SecurityLevel::HwTeeL1 => req.resolution,
            };
            Ok(PlaybackGrant {
                granted_resolution: granted,
                content_type: HdcpContentType::Type0,
                effective_level: req.cdm_level,
                hw_decode: matches!(
                    req.codec,
                    VideoCodec::H264 | VideoCodec::H265 | VideoCodec::Vp9 | VideoCodec::Av1
                ),
            })
        }
    }
}

/// Least-privilege sandbox descriptor for a browser CDM helper process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CdmSandboxPolicy {
    /// Whether the CDM binary directory is mounted strictly read-only.
    pub cdm_dir_read_only: bool,
    /// Whether `/dev/dri` render node access is permitted.
    pub allow_dri_render: bool,
    /// Whether PipeWire audio socket access is permitted.
    pub allow_pipewire: bool,
    /// Whether Wayland compositor socket access is permitted.
    pub allow_wayland: bool,
    /// Whether `~/.ssh` is exposed inside the sandbox (must be `false`).
    pub exposes_ssh: bool,
    /// Whether `/etc/shadow` is exposed inside the sandbox (must be `false`).
    pub exposes_etc_shadow: bool,
    /// Whether `/var/lib/sbctl` is exposed inside the sandbox (must be `false`).
    pub exposes_sbctl_keys: bool,
    /// Whether the full host root is bind-mounted writable (must be `false`).
    pub exposes_host_root_rw: bool,
}

/// Reason a [`CdmSandboxPolicy`] failed least-privilege validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxViolation {
    /// CDM binary directory must be mounted read-only.
    WritableCdmDir,
    /// Sensitive host credentials or signing keys were exposed.
    SensitivePathExposed,
    /// Writable host root mount violates containment.
    WritableHostRoot,
}

/// Validates that a CDM sandbox configuration obeys least privilege.
pub const fn evaluate_cdm_sandbox(policy: CdmSandboxPolicy) -> Result<(), SandboxViolation> {
    if !policy.cdm_dir_read_only {
        return Err(SandboxViolation::WritableCdmDir);
    }
    if policy.exposes_host_root_rw {
        return Err(SandboxViolation::WritableHostRoot);
    }
    if policy.exposes_ssh || policy.exposes_etc_shadow || policy.exposes_sbctl_keys {
        return Err(SandboxViolation::SensitivePathExposed);
    }
    Ok(())
}
