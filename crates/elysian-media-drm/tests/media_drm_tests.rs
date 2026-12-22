//! Host and Miri verification tests for `elysian-media-drm`.

use elysian_media_drm::{
    CdmSandboxPolicy, ContentService, HdcpContentType, HdcpState, HdcpVersion, KeySystem,
    PlaybackRequest, PolicyError, ResolutionTier, SandboxViolation, SecurityLevel, VideoCodec,
    evaluate_cdm_sandbox, negotiate_playback,
};

#[test]
fn youtube_allows_clearkey_hw_decode_without_widevine() {
    for codec in [
        VideoCodec::H264,
        VideoCodec::H265,
        VideoCodec::Vp9,
        VideoCodec::Av1,
    ] {
        let g = negotiate_playback(PlaybackRequest {
            service: ContentService::YouTube,
            key_system: KeySystem::ClearKey,
            cdm_level: SecurityLevel::SwCdmL3,
            codec,
            resolution: ResolutionTier::Uhd4kHdr,
            hdcp_state: HdcpState::Undesired,
            widevine_installed: false,
        })
        .unwrap();
        assert!(g.hw_decode);
        assert_eq!(g.content_type, HdcpContentType::Type0);
    }
}

#[test]
fn disney_plus_enforces_widevine_tee_and_hdcp_type1() {
    let base = PlaybackRequest {
        service: ContentService::DisneyPlus,
        key_system: KeySystem::Widevine,
        cdm_level: SecurityLevel::HwTeeL1,
        codec: VideoCodec::H265,
        resolution: ResolutionTier::Uhd4kHdr,
        hdcp_state: HdcpState::Enabled(HdcpVersion::V2_2),
        widevine_installed: true,
    };
    let ok = negotiate_playback(base).unwrap();
    assert_eq!(ok.granted_resolution, ResolutionTier::Uhd4kHdr);
    assert_eq!(ok.content_type, HdcpContentType::Type1);
    assert_eq!(ok.effective_level, SecurityLevel::HwTeeL1);

    assert_eq!(
        negotiate_playback(PlaybackRequest {
            widevine_installed: false,
            ..base
        }),
        Err(PolicyError::WidevineUnavailable)
    );
    assert_eq!(
        negotiate_playback(PlaybackRequest {
            key_system: KeySystem::ClearKey,
            ..base
        }),
        Err(PolicyError::UnsupportedKeySystem)
    );
    assert_eq!(
        negotiate_playback(PlaybackRequest {
            cdm_level: SecurityLevel::SwCdmL3,
            ..base
        }),
        Err(PolicyError::HardwareTeeRequired)
    );
    assert_eq!(
        negotiate_playback(PlaybackRequest {
            hdcp_state: HdcpState::Enabled(HdcpVersion::V1_4),
            ..base
        }),
        Err(PolicyError::HdcpType1Required)
    );

    let l3_cap = negotiate_playback(PlaybackRequest {
        cdm_level: SecurityLevel::SwCdmL3,
        resolution: ResolutionTier::FullHd1080p,
        ..base
    })
    .unwrap();
    assert_eq!(l3_cap.granted_resolution, ResolutionTier::Hd720p);
    assert_eq!(l3_cap.effective_level, SecurityLevel::SwCdmL3);
}

#[test]
fn cdm_sandbox_policy_enforces_least_privilege() {
    let clean = CdmSandboxPolicy {
        cdm_dir_read_only: true,
        allow_dri_render: true,
        allow_pipewire: true,
        allow_wayland: true,
        exposes_ssh: false,
        exposes_etc_shadow: false,
        exposes_sbctl_keys: false,
        exposes_host_root_rw: false,
    };
    assert_eq!(evaluate_cdm_sandbox(clean), Ok(()));
    assert_eq!(
        evaluate_cdm_sandbox(CdmSandboxPolicy {
            cdm_dir_read_only: false,
            ..clean
        }),
        Err(SandboxViolation::WritableCdmDir)
    );
    assert_eq!(
        evaluate_cdm_sandbox(CdmSandboxPolicy {
            exposes_host_root_rw: true,
            ..clean
        }),
        Err(SandboxViolation::WritableHostRoot)
    );
    assert_eq!(
        evaluate_cdm_sandbox(CdmSandboxPolicy {
            exposes_ssh: true,
            ..clean
        }),
        Err(SandboxViolation::SensitivePathExposed)
    );
    assert_eq!(
        evaluate_cdm_sandbox(CdmSandboxPolicy {
            exposes_etc_shadow: true,
            ..clean
        }),
        Err(SandboxViolation::SensitivePathExposed)
    );
    assert_eq!(
        evaluate_cdm_sandbox(CdmSandboxPolicy {
            exposes_sbctl_keys: true,
            ..clean
        }),
        Err(SandboxViolation::SensitivePathExposed)
    );
}
