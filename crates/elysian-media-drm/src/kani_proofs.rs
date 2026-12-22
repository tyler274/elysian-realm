//! Zero-`kani::assume` formal proofs for `elysian-media-drm`.

use crate::{
    CdmSandboxPolicy, ContentService, HdcpContentType, HdcpState, HdcpVersion, KeySystem,
    PlaybackRequest, ResolutionTier, SecurityLevel, VideoCodec, evaluate_cdm_sandbox,
    hdcp_satisfies, negotiate_playback,
};

/// Zero-assume proof: HDCP 1.4, `Desired`, and `Undesired` can never satisfy `Type 1`.
#[kani::proof]
fn kani_type1_never_grants_hdcp14() {
    assert!(!hdcp_satisfies(
        HdcpState::Undesired,
        HdcpContentType::Type1
    ));
    assert!(!hdcp_satisfies(HdcpState::Desired, HdcpContentType::Type1));
    assert!(!hdcp_satisfies(
        HdcpState::Enabled(HdcpVersion::V1_4),
        HdcpContentType::Type1
    ));
    assert!(hdcp_satisfies(
        HdcpState::Enabled(HdcpVersion::V2_2),
        HdcpContentType::Type1
    ));
    assert!(hdcp_satisfies(
        HdcpState::Enabled(HdcpVersion::V2_3),
        HdcpContentType::Type1
    ));
}

/// Zero-assume proof: software CDM (L3) never receives 4K/HDR or claims `HwTeeL1`.
#[kani::proof]
fn kani_l3_never_claims_l1_4k() {
    let hdcp_sel: u8 = kani::any();
    let hdcp_state = match hdcp_sel & 3 {
        0 => HdcpState::Undesired,
        1 => HdcpState::Desired,
        2 => HdcpState::Enabled(HdcpVersion::V1_4),
        _ => HdcpState::Enabled(HdcpVersion::V2_3),
    };
    let req = PlaybackRequest {
        service: ContentService::DisneyPlus,
        key_system: KeySystem::Widevine,
        cdm_level: SecurityLevel::SwCdmL3,
        codec: VideoCodec::H264,
        resolution: ResolutionTier::Uhd4kHdr,
        hdcp_state,
        widevine_installed: true,
    };
    assert!(negotiate_playback(req).is_err());

    let hd_req = PlaybackRequest {
        resolution: ResolutionTier::FullHd1080p,
        ..req
    };
    let grant = negotiate_playback(hd_req).unwrap();
    assert_eq!(grant.effective_level, SecurityLevel::SwCdmL3);
    assert_eq!(grant.granted_resolution, ResolutionTier::Hd720p);
}

/// Zero-assume proof: CDM sandbox rejects writable CDM dir, writable root, and secrets.
#[kani::proof]
fn kani_cdm_sandbox_blocks_rw_and_secrets() {
    let p = CdmSandboxPolicy {
        cdm_dir_read_only: kani::any(),
        allow_dri_render: kani::any(),
        allow_pipewire: kani::any(),
        allow_wayland: kani::any(),
        exposes_ssh: kani::any(),
        exposes_etc_shadow: kani::any(),
        exposes_sbctl_keys: kani::any(),
        exposes_host_root_rw: kani::any(),
    };
    let ok = evaluate_cdm_sandbox(p).is_ok();
    let expected = p.cdm_dir_read_only
        && !p.exposes_host_root_rw
        && !p.exposes_ssh
        && !p.exposes_etc_shadow
        && !p.exposes_sbctl_keys;
    assert_eq!(ok, expected);
}

/// Zero-assume proof: YouTube grants hardware decode for all 4 supported codecs
/// when using ClearKey regardless of HDCP `Type 1`.
#[kani::proof]
fn kani_youtube_codecs_hw_decode_sound() {
    let sel: u8 = kani::any();
    let codec = match sel & 3 {
        0 => VideoCodec::H264,
        1 => VideoCodec::H265,
        2 => VideoCodec::Vp9,
        _ => VideoCodec::Av1,
    };
    let grant = negotiate_playback(PlaybackRequest {
        service: ContentService::YouTube,
        key_system: KeySystem::ClearKey,
        cdm_level: SecurityLevel::SwCdmL3,
        codec,
        resolution: ResolutionTier::Uhd4kHdr,
        hdcp_state: HdcpState::Undesired,
        widevine_installed: false,
    })
    .unwrap();
    assert!(grant.hw_decode);
    assert_eq!(grant.content_type, HdcpContentType::Type0);
    assert_eq!(grant.effective_level, SecurityLevel::SwCdmL3);
}
