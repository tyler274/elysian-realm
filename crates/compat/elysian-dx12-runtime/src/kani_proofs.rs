//! Zero-`assume` Kani bounded model-checking proofs for `elysian-dx12-runtime`.

use crate::Dx12RuntimeError;
use crate::capabilities::{
    AddonDisposition, AddonKind, AgilitySdkRequest, BackendProfile, DxilShaderModel,
    GpuBackendKind, Vulkan13Features, mediate_addon, negotiate_dx12_caps,
};
use crate::display::{
    ColorSpace, ExplicitSyncPacing, HdrEotf, MAX_HDR_LUMINANCE_NITS, MAX_HDR_PRIMARY_COORD,
    MAX_VRR_REFRESH_HZ, VkHdrMetadataExt, VrrPacingRange, WpColorMgmtSurface,
    plan_direct_scanout_pacing, validate_hdr_metadata, validate_vrr_pacing,
};
use crate::latch::{DX12_EPOCH_MASK, pack_dx12_latch, unpack_dx12_latch};
use crate::shader_cache::{
    CACHE_FORMAT_VERSION, CACHE_HEADER_BYTES, MAX_CACHE_ENTRY_BYTES, decode_cache_header,
    encode_cache_header, is_lower_hex_byte,
};
use crate::write_watch::{PAGE_SIZE_BYTES, range_to_page_span};

#[kani::proof]
fn kani_vrr_and_hdr_metadata_bounds_sound() {
    let range = VrrPacingRange {
        min_hz: kani::any(),
        max_hz: kani::any(),
        target_hz: kani::any(),
        enabled: kani::any(),
    };
    if validate_vrr_pacing(range).is_ok() {
        assert!(range.min_hz > 0);
        assert!(range.max_hz >= range.min_hz);
        assert!(range.max_hz <= MAX_VRR_REFRESH_HZ);
        if range.enabled {
            assert!(range.target_hz >= range.min_hz && range.target_hz <= range.max_hz);
        }
    }

    let meta = VkHdrMetadataExt {
        primaries: [
            (kani::any(), kani::any()),
            (kani::any(), kani::any()),
            (kani::any(), kani::any()),
        ],
        white_point: (kani::any(), kani::any()),
        max_luminance_nits: kani::any(),
        min_luminance_millinits: kani::any(),
        max_cll_nits: kani::any(),
        max_fall_nits: kani::any(),
        eotf: HdrEotf::St2084Pq,
    };
    if validate_hdr_metadata(meta).is_ok() {
        assert!(meta.primaries[0].0 <= MAX_HDR_PRIMARY_COORD);
        assert!(meta.white_point.1 <= MAX_HDR_PRIMARY_COORD);
        assert!(meta.max_luminance_nits > 0 && meta.max_luminance_nits <= MAX_HDR_LUMINANCE_NITS);
        assert!(meta.min_luminance_millinits <= meta.max_luminance_nits * 1_000);
        assert!(meta.max_cll_nits <= meta.max_luminance_nits);
        assert!(meta.max_fall_nits <= meta.max_cll_nits);
    }
}

#[kani::proof]
fn kani_direct_scanout_pacing_monotonic() {
    let sync = ExplicitSyncPacing {
        last_timeline_point: kani::any(),
        next_timeline_point: kani::any(),
        last_present_ns: kani::any(),
        target_present_ns: kani::any(),
        explicit_sync_supported: kani::any(),
    };
    let vrr = VrrPacingRange {
        min_hz: 48,
        max_hz: 240,
        target_hz: 120,
        enabled: true,
    };
    let surface = WpColorMgmtSurface {
        color_space: ColorSpace::Bt2020Pq,
        eotf: HdrEotf::St2084Pq,
        sdr_white_nits: 203,
        max_luminance_nits: 1_000,
    };
    let images: u32 = kani::any();
    let fullscreen: bool = kani::any();
    if let Ok(plan) = plan_direct_scanout_pacing(sync, vrr, None, surface, images, fullscreen) {
        assert!(plan.commit_timeline_point > sync.last_timeline_point);
        assert!(plan.target_present_ns >= sync.last_present_ns);
        assert!((2..=8).contains(&plan.swapchain_images));
    }
}

#[kani::proof]
fn kani_write_watch_span_no_overflow() {
    let base_addr: u64 = kani::any();
    let offset: u64 = kani::any();
    let len: u64 = kani::any();
    let total_pages: usize = kani::any();
    if let Ok((start, end)) = range_to_page_span(base_addr, offset, len, total_pages) {
        assert!(base_addr % PAGE_SIZE_BYTES == 0);
        assert!(start <= end);
        assert!(end <= total_pages);
    }
}

#[kani::proof]
fn kani_addon_mediation_nvidia_blocked_without_opt_in() {
    let vk = Vulkan13Features {
        ray_query: kani::any(),
        ray_tracing_pipeline: kani::any(),
        hdr_metadata: kani::any(),
        wp_color_management: kani::any(),
        device_fault: kani::any(),
        explicit_sync: kani::any(),
        max_rt_recursion_depth: kani::any(),
    };
    let profile = BackendProfile {
        kind: GpuBackendKind::NvidiaRtx4090OptIn,
        vendor_id: 0x10DE,
        device_id: 0x2684,
        max_shader_model: DxilShaderModel { major: 6, minor: 8 },
        vk_features: vk,
        opt_in_nvidia: false,
    };
    let req = AgilitySdkRequest {
        sdk_version: 614,
        min_shader_model: DxilShaderModel { major: 6, minor: 6 },
        require_ray_tracing: true,
        requested_rt_recursion: 4,
        request_hdr: true,
    };
    assert_eq!(
        negotiate_dx12_caps(profile, req),
        Err(Dx12RuntimeError::HardwareBlocked)
    );
    assert_eq!(
        mediate_addon(AddonKind::Streamline, profile.kind, vk, false),
        AddonDisposition::HardwareBlocked
    );
    assert_eq!(
        mediate_addon(AddonKind::Aftermath, profile.kind, vk, false),
        AddonDisposition::HardwareBlocked
    );
}

#[kani::proof]
fn kani_cache_key_hex_confinement() {
    let b: u8 = kani::any();
    let ok = is_lower_hex_byte(b);
    if ok {
        assert!((b >= b'0' && b <= b'9') || (b >= b'a' && b <= b'f'));
        assert!(b != b'/' && b != b'.' && b != b'\\' && b != 0);
    }
}

#[kani::proof]
fn kani_cache_header_roundtrip_bounded() {
    let version: u32 = kani::any();
    let payload_len: u32 = kani::any();
    let flags: u32 = kani::any();
    let hdr = crate::shader_cache::CacheEntryHeader {
        version,
        payload_len,
        flags,
    };
    if let Ok(encoded) = encode_cache_header(hdr) {
        let decoded = decode_cache_header(&encoded).unwrap();
        assert_eq!(decoded.version, CACHE_FORMAT_VERSION);
        assert!(decoded.payload_len <= MAX_CACHE_ENTRY_BYTES);
        assert_eq!(decoded.payload_len, payload_len);
        assert_eq!(decoded.flags, flags);
    }
}

#[kani::proof]
fn kani_dx12_latch_fault_absorbing() {
    let epoch: u32 = kani::any();
    let compiled: u32 = kani::any();
    let faulted: bool = kani::any();
    let word = pack_dx12_latch(epoch, compiled, faulted);
    let (e2, c2, f2) = unpack_dx12_latch(word);
    assert_eq!(e2, epoch & DX12_EPOCH_MASK);
    assert_eq!(c2, compiled);
    assert_eq!(f2, faulted);
    let raw_fault = pack_dx12_latch(epoch, compiled, true);
    let (_, _, f3) = unpack_dx12_latch(raw_fault);
    assert!(f3);
    let _ = CACHE_HEADER_BYTES;
}
