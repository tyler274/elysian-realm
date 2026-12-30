//! Integration tests for `elysian-dx12-runtime`.

use elysian_dx12_runtime::shader_cache::CacheEntryHeader;
use elysian_dx12_runtime::{
    AddonDisposition, AgilitySdkRequest, AtomicDx12Latch, BackendProfile, CACHE_HEADER_BYTES,
    CacheIndex, ColorSpace, DEFAULT_CACHE_ROOT, DirectScanoutMode, Dx12RuntimeError,
    DxilShaderModel, ExplicitSyncPacing, GpuBackendKind, HardwareGateStatus, HdrEotf,
    MAX_CACHE_ENTRY_BYTES, MAX_HDR_LUMINANCE_NITS, MAX_HDR_PRIMARY_COORD, MAX_VRR_REFRESH_HZ,
    VkHdrMetadataExt, VrrPacingRange, Vulkan13Features, WpColorMgmtSurface, WriteWatchHeapConfig,
    WriteWatchTracker, align_up_page, compute_frame_budget_ns, compute_pipeline_cache_key,
    decode_cache_header, encode_cache_header, format_cache_key_hex, negotiate_dx12_caps,
    plan_direct_scanout_pacing, sha256_bytes, validate_cache_key, validate_cache_root,
    validate_color_mgmt_surface, validate_hdr_metadata, validate_vrr_pacing,
};

fn bt2020_hdr_meta() -> VkHdrMetadataExt {
    VkHdrMetadataExt {
        primaries: [(35_400, 14_600), (8_500, 39_850), (6_550, 2_300)],
        white_point: (15_635, 16_450),
        max_luminance_nits: 1_000,
        min_luminance_millinits: 50,
        max_cll_nits: 1_000,
        max_fall_nits: 400,
        eotf: HdrEotf::St2084Pq,
    }
}

#[test]
fn display_vrr_hdr_and_direct_scanout_contracts() {
    let vrr = VrrPacingRange {
        min_hz: 48,
        max_hz: 240,
        target_hz: 120,
        enabled: true,
    };
    assert_eq!(validate_vrr_pacing(vrr), Ok(()));
    assert_eq!(compute_frame_budget_ns(120), Ok(8_333_333));
    assert_eq!(
        validate_vrr_pacing(VrrPacingRange {
            max_hz: MAX_VRR_REFRESH_HZ + 1,
            ..vrr
        }),
        Err(Dx12RuntimeError::InvalidVrrRange)
    );

    let meta = bt2020_hdr_meta();
    assert_eq!(validate_hdr_metadata(meta), Ok(()));
    assert_eq!(
        validate_hdr_metadata(VkHdrMetadataExt {
            white_point: (MAX_HDR_PRIMARY_COORD + 1, 10_000),
            ..meta
        }),
        Err(Dx12RuntimeError::InvalidHdrMetadata)
    );
    assert_eq!(
        validate_hdr_metadata(VkHdrMetadataExt {
            max_luminance_nits: MAX_HDR_LUMINANCE_NITS + 1,
            ..meta
        }),
        Err(Dx12RuntimeError::InvalidHdrMetadata)
    );
    assert_eq!(
        validate_hdr_metadata(VkHdrMetadataExt {
            max_fall_nits: 1_001,
            ..meta
        }),
        Err(Dx12RuntimeError::InvalidHdrMetadata)
    );

    let surface = WpColorMgmtSurface {
        color_space: ColorSpace::Bt2020Pq,
        eotf: HdrEotf::St2084Pq,
        sdr_white_nits: 203,
        max_luminance_nits: 1_000,
    };
    assert_eq!(validate_color_mgmt_surface(surface), Ok(()));
    assert_eq!(
        validate_color_mgmt_surface(WpColorMgmtSurface {
            color_space: ColorSpace::Srgb,
            ..surface
        }),
        Err(Dx12RuntimeError::InvalidColorManagement)
    );

    let sync = ExplicitSyncPacing {
        last_timeline_point: 4,
        next_timeline_point: 5,
        last_present_ns: 100,
        target_present_ns: 108,
        explicit_sync_supported: true,
    };
    let plan = plan_direct_scanout_pacing(sync, vrr, Some(meta), surface, 3, true).unwrap();
    assert_eq!(plan.mode, DirectScanoutMode::DirectScanout);
    assert!(plan.hdr_active);
    assert_eq!(plan.commit_timeline_point, 5);

    let fallback = plan_direct_scanout_pacing(
        ExplicitSyncPacing {
            explicit_sync_supported: false,
            ..sync
        },
        vrr,
        Some(meta),
        surface,
        3,
        true,
    )
    .unwrap();
    assert_eq!(fallback.mode, DirectScanoutMode::ComposedFallback);

    assert_eq!(
        plan_direct_scanout_pacing(
            ExplicitSyncPacing {
                next_timeline_point: 4,
                ..sync
            },
            vrr,
            Some(meta),
            surface,
            3,
            true,
        ),
        Err(Dx12RuntimeError::NonMonotonicSync)
    );
}

#[test]
fn write_watch_dirty_tracking_and_bounds() {
    assert_eq!(align_up_page(0), Ok(0));
    assert_eq!(align_up_page(1), Ok(4_096));
    assert_eq!(align_up_page(4_096), Ok(4_096));
    assert_eq!(
        align_up_page(u64::MAX),
        Err(Dx12RuntimeError::ArithmeticOverflow)
    );

    let mut tracker = WriteWatchTracker::new(WriteWatchHeapConfig {
        base_addr: 0x10_0000,
        total_pages: 16,
    })
    .unwrap();
    assert_eq!(tracker.mark_dirty_range(0, 5_000), Ok(2));
    assert_eq!(tracker.mark_dirty_range(4_096, 100), Ok(0));
    assert_eq!(tracker.dirty_page_count(), 2);
    assert_eq!(tracker.is_page_dirty(0), Ok(true));
    assert_eq!(tracker.is_page_dirty(1), Ok(true));
    assert_eq!(tracker.is_page_dirty(2), Ok(false));

    let mut out = Vec::new();
    assert_eq!(tracker.collect_dirty_pages(&mut out, 8, false), Ok(2));
    assert_eq!(out, vec![0, 1]);
    assert_eq!(tracker.dirty_page_count(), 2);

    out.clear();
    assert_eq!(tracker.collect_dirty_pages(&mut out, 8, true), Ok(2));
    assert_eq!(tracker.dirty_page_count(), 0);
    assert_eq!(
        tracker.mark_dirty_range(16 * 4_096, 1),
        Err(Dx12RuntimeError::InvalidHeapRange)
    );
    assert_eq!(
        tracker.collect_dirty_pages(&mut out, 0, true),
        Err(Dx12RuntimeError::InvalidDirtyBatch)
    );
}

#[test]
fn capability_negotiation_and_addon_mediation() {
    let base_vk = Vulkan13Features {
        ray_query: true,
        ray_tracing_pipeline: true,
        hdr_metadata: true,
        wp_color_management: true,
        device_fault: true,
        explicit_sync: true,
        max_rt_recursion_depth: 16,
    };
    let req = AgilitySdkRequest {
        sdk_version: 614,
        min_shader_model: DxilShaderModel { major: 6, minor: 6 },
        require_ray_tracing: true,
        requested_rt_recursion: 8,
        request_hdr: true,
    };

    let amd = BackendProfile {
        kind: GpuBackendKind::AmdRadeonIgpu,
        vendor_id: 0x1002,
        device_id: 0x13c0,
        max_shader_model: DxilShaderModel { major: 6, minor: 7 },
        vk_features: base_vk,
        opt_in_nvidia: false,
    };
    let amd_caps = negotiate_dx12_caps(amd, req).unwrap();
    assert_eq!(amd_caps.gate_status, HardwareGateStatus::Active);
    assert!(amd_caps.shader_model_supported);
    assert_eq!(amd_caps.ray_tracing.tier, 2);
    assert_eq!(amd_caps.ray_tracing.effective_recursion_depth, 8);
    assert_eq!(amd_caps.renodx, AddonDisposition::Enabled);
    assert_eq!(amd_caps.fsr_fg, AddonDisposition::Enabled);
    assert_eq!(amd_caps.streamline, AddonDisposition::DisabledUnsupported);
    assert_eq!(amd_caps.aftermath, AddonDisposition::DegradedFallback);

    let lvp = BackendProfile {
        kind: GpuBackendKind::Lavapipe,
        vendor_id: 0x10005,
        device_id: 0,
        max_shader_model: DxilShaderModel { major: 6, minor: 6 },
        vk_features: Vulkan13Features {
            ray_tracing_pipeline: false,
            hdr_metadata: false,
            ..base_vk
        },
        opt_in_nvidia: false,
    };
    let lvp_caps = negotiate_dx12_caps(lvp, req).unwrap();
    assert_eq!(lvp_caps.gate_status, HardwareGateStatus::FallbackEmulated);
    assert_eq!(lvp_caps.ray_tracing.tier, 1);
    assert!(!lvp_caps.hdr_enabled);
    assert_eq!(lvp_caps.renodx, AddonDisposition::DegradedFallback);
    assert_eq!(lvp_caps.fsr_fg, AddonDisposition::DegradedFallback);

    let nv_no_opt = BackendProfile {
        kind: GpuBackendKind::NvidiaRtx4090OptIn,
        vendor_id: 0x10DE,
        device_id: 0x2684,
        max_shader_model: DxilShaderModel { major: 6, minor: 8 },
        vk_features: base_vk,
        opt_in_nvidia: false,
    };
    assert_eq!(
        negotiate_dx12_caps(nv_no_opt, req),
        Err(Dx12RuntimeError::HardwareBlocked)
    );

    let nv_opt = BackendProfile {
        opt_in_nvidia: true,
        ..nv_no_opt
    };
    let nv_caps = negotiate_dx12_caps(nv_opt, req).unwrap();
    assert_eq!(nv_caps.gate_status, HardwareGateStatus::HardwareBlocked);
    assert_eq!(nv_caps.streamline, AddonDisposition::HardwareBlocked);
    assert_eq!(nv_caps.aftermath, AddonDisposition::HardwareBlocked);
}

#[test]
fn shader_cache_sha256_confinement_and_eviction() {
    let empty_hex = format_cache_key_hex(&sha256_bytes(b""));
    assert_eq!(
        empty_hex,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    let abc_hex = format_cache_key_hex(&sha256_bytes(b"abc"));
    assert_eq!(
        abc_hex,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(validate_cache_key(&abc_hex), Ok(()));
    assert_eq!(
        validate_cache_key(&abc_hex.to_ascii_uppercase()),
        Err(Dx12RuntimeError::InvalidCacheKey)
    );

    assert_eq!(validate_cache_root(DEFAULT_CACHE_ROOT), Ok(()));
    assert_eq!(
        validate_cache_root("/agents/elysian/host/cache/../tmp"),
        Err(Dx12RuntimeError::InvalidCacheRoot)
    );
    assert_eq!(
        validate_cache_root("/tmp/shaders"),
        Err(Dx12RuntimeError::InvalidCacheRoot)
    );
    assert_eq!(
        validate_cache_root("/agents/elysian/host/cache2/dx12"),
        Err(Dx12RuntimeError::InvalidCacheRoot)
    );

    let raw_hdr = encode_cache_header(CacheEntryHeader {
        version: 1,
        payload_len: 1_024,
        flags: 0x5,
    })
    .unwrap();
    assert_eq!(raw_hdr.len(), CACHE_HEADER_BYTES);
    let dec = decode_cache_header(&raw_hdr).unwrap();
    assert_eq!(dec.payload_len, 1_024);
    assert_eq!(dec.flags, 0x5);

    let mut bad_hdr = raw_hdr;
    bad_hdr[23] = 1;
    assert_eq!(
        decode_cache_header(&bad_hdr),
        Err(Dx12RuntimeError::InvalidCacheHeader)
    );
    assert_eq!(
        encode_cache_header(CacheEntryHeader {
            version: 1,
            payload_len: MAX_CACHE_ENTRY_BYTES + 1,
            flags: 0,
        }),
        Err(Dx12RuntimeError::CacheEntryTooLarge)
    );

    let k1 = compute_pipeline_cache_key(&sha256_bytes(b"vs0"), 0x1002, 0x13c0, 1, 1);
    let k2 = compute_pipeline_cache_key(&sha256_bytes(b"ps0"), 0x1002, 0x13c0, 1, 1);
    let k3 = compute_pipeline_cache_key(&sha256_bytes(b"cs0"), 0x1002, 0x13c0, 1, 1);
    let mut idx = CacheIndex::new(2, 1024).unwrap();
    idx.insert_or_touch(k1, 400).unwrap();
    idx.insert_or_touch(k2, 400).unwrap();
    assert!(idx.lookup(&k1).is_some());
    let ev = idx.insert_or_touch(k3, 400).unwrap();
    assert_eq!(ev.evicted_entries, 1);
    assert_eq!(ev.evicted_bytes, 400);
    assert!(idx.lookup(&k2).is_none());
    assert!(idx.lookup(&k1).is_some());
    assert!(idx.lookup(&k3).is_some());
    assert_eq!(idx.total_bytes(), 800);
}

#[test]
fn latch_fault_is_absorbing() {
    let latch = AtomicDx12Latch::new(2, 5);
    assert!(!latch.is_faulted());
    assert_eq!(latch.record_pipeline_compiled(), (2, 6, false));
    assert_eq!(latch.latch_fault(), (2, 6, true));
    assert_eq!(latch.record_pipeline_compiled(), (2, 7, true));
    assert_eq!(latch.advance_epoch(), (3, 7, true));
    assert!(latch.is_faulted());
}
