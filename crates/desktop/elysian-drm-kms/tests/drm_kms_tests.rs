//! Miri-safe integration tests for `elysian-drm-kms`.

use elysian_drm_kms::{
    AtomicCommitPlan, AtomicCommitPlanner, ColorSpace, CommitFlags, CrtcCommit,
    DirectScanoutDecision, DisplayMode, DrmFourcc, DrmModifier, FormatModifierEntry,
    FramebufferSpec, Hdr10Metadata, KmsError, KmsPlane, MAX_EDID_BYTES, MAX_KMS_CRTC,
    MAX_KMS_PLANES, MAX_SYNCOBJS, OutputPlacement, PlaneAllocationRequest, PlaneKind, Rect,
    ScanoutRejectReason, SurfaceCandidate, SyncobjPoint, SyncobjRegistry, TimelineSyncobj,
    VrrConfig, allocate_planes_for_crtc, compute_dpi, negotiate_format_modifier, parse_edid,
    plan_vrr_frame, solve_direct_scanout, validate_monitor_layout,
};

fn mode_4k60() -> DisplayMode {
    DisplayMode {
        width: 3840,
        height: 2160,
        refresh_mhz: 60_000,
        interlaced: false,
    }
}

fn mode_1440p144() -> DisplayMode {
    DisplayMode {
        width: 2560,
        height: 1440,
        refresh_mhz: 144_000,
        interlaced: false,
    }
}

fn sample_hdr10() -> Hdr10Metadata {
    Hdr10Metadata {
        primaries_r: (34_000, 16_000),
        primaries_g: (13_250, 34_500),
        primaries_b: (7_500, 3_000),
        white_point: (15_635, 16_450),
        max_mastering_nits: 1_000,
        min_mastering_0_0001_nits: 50,
        max_cll_nits: 1_000,
        max_fall_nits: 400,
    }
}

fn sample_fb(
    id: u32,
    mode: DisplayMode,
    fourcc: DrmFourcc,
    modifier: DrmModifier,
) -> FramebufferSpec {
    FramebufferSpec {
        id,
        width: mode.width,
        height: mode.height,
        stride_bytes: mode.width * fourcc.primary_bpp(),
        fourcc,
        modifier,
        opaque: true,
        protected: false,
        color_space: ColorSpace::Srgb,
        explicit_fence: None,
    }
}

fn sample_plane(plane_id: u32, kind: PlaneKind, mask: u32, hdr10: bool) -> KmsPlane {
    KmsPlane {
        plane_id,
        kind,
        possible_crtcs_mask: mask,
        supported_formats: vec![
            FormatModifierEntry {
                fourcc: DrmFourcc::Xrgb8888,
                modifier: DrmModifier::LINEAR,
            },
            FormatModifierEntry {
                fourcc: DrmFourcc::Xrgb8888,
                modifier: DrmModifier::AMD_GFX11_TILE,
            },
            FormatModifierEntry {
                fourcc: DrmFourcc::Argb8888,
                modifier: DrmModifier::LINEAR,
            },
            FormatModifierEntry {
                fourcc: DrmFourcc::Xrgb2101010,
                modifier: DrmModifier::AMD_GFX11_TILE,
            },
        ],
        supports_scaling: false,
        supports_rotation: false,
        supports_hdr10: hdr10,
        supports_protected: false,
    }
}

fn build_synthetic_edid(with_cta_hdr10: bool) -> Vec<u8> {
    let mut base = [0u8; 128];
    base[0..8].copy_from_slice(&[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]);
    // PNP vendor "ELY": E=5 (00101), L=12 (01100), Y=25 (11001).
    let vendor_raw: u16 = (5 << 10) | (12 << 5) | 25;
    base[8..10].copy_from_slice(&vendor_raw.to_be_bytes());
    base[10..12].copy_from_slice(&0x1234u16.to_le_bytes());
    base[12..16].copy_from_slice(&0x0000_0042u32.to_le_bytes());
    base[21] = 60; // 600 mm
    base[22] = 34; // 340 mm

    // DTD0: 1920x1080@60 Hz (h_total=2200, v_total=1125, pclk=148.5 MHz = 14850 * 10kHz).
    let pclk: u16 = 14_850;
    base[54..56].copy_from_slice(&pclk.to_le_bytes());
    base[56] = (1920u16 & 0xff) as u8;
    base[57] = (280u16 & 0xff) as u8;
    base[58] = ((((1920u16 >> 8) & 0x0f) << 4) | ((280u16 >> 8) & 0x0f)) as u8;
    base[59] = (1080u16 & 0xff) as u8;
    base[60] = (45u16 & 0xff) as u8;
    base[61] = ((((1080u16 >> 8) & 0x0f) << 4) | ((45u16 >> 8) & 0x0f)) as u8;
    base[71] = 0x00;

    // Range limits descriptor at slot 1 (48..144 Hz).
    let d1 = &mut base[72..90];
    d1[0..4].copy_from_slice(&[0x00, 0x00, 0x00, 0xfd]);
    d1[5] = 48;
    d1[6] = 144;

    if with_cta_hdr10 {
        base[126] = 1;
    }
    let sum = base[..127].iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    base[127] = sum.wrapping_neg();

    let mut out = base.to_vec();
    if with_cta_hdr10 {
        let mut ext = [0u8; 128];
        ext[0] = 0x02; // CTA-861
        ext[1] = 0x03; // Revision 3
        ext[2] = 0x08; // DTD offset after 4-byte data block
        ext[4] = (7 << 5) | 3; // Extended tag, length 3
        ext[5] = 0x06; // HDR Static Metadata Data Block
        ext[6] = 1 << 2; // SMPTE ST 2084 PQ
        ext[7] = 0x01; // Static metadata type 1
        let ext_sum = ext[..127].iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        ext[127] = ext_sum.wrapping_neg();
        out.extend_from_slice(&ext);
    }
    out
}

#[test]
fn format_modifier_negotiation_prefers_tiled_and_ignores_invalid() {
    let linear = FormatModifierEntry {
        fourcc: DrmFourcc::Xrgb8888,
        modifier: DrmModifier::LINEAR,
    };
    let tiled = FormatModifierEntry {
        fourcc: DrmFourcc::Xrgb8888,
        modifier: DrmModifier::AMD_GFX11_TILE,
    };
    let invalid = FormatModifierEntry {
        fourcc: DrmFourcc::Xrgb8888,
        modifier: DrmModifier::INVALID,
    };
    assert_eq!(
        negotiate_format_modifier(&[invalid, linear, tiled], &[invalid, linear, tiled], true),
        Some(tiled)
    );
    assert_eq!(
        negotiate_format_modifier(&[invalid, linear, tiled], &[linear, tiled], false),
        Some(linear)
    );
    assert_eq!(
        negotiate_format_modifier(&[invalid], &[invalid], true),
        None
    );
}

#[test]
fn framebuffer_validation_rejects_bad_stride_and_overflow() {
    let mode = mode_4k60();
    let mut fb = sample_fb(1, mode, DrmFourcc::Xrgb8888, DrmModifier::LINEAR);
    assert!(fb.validate().is_ok());
    fb.stride_bytes -= 4;
    assert_eq!(fb.validate(), Err(KmsError::InvalidFramebuffer));

    fb.stride_bytes = u32::MAX;
    fb.width = 2;
    fb.height = 2;
    assert_eq!(fb.validate(), Err(KmsError::Overflow));

    fb.modifier = DrmModifier::INVALID;
    assert_eq!(fb.validate(), Err(KmsError::UnsupportedModifier));
}

#[test]
fn edid_parsing_dpi_hdr10_and_layout() {
    let raw = build_synthetic_edid(true);
    let info = parse_edid(&raw).expect("valid synthetic EDID");
    assert_eq!(&info.vendor_id, b"ELY");
    assert_eq!(info.product_code, 0x1234);
    assert_eq!(info.serial_number, 0x42);
    assert_eq!(info.width_mm, 600);
    assert_eq!(info.height_mm, 340);
    assert_eq!(info.preferred_mode.width, 1920);
    assert_eq!(info.preferred_mode.height, 1080);
    assert_eq!(info.preferred_mode.refresh_mhz, 60_000);
    assert_eq!(info.vrr_min_hz, Some(48));
    assert_eq!(info.vrr_max_hz, Some(144));
    assert!(info.supports_hdr10);

    assert_eq!(compute_dpi(1920, 1080, 600, 340), Some((81, 80)));
    assert_eq!(compute_dpi(1920, 1080, 0, 340), None);

    let mut bad = raw.clone();
    bad[127] ^= 0xff;
    assert_eq!(parse_edid(&bad), Err(KmsError::InvalidEdid));
    assert_eq!(
        parse_edid(&[0u8; MAX_EDID_BYTES + 128]),
        Err(KmsError::InvalidEdid)
    );

    let hdr = sample_hdr10();
    assert!(hdr.validate().is_ok());
    let bytes = hdr.to_infoframe_bytes();
    assert_eq!(bytes.len(), 24);
    assert_eq!(u16::from_le_bytes([bytes[16], bytes[17]]), 1_000);
    assert_eq!(u16::from_le_bytes([bytes[22], bytes[23]]), 400);

    let mut bad_hdr = hdr;
    bad_hdr.max_fall_nits = 1_500;
    assert_eq!(bad_hdr.validate(), Err(KmsError::InvalidHdrMetadata));

    let m1 = mode_4k60();
    let m2 = mode_1440p144();
    let valid_layout = [
        OutputPlacement {
            crtc_id: 1,
            x: 0,
            y: 0,
            mode: m1,
            scale_permille: 2_000, // logical 1920x1080
            hdr10: Some(hdr),
        },
        OutputPlacement {
            crtc_id: 2,
            x: 1920,
            y: 0,
            mode: m2,
            scale_permille: 1_000,
            hdr10: None,
        },
    ];
    assert!(validate_monitor_layout(&valid_layout).is_ok());

    let mut overlap = valid_layout;
    overlap[1].x = 1919;
    assert_eq!(
        validate_monitor_layout(&overlap),
        Err(KmsError::OverlappingOutputs)
    );

    let mut dup = valid_layout;
    dup[1].crtc_id = 1;
    assert_eq!(validate_monitor_layout(&dup), Err(KmsError::DuplicateId));
}

#[test]
fn direct_scanout_and_plane_allocation() {
    let mode = mode_4k60();
    let plane = sample_plane(10, PlaneKind::Primary, 0b01, true);
    let fb = sample_fb(1, mode, DrmFourcc::Xrgb2101010, DrmModifier::AMD_GFX11_TILE);
    let full = Rect {
        x: 0,
        y: 0,
        width: mode.width,
        height: mode.height,
    };
    let mut candidate = SurfaceCandidate {
        fb: FramebufferSpec {
            color_space: ColorSpace::Bt2020Pq,
            ..fb
        },
        src: full,
        dst: full,
        is_fullscreen: true,
        has_overlay_above: false,
        rotated: false,
        alpha_blended: false,
    };
    assert_eq!(
        solve_direct_scanout(&plane, &mode, true, &candidate),
        DirectScanoutDecision::Eligible {
            plane_id: 10,
            modifier: DrmModifier::AMD_GFX11_TILE,
        }
    );
    assert_eq!(
        solve_direct_scanout(&plane, &mode, false, &candidate),
        DirectScanoutDecision::FallbackToComposite(ScanoutRejectReason::HdrUnsupported)
    );
    candidate.has_overlay_above = true;
    assert_eq!(
        solve_direct_scanout(&plane, &mode, true, &candidate),
        DirectScanoutDecision::FallbackToComposite(ScanoutRejectReason::OccludedByOverlay)
    );
    candidate.has_overlay_above = false;
    candidate.rotated = true;
    assert_eq!(
        solve_direct_scanout(&plane, &mode, true, &candidate),
        DirectScanoutDecision::FallbackToComposite(ScanoutRejectReason::RotationUnsupported)
    );

    let cursor_plane = sample_plane(11, PlaneKind::Cursor, 0b01, false);
    let overlay_plane = sample_plane(12, PlaneKind::Overlay, 0b01, false);
    let primary_fb = sample_fb(2, mode, DrmFourcc::Xrgb8888, DrmModifier::LINEAR);
    let cursor_fb = FramebufferSpec {
        id: 3,
        width: 64,
        height: 64,
        stride_bytes: 256,
        fourcc: DrmFourcc::Argb8888,
        modifier: DrmModifier::LINEAR,
        opaque: false,
        protected: false,
        color_space: ColorSpace::Srgb,
        explicit_fence: None,
    };
    let overlay_fb = FramebufferSpec {
        id: 4,
        width: 1280,
        height: 720,
        stride_bytes: 1280 * 4,
        fourcc: DrmFourcc::Xrgb8888,
        modifier: DrmModifier::AMD_GFX11_TILE,
        opaque: true,
        protected: false,
        color_space: ColorSpace::Srgb,
        explicit_fence: None,
    };
    let req = PlaneAllocationRequest {
        crtc_id: 100,
        crtc_index: 0,
        mode,
        hdr10_active: false,
        primary_fb,
        cursor_fb: Some((
            cursor_fb,
            Rect {
                x: 20,
                y: 20,
                width: 64,
                height: 64,
            },
        )),
        overlay_fbs: vec![(
            overlay_fb,
            Rect {
                x: 100,
                y: 100,
                width: 1280,
                height: 720,
            },
        )],
    };
    let assigned = allocate_planes_for_crtc(&[plane, cursor_plane, overlay_plane], &[], &req)
        .expect("planes allocate");
    assert_eq!(assigned.len(), 3);
    assert_eq!(assigned[0].plane_id, 10);
    assert_eq!(assigned[1].plane_id, 12);
    assert_eq!(assigned[2].plane_id, 11);
}

#[test]
fn vrr_pacer_handles_fixed_clamped_and_lfc() {
    let cfg = VrrConfig {
        enabled: true,
        min_refresh_mhz: 48_000,
        max_refresh_mhz: 144_000,
        lfc_supported: true,
        safety_margin_ns: 500_000,
    };
    let p_mid = plan_vrr_frame(&cfg, 144_000, 1_000_000, 10_000_000, true).expect("mid");
    assert!(!p_mid.used_lfc);
    assert_eq!(p_mid.multiplier, 1);
    assert_eq!(p_mid.target_frame_ns, 10_000_000);
    assert_eq!(p_mid.flip_before_ns, 10_500_000);
    assert!(p_mid.tearing_allowed);

    let p_lfc = plan_vrr_frame(&cfg, 144_000, 0, 35_000_000, false).expect("lfc");
    assert!(p_lfc.used_lfc);
    assert_eq!(p_lfc.multiplier, 2);
    assert_eq!(p_lfc.target_frame_ns, 17_500_000);

    let fixed_cfg = VrrConfig {
        enabled: false,
        ..cfg
    };
    let p_fix = plan_vrr_frame(&fixed_cfg, 60_000, 0, 35_000_000, true).expect("fixed");
    assert!(!p_fix.used_lfc);
    assert!(!p_fix.tearing_allowed);
    assert_eq!(p_fix.multiplier, 1);
}

#[test]
fn syncobj_timeline_and_registry_capacity() {
    let mut tl = TimelineSyncobj::new(7);
    assert!(tl.submit(5).is_ok());
    assert_eq!(tl.pending_delta(), 5);
    assert_eq!(tl.submit(4), Err(KmsError::TimelineRegression));
    assert!(tl.signal(3).is_ok());
    assert!(tl.is_signaled(3));
    assert!(!tl.is_signaled(4));
    assert!(tl.signal(3).is_ok());
    assert_eq!(tl.signal(2), Err(KmsError::TimelineRegression));

    let mut reg = SyncobjRegistry::new();
    for h in 1..=(MAX_SYNCOBJS as u32) {
        assert!(reg.register(h).is_ok());
    }
    assert_eq!(
        reg.register((MAX_SYNCOBJS as u32) + 1),
        Err(KmsError::LimitExceeded)
    );
    assert_eq!(reg.register(1), Err(KmsError::DuplicateId));
}

#[test]
fn atomic_commit_planner_enforces_test_only_modeset_and_fences() {
    let mut planner = AtomicCommitPlanner::new();
    let mut syncobjs = SyncobjRegistry::new();
    syncobjs.register(1).expect("in fence");
    syncobjs.register(2).expect("out fence");
    syncobjs
        .signal(SyncobjPoint {
            handle: 1,
            point: 10,
        })
        .expect("signal in");

    let mode = mode_4k60();
    planner
        .register_plane(sample_plane(10, PlaneKind::Primary, 0b01, false))
        .expect("register primary");

    let fb = sample_fb(1, mode, DrmFourcc::Xrgb8888, DrmModifier::AMD_GFX11_TILE);
    let full = Rect {
        x: 0,
        y: 0,
        width: mode.width,
        height: mode.height,
    };
    let make_plan = |flags: CommitFlags, in_pt: u64, out_pt: u64| AtomicCommitPlan {
        flags,
        in_fences: vec![SyncobjPoint {
            handle: 1,
            point: in_pt,
        }],
        crtcs: vec![CrtcCommit {
            crtc_id: 100,
            crtc_index: 0,
            active: true,
            mode,
            hdr10: None,
            vrr: None,
            desired_frame_ns: 0,
            now_ns: 0,
            planes: vec![elysian_drm_kms::PlaneAssignment {
                plane_id: 10,
                crtc_id: 100,
                fb,
                src: full,
                dst: full,
                zpos: 0,
                rotated: false,
                alpha_blended: false,
            }],
            out_fence_syncobj: Some(SyncobjPoint {
                handle: 2,
                point: out_pt,
            }),
        }],
    };

    // Unsignaled acquire fence rejected.
    let err = planner.validate_and_commit(
        &make_plan(
            CommitFlags {
                allow_modeset: true,
                ..Default::default()
            },
            11,
            1,
        ),
        &mut syncobjs,
    );
    assert_eq!(err, Err(KmsError::FenceNotReady));

    // Modeset rejected when allow_modeset is false.
    let err = planner.validate_and_commit(&make_plan(CommitFlags::default(), 10, 1), &mut syncobjs);
    assert_eq!(err, Err(KmsError::ModesetRequired));

    // test_only validates without mutating planner or syncobj state.
    let receipt = planner
        .validate_and_commit(
            &make_plan(
                CommitFlags {
                    test_only: true,
                    allow_modeset: true,
                    ..Default::default()
                },
                10,
                5,
            ),
            &mut syncobjs,
        )
        .expect("test_only commit");
    assert!(!receipt.applied);
    assert!(receipt.modeset_performed);
    assert_eq!(planner.committed_count(), 0);
    assert_eq!(planner.crtc_mode(100), None);

    // Real commit succeeds and submits out-fence point 5.
    let receipt = planner
        .validate_and_commit(
            &make_plan(
                CommitFlags {
                    allow_modeset: true,
                    ..Default::default()
                },
                10,
                5,
            ),
            &mut syncobjs,
        )
        .expect("real commit");
    assert!(receipt.applied);
    assert_eq!(receipt.sequence, 1);
    assert_eq!(planner.committed_count(), 1);
    assert_eq!(planner.crtc_mode(100), Some(mode));

    // Regressing out-fence point rejected cleanly without mutating sequence.
    let err = planner.validate_and_commit(&make_plan(CommitFlags::default(), 10, 4), &mut syncobjs);
    assert_eq!(err, Err(KmsError::TimelineRegression));
    assert_eq!(planner.committed_count(), 1);

    assert_eq!(MAX_KMS_CRTC, 8);
    assert_eq!(MAX_KMS_PLANES, 32);
}
