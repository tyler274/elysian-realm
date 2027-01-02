//! Zero-`kani::assume` bounded model-checking proofs for `elysian-drm-kms`.

use crate::edid::{Hdr10Metadata, compute_dpi};
use crate::plane::Rect;
use crate::sync::TimelineSyncobj;
use crate::vrr::{MAX_LFC_MULTIPLIER, VrrConfig, plan_vrr_frame};

#[kani::proof]
fn kani_rect_fits_within_no_overflow() {
    let rect = Rect {
        x: kani::any(),
        y: kani::any(),
        width: kani::any(),
        height: kani::any(),
    };
    let bounds_w: u32 = kani::any();
    let bounds_h: u32 = kani::any();
    let fits = rect.fits_within(bounds_w, bounds_h);
    if rect.x < 0 || rect.y < 0 {
        assert!(!fits);
    } else if fits {
        let x1 = i64::from(rect.x) + i64::from(rect.width);
        let y1 = i64::from(rect.y) + i64::from(rect.height);
        assert!(x1 <= i64::from(bounds_w));
        assert!(y1 <= i64::from(bounds_h));
    }
}

#[kani::proof]
fn kani_timeline_syncobj_monotonic_and_idempotent() {
    let handle: u32 = kani::any();
    let p1: u64 = kani::any();
    let p2: u64 = kani::any();
    let mut tl = TimelineSyncobj::new(handle);

    assert!(tl.signal(p1).is_ok());
    assert_eq!(tl.signaled_point, p1);
    assert!(tl.is_signaled(p1));
    assert!(tl.signal(p1).is_ok());
    assert_eq!(tl.signaled_point, p1);

    let res = tl.signal(p2);
    if p2 < p1 {
        assert!(res.is_err());
        assert_eq!(tl.signaled_point, p1);
    } else {
        assert!(res.is_ok());
        assert_eq!(tl.signaled_point, p2);
        assert!(tl.submitted_max_point >= tl.signaled_point);
    }
}

#[kani::proof]
fn kani_vrr_plan_deadline_bounded() {
    let min_mhz = u32::from(kani::any::<u16>()) * 10;
    let max_mhz = u32::from(kani::any::<u16>()) * 10;
    let base_mhz = u32::from(kani::any::<u16>()) * 10;
    let cfg = VrrConfig {
        enabled: kani::any(),
        min_refresh_mhz: min_mhz,
        max_refresh_mhz: max_mhz,
        lfc_supported: kani::any(),
        safety_margin_ns: kani::any(),
    };
    let now_ns: u64 = kani::any();
    let desired_ns: u64 = kani::any();
    let allow_tearing: bool = kani::any();

    if let Ok(plan) = plan_vrr_frame(&cfg, base_mhz, now_ns, desired_ns, allow_tearing) {
        assert!(plan.multiplier >= 1 && plan.multiplier <= MAX_LFC_MULTIPLIER);
        assert!(plan.flip_before_ns <= plan.vblank_deadline_ns);
        if !cfg.enabled {
            assert!(!plan.used_lfc);
            assert_eq!(plan.multiplier, 1);
            assert!(!plan.tearing_allowed);
        }
    }
}

#[kani::proof]
fn kani_hdr10_infoframe_len_and_bounds() {
    let meta = Hdr10Metadata {
        primaries_r: (kani::any(), kani::any()),
        primaries_g: (kani::any(), kani::any()),
        primaries_b: (kani::any(), kani::any()),
        white_point: (kani::any(), kani::any()),
        max_mastering_nits: kani::any(),
        min_mastering_0_0001_nits: kani::any(),
        max_cll_nits: kani::any(),
        max_fall_nits: kani::any(),
    };
    if meta.validate().is_ok() {
        assert!(meta.primaries_r.0 <= 50_000 && meta.primaries_r.1 <= 50_000);
        assert!(meta.max_mastering_nits >= 1 && meta.max_mastering_nits <= 10_000);
        assert!(meta.max_cll_nits <= 10_000);
        assert!(meta.max_fall_nits <= meta.max_cll_nits);
        let bytes = meta.to_infoframe_bytes();
        assert_eq!(bytes.len(), 24);
        assert_eq!(
            u16::from_le_bytes([bytes[20], bytes[21]]),
            meta.max_cll_nits
        );
        assert_eq!(
            u16::from_le_bytes([bytes[22], bytes[23]]),
            meta.max_fall_nits
        );
    }
}

#[kani::proof]
fn kani_dpi_never_panics_or_div_zero() {
    let w: u32 = kani::any();
    let h: u32 = kani::any();
    let w_mm: u16 = kani::any();
    let h_mm: u16 = kani::any();
    let dpi = compute_dpi(w, h, w_mm, h_mm);
    if w_mm == 0 || h_mm == 0 {
        assert!(dpi.is_none());
    }
}
