//! Zero-assumption Kani formal proofs for `elysian-pnr-place` (`DAB-1441`).

use crate::model::{
    MAX_GRID_DIM, SiteKind, TileRect, coord_in_bounds, decode_finite_gpu_coord_q16,
    fixed_pin_preserved, rects_overlap, region_within_capacity, site_kind_matches,
};

#[kani::proof]
fn kani_coord_in_bounds_no_overflow() {
    let x: u32 = kani::any();
    let y: u32 = kani::any();
    let w: u32 = kani::any();
    let h: u32 = kani::any();
    let gw: u32 = kani::any();
    let gh: u32 = kani::any();

    if coord_in_bounds(x, y, w, h, gw, gh) {
        assert!(w > 0 && h > 0);
        assert!(x.checked_add(w).is_some());
        assert!(y.checked_add(h).is_some());
        assert!(x + w <= gw);
        assert!(y + h <= gh);
    }
}

#[kani::proof]
fn kani_rects_overlap_symmetric() {
    let a = TileRect {
        x: kani::any(),
        y: kani::any(),
        width: kani::any(),
        height: kani::any(),
    };
    let b = TileRect {
        x: kani::any(),
        y: kani::any(),
        width: kani::any(),
        height: kani::any(),
    };

    assert_eq!(rects_overlap(a, b), rects_overlap(b, a));
}

#[kani::proof]
fn kani_decode_gpu_f32_rejects_nan_inf_and_oob() {
    let bits: u32 = kani::any();
    let raw_bound: u32 = kani::any();
    let max_bound = raw_bound % (MAX_GRID_DIM + 1);

    let exp = (bits >> 23) & 0xFF;
    let sign = bits >> 31;
    let frac = bits & 0x007F_FFFF;

    let res = decode_finite_gpu_coord_q16(bits, max_bound);
    if exp == 0xFF {
        assert!(res.is_err());
    }
    if sign == 1 && (exp != 0 || frac != 0) && exp != 0xFF {
        assert!(res.is_err());
    }
    if let Ok(q) = res {
        let max_q16 = (max_bound as i32) << 16;
        assert!(q >= 0 && q <= max_q16);
    }
}

#[kani::proof]
fn kani_fixed_pin_and_site_kind_sound() {
    let fixed: bool = kani::any();
    let fx: u32 = kani::any();
    let fy: u32 = kani::any();
    let fslot: u16 = kani::any();
    let px: u32 = kani::any();
    let py: u32 = kani::any();
    let pslot: u16 = kani::any();

    if fixed && (fx != px || fy != py || fslot != pslot) {
        assert!(!fixed_pin_preserved(fixed, fx, fy, fslot, px, py, pslot));
    }

    let k_idx: u8 = kani::any();
    let s_idx: u8 = kani::any();
    let to_kind = |v: u8| match v % 5 {
        0 => SiteKind::Clb,
        1 => SiteKind::Bram,
        2 => SiteKind::Dsp,
        3 => SiteKind::Io,
        _ => SiteKind::ClockBuf,
    };
    let ck = to_kind(k_idx);
    let sk = to_kind(s_idx);
    assert_eq!(site_kind_matches(ck, sk), ck == sk);
}

#[kani::proof]
fn kani_region_capacity_no_overflow() {
    let used: u32 = kani::any();
    let add: u32 = kani::any();
    let cap: u32 = kani::any();

    if region_within_capacity(used, add, cap) {
        assert!(used.checked_add(add).is_some());
        assert!(used + add <= cap);
    }
}
