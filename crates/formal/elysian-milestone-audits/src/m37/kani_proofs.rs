//! Bounded Kani proofs for `elysian-m37-audit` (zero `kani::assume`).

use crate::m37::checks::{
    MAX_FDS_PER_MSG, MAX_MSG_BYTES, MAX_POD_BYTES, MAX_POD_DEPTH, RATIO_MAX_Q16, RATIO_MIN_Q16,
    check_alsa_ptr_delta_wrap, check_mixer_and_dll_bounds, check_pw_header_and_fd_budget,
    check_spa_pod_envelope,
};

#[kani::proof]
fn kani_pw_header_fd_fail_closed() {
    let size: u32 = kani::any();
    let n_fds: u32 = kani::any();
    let existing: usize = kani::any();
    let fd: i32 = kani::any();
    if check_pw_header_and_fd_budget(size, n_fds, existing, fd).is_ok() {
        assert!(size <= MAX_MSG_BYTES);
        assert!(n_fds <= MAX_FDS_PER_MSG);
        assert!(existing < MAX_FDS_PER_MSG as usize);
        assert!(fd >= 0);
    }
}

#[kani::proof]
fn kani_spa_pod_envelope_fail_closed() {
    let depth: usize = kani::any();
    let byte_len: usize = kani::any();
    let aligned: bool = kani::any();
    let pad_zero: bool = kani::any();
    if check_spa_pod_envelope(depth, byte_len, aligned, pad_zero).is_ok() {
        assert!(depth < MAX_POD_DEPTH);
        assert!(byte_len <= MAX_POD_BYTES);
        assert!(aligned);
        assert!(pad_zero);
    }
}

#[kani::proof]
fn kani_alsa_ptr_wrap_in_bounds() {
    let boundary: u64 = kani::any();
    let ptr: u64 = kani::any();
    let delta: u64 = kani::any();
    if let Ok(next) = check_alsa_ptr_delta_wrap(ptr, delta, boundary) {
        assert!(boundary > 0 && boundary <= (i64::MAX as u64));
        assert!(next < boundary);
    }
}

#[kani::proof]
fn kani_mixer_dll_bounds_sound() {
    let gain_ok: bool = kani::any();
    let sample_ok: bool = kani::any();
    let taps: u16 = kani::any();
    let ratio: i64 = kani::any();
    if check_mixer_and_dll_bounds(gain_ok, sample_ok, taps, ratio).is_ok() {
        assert!(gain_ok && sample_ok);
        assert!(taps >= 4 && taps <= 64 && (taps & 1) == 0);
        assert!(ratio >= RATIO_MIN_Q16 && ratio <= RATIO_MAX_Q16);
    }
}
