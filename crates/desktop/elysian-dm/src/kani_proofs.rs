//! Zero-`kani::assume` Kani verification harnesses for `elysian-dm` (`DAB-3663`).

use crate::MAX_AUTH_ATTEMPTS;
use crate::MAX_SOCKET_PATH_BYTES;
use crate::auth::{
    MAX_BACKOFF_TICKS, TOKEN_DIGEST_BYTES, backoff_ticks, can_evict_entry, constant_time_eq,
    constant_time_eq_fixed, uid_in_range,
};
use crate::ipc::checked_socket_path_len;
use crate::seat::{MAX_VT, MIN_VT, is_valid_vt};

#[kani::proof]
fn kani_constant_time_eq_reflexive_and_sound() {
    let a: [u8; 8] = kani::any();
    let b: [u8; 8] = kani::any();
    assert!(constant_time_eq(&a, &a));
    assert!(constant_time_eq(&a, &b) == (a == b));
    assert!(constant_time_eq(&a, &b) == constant_time_eq(&b, &a));
}

#[kani::proof]
fn kani_constant_time_eq_fixed_sound() {
    let a: [u8; TOKEN_DIGEST_BYTES] = kani::any();
    let b: [u8; TOKEN_DIGEST_BYTES] = kani::any();
    assert!(constant_time_eq_fixed(&a, &a));
    assert!(constant_time_eq_fixed(&a, &b) == (a == b));
    assert!(constant_time_eq_fixed(&a, &b) == constant_time_eq_fixed(&b, &a));
}

#[kani::proof]
fn kani_rate_limiter_backoff_bounded() {
    let failures: u32 = kani::any();
    let wait = backoff_ticks(failures);
    assert!(wait <= MAX_BACKOFF_TICKS);
    if failures < MAX_AUTH_ATTEMPTS {
        assert!(wait == 0);
    } else {
        assert!(wait >= 1);
    }
}

#[kani::proof]
fn kani_unknown_flood_cannot_evict_locked_user() {
    let locked_until_tick: u64 = kani::any();
    let now_tick: u64 = kani::any();
    let evictable = can_evict_entry(locked_until_tick, now_tick);
    if locked_until_tick > now_tick {
        // Actively locked known accounts are never eligible for eviction.
        assert!(!evictable);
    } else {
        assert!(evictable);
    }
}

#[kani::proof]
fn kani_seat_vt_bounds_exact() {
    let vt: u32 = kani::any();
    assert!(is_valid_vt(vt) == (vt >= MIN_VT && vt <= MAX_VT));
}

#[kani::proof]
fn kani_socket_path_len_never_overflows() {
    let dir_len: usize = kani::any();
    let name_len: usize = kani::any();
    match checked_socket_path_len(dir_len, name_len) {
        Some(total) => {
            assert!(dir_len > 0 && name_len > 0);
            assert!(total <= MAX_SOCKET_PATH_BYTES);
            assert!(total == dir_len + 1 + name_len);
        }
        None => {
            assert!(
                dir_len == 0
                    || name_len == 0
                    || dir_len
                        .checked_add(1)
                        .and_then(|v| v.checked_add(name_len))
                        .is_none_or(|t| t > MAX_SOCKET_PATH_BYTES)
            );
        }
    }
}

#[kani::proof]
fn kani_uid_range_filter_exact() {
    let uid: u32 = kani::any();
    let min_uid: u32 = kani::any();
    let max_uid: u32 = kani::any();
    assert!(
        uid_in_range(uid, min_uid, max_uid)
            == (min_uid <= max_uid && uid >= min_uid && uid <= max_uid)
    );
}
