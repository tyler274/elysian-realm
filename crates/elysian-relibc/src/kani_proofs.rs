//! Zero-`kani::assume` bounded model-checking proofs for `elysian-relibc`.

use crate::abi::{LINUX_MAX_ERRNO, decode_syscall_ret};
use crate::alloc_hook::align_up_checked;
use crate::pthread_futex::{
    FUTEX_CLOCK_REALTIME, FUTEX_WAIT, FUTEX_WAKE, PTHREAD_CLONE_REQUIRED, PthreadMutexWord,
    decode_futex_op, validate_pthread_clone_flags,
};

#[kani::proof]
fn kani_syscall_ret_decode_exact_errno_range() {
    let raw: isize = kani::any();
    match decode_syscall_ret(raw) {
        Ok(v) => {
            assert!(raw >= 0 || raw < -LINUX_MAX_ERRNO);
            assert!(v == raw as usize);
        }
        Err(e) => {
            assert!(raw >= -LINUX_MAX_ERRNO && raw < 0);
            assert!(e >= 1 && e <= LINUX_MAX_ERRNO as i32);
        }
    }
}

#[kani::proof]
fn kani_alloc_align_up_overflow_free_and_aligned() {
    let value: usize = kani::any();
    let align: usize = kani::any();
    if let Some(aligned) = align_up_checked(value, align) {
        assert!(align > 0 && align.is_power_of_two());
        assert!(aligned >= value);
        assert!(aligned % align == 0);
        assert!(aligned - value < align);
    }
}

#[kani::proof]
fn kani_pthread_mutex_no_double_lock_and_clean_unlock() {
    let m = PthreadMutexWord::new();
    assert!(m.try_lock().is_ok());
    assert!(m.try_lock().is_err());
    let need_wake = m.unlock();
    assert!(!need_wake);
    assert!(m.load() == 0);
    assert!(m.try_lock().is_ok());
}

#[kani::proof]
fn kani_futex_op_validation_and_clone_flags() {
    let raw_op: u32 = kani::any();
    if decode_futex_op(raw_op).is_ok() {
        let cmd = raw_op & !(128 | FUTEX_CLOCK_REALTIME);
        assert!(cmd == FUTEX_WAIT || (cmd == FUTEX_WAKE && (raw_op & FUTEX_CLOCK_REALTIME) == 0));
    }
    let flags: u64 = kani::any();
    let ok = validate_pthread_clone_flags(flags).is_ok();
    assert!(ok == ((flags & PTHREAD_CLONE_REQUIRED) == PTHREAD_CLONE_REQUIRED));
}
