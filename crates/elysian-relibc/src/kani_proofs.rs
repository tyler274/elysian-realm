//! Zero-`kani::assume` bounded model-checking proofs for `elysian-relibc`.

use crate::abi::{LINUX_MAX_ERRNO, decode_syscall_ret};
use crate::alloc_hook::{ElyMallocPolicy, align_up_checked, calloc_layout};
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

#[kani::proof]
fn kani_relibc_calloc_layout_never_overflows() {
    let nmemb: usize = kani::any();
    let size: usize = kani::any();
    let align: usize = kani::any();
    if let Ok(req) = calloc_layout(nmemb, size, align) {
        let Some(prod) = nmemb.checked_mul(size) else {
            panic!("calloc_layout must reject overflow");
        };
        assert!(req.size == prod && req.size > 0);
        assert!(req.align > 0 && req.align.is_power_of_two());
        assert!(align_up_checked(req.size, req.align).is_some());
    }
}

#[kani::proof]
fn kani_relibc_policy_enforces_max_single_alloc_and_min_align() {
    let use_kernel: bool = kani::any();
    let policy = if use_kernel {
        ElyMallocPolicy::kernel_default()
    } else {
        ElyMallocPolicy::userspace_default()
    };
    let size: usize = kani::any();
    let align: usize = kani::any();
    if let Ok(req) = policy.enforce(size, align) {
        assert!(req.size > 0 && req.size <= policy.max_single_alloc);
        assert!(req.align >= policy.min_align && req.align.is_power_of_two());
        assert!(align_up_checked(req.size, req.align).is_some());
    }
}

#[kani::proof]
fn kani_v74_mmap_prot_enforces_wx_and_known_bits() {
    let prot: u32 = kani::any();
    match crate::abi::validate_v74_mmap_prot(prot) {
        Ok(p) => {
            assert_eq!(p, prot);
            assert_eq!(p & !crate::abi::PROT_VALID_MASK, 0);
            assert_ne!(
                p & (crate::abi::PROT_WRITE | crate::abi::PROT_EXEC),
                crate::abi::PROT_WRITE | crate::abi::PROT_EXEC
            );
        }
        Err(e) => {
            assert!(e == crate::abi::errno::EINVAL || e == crate::abi::errno::EPERM);
        }
    }
}

#[kani::proof]
fn kani_verify_symbol_contract_single_pass_exact() {
    assert_eq!(
        crate::abi::verify_symbol_contract(&crate::abi::REQUIRED_RELIBC_SYMBOLS),
        Ok(())
    );
    let err = crate::abi::verify_symbol_contract(&["_start"]).unwrap_err();
    assert_eq!(err.index, 1);
    assert_eq!(err.symbol, "__errno_location");
}

#[kani::proof]
fn kani_ring_wrap_matches_mod() {
    let cap: usize = kani::any();
    if cap == 0 || cap > 64 {
        return;
    }
    let base: usize = kani::any();
    let offset: usize = kani::any();
    if base >= cap || offset >= cap {
        return;
    }
    assert_eq!(crate::alloc_hook::ring_inc(base, cap), (base + 1) % cap);
    assert_eq!(
        crate::alloc_hook::ring_add(base, offset, cap),
        (base + offset) % cap
    );
}
