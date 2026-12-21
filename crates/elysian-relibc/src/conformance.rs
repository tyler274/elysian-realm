//! Offline conformance harness targeting `.#elysian-libc-oracle` (`DAB-614`).

use crate::abi::{
    RELIBC_ABI_VERSION, REQUIRED_RELIBC_SYMBOLS, RelibcErrno, SysNr, SyscallArch,
    decode_syscall_ret, errno, verify_symbol_contract,
};
use crate::alloc_hook::{AllocRequest, ElyMallocHooks, TrackingArena};
use crate::pthread_futex::{
    FUTEX_WAIT_PRIVATE, FUTEX_WAKE_PRIVATE, FutexOp, PTHREAD_CLONE_REQUIRED, PthreadMutexWord,
    PthreadOnceWord, decode_futex_op, validate_pthread_clone_flags,
};

/// Result summary emitted by [`run_conformance_suite`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConformanceReport {
    /// Frozen ABI version (`1`).
    pub abi_version: u32,
    /// Number of required symbols verified (`17`).
    pub required_symbols_count: usize,
    /// Passed conformance checks.
    pub passed: u32,
    /// Failed conformance checks (`0` on healthy bring-up).
    pub failed: u32,
    /// Strict zero-drop accounting invariant (`passed + failed == 5`).
    pub accounting_ok: bool,
}

/// Runs all 5 offline `elysian-relibc` ABI v1 conformance checks.
#[must_use]
pub fn run_conformance_suite() -> ConformanceReport {
    let mut passed = 0u32;
    let mut failed = 0u32;

    // 1. 17/17 symbol contract check.
    if verify_symbol_contract(&REQUIRED_RELIBC_SYMBOLS).is_ok() {
        passed += 1;
    } else {
        failed += 1;
    }

    // 2. Syscall numbers & errno decoding.
    let mut e = RelibcErrno::new();
    let sys_ok = SysNr::OpenAt.number(SyscallArch::X86_64) == 257
        && SysNr::OpenAt.number(SyscallArch::Aarch64) == 56
        && decode_syscall_ret(-4095) == Err(4095)
        && decode_syscall_ret(-4096).is_ok()
        && e.capture_c_ret(-(errno::EINVAL as isize)) == -1
        && e.get() == errno::EINVAL;
    if sys_ok {
        passed += 1;
    } else {
        failed += 1;
    }

    // 3. ElyMalloc hook contract (alignment, peak tracking, zero-leak).
    let mut arena = TrackingArena::<512>::new();
    let alloc_ok = match (
        AllocRequest::new(24, 16).and_then(|r| arena.alloc(r)),
        AllocRequest::new(64, 64).and_then(|r| arena.alloc(r)),
    ) {
        (Ok(a), Ok(b)) => {
            a.offset.is_multiple_of(16)
                && b.offset.is_multiple_of(64)
                && arena.dealloc(a).is_ok()
                && arena.dealloc(b).is_ok()
                && arena.is_leak_free()
        }
        _ => false,
    };
    if alloc_ok {
        passed += 1;
    } else {
        failed += 1;
    }

    // 4. Futex & clone flag validation.
    let futex_ok = decode_futex_op(FUTEX_WAIT_PRIVATE)
        == Ok(FutexOp::Wait {
            private: true,
            realtime: false,
        })
        && decode_futex_op(FUTEX_WAKE_PRIVATE) == Ok(FutexOp::Wake { private: true })
        && validate_pthread_clone_flags(PTHREAD_CLONE_REQUIRED).is_ok();
    if futex_ok {
        passed += 1;
    } else {
        failed += 1;
    }

    // 5. Pthread mutex & once state machines.
    let m = PthreadMutexWord::new();
    let once = PthreadOnceWord::new();
    let pthread_ok = m.try_lock().is_ok()
        && m.try_lock() == Err(errno::EBUSY)
        && !m.unlock()
        && once.begin_once() == Ok(true)
        && once.begin_once() == Err(errno::EAGAIN)
        && {
            once.finish_once();
            once.begin_once() == Ok(false) && once.is_done()
        };
    if pthread_ok {
        passed += 1;
    } else {
        failed += 1;
    }

    ConformanceReport {
        abi_version: RELIBC_ABI_VERSION,
        required_symbols_count: REQUIRED_RELIBC_SYMBOLS.len(),
        passed,
        failed,
        accounting_ok: passed + failed == 5,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conformance_suite_passes_all_five_checks() {
        let r = run_conformance_suite();
        assert_eq!(r.abi_version, 1);
        assert_eq!(r.required_symbols_count, 17);
        assert_eq!(r.passed, 5);
        assert_eq!(r.failed, 0);
        assert!(r.accounting_ok);
    }
}
