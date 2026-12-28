//! Minimal audited raw syscall trampoline for `aarch64` Linux/Elysia.

use core::arch::asm;

/// Invokes a 6-argument `aarch64` syscall directly via `svc #0`.
///
/// # Safety
///
/// Callers must ensure `nr` and `args` obey the Linux/Elysia `aarch64` syscall
/// ABI, including validity, alignment, mutability, and lifetime of any pointer
/// arguments and absence of side effects that violate Rust aliasing invariants.
#[inline]
pub unsafe fn syscall6(nr: u64, args: [u64; 6]) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds all syscall ABI, pointer validity, and aliasing
    // preconditions. `svc #0` traps with `x8 = nr` and `x0..x5 = args`, returns
    // the result in `x0`, and preserves the stack pointer and PSTATE flags.
    unsafe {
        asm!(
            "svc #0",
            in("x8") nr,
            inlateout("x0") args[0] => ret,
            in("x1") args[1],
            in("x2") args[2],
            in("x3") args[3],
            in("x4") args[4],
            in("x5") args[5],
            options(nostack, preserves_flags),
        );
    }
    ret
}
