//! Minimal audited raw syscall trampoline for `x86_64` Linux/Elysia.

use core::arch::asm;

/// Invokes a 6-argument `x86_64` syscall directly via the `syscall` instruction.
///
/// # Safety
///
/// Callers must ensure `nr` and `args` obey the Linux/Elysia `x86_64` syscall
/// ABI, including validity, alignment, mutability, and lifetime of any pointer
/// arguments and absence of side effects that violate Rust aliasing invariants.
#[inline]
pub unsafe fn syscall6(nr: u64, args: [u64; 6]) -> isize {
    let ret: isize;
    // SAFETY: Caller upholds all syscall ABI, pointer validity, and aliasing
    // preconditions. The `syscall` instruction clobbers `rcx` and `r11` and
    // leaves the stack pointer and flags preserved across the trap boundary.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr as isize => ret,
            in("rdi") args[0],
            in("rsi") args[1],
            in("rdx") args[2],
            in("r10") args[3],
            in("r8") args[4],
            in("r9") args[5],
            out("rcx") _,
            out("r11") _,
            options(nostack, preserves_flags),
        );
    }
    ret
}
