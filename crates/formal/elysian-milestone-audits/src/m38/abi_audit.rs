//! Adversarial audit checks for `elysian-libpipewire-abi` (`97A`) and
//! `elysian-libjack-abi` (`97C`) `extern "C"` boundaries and `unsafe` ratchet.

use crate::m38::pulse_alsa_audit::M38AuditError;

/// Fault bit mirrored from `elysian-libpipewire-abi::core::ABI_FAULT_BIT`.
pub const M38_ABI_FAULT_BIT: u64 = 2;
/// Handle cap mirrored from `elysian-libpipewire-abi::core::MAX_ABI_HANDLES`.
pub const M38_ABI_MAX_HANDLES: usize = 1024;
/// Property entry cap mirrored from `elysian-libpipewire-abi::core::ABI_PROP_MAX_ENTRIES`.
pub const M38_ABI_PROP_MAX_ENTRIES: usize = 128;
/// Property byte cap mirrored from `elysian-libpipewire-abi::core::ABI_PROP_MAX_BYTES`.
pub const M38_ABI_PROP_MAX_BYTES: usize = 4096;
/// Client cap mirrored from `elysian-libjack-abi::core::MAX_JACK_ABI_CLIENTS`.
pub const M38_JACK_MAX_CLIENTS: usize = 64;
/// Maximum `unsafe` blocks allowed across all M38 crates (`elysian-libpipewire-abi` only).
pub const M38_UNSAFE_M38_BLOCKS_MAX: u64 = 1;
/// Maximum `unsafe` lines allowed across all M38 crates (`elysian-libpipewire-abi` only).
pub const M38_UNSAFE_M38_LINES_MAX: u64 = 1;
/// Repository-wide `unsafe` block baseline post-Wave-97 (`97A`-`97C`).
pub const M38_UNSAFE_BLOCKS_BASELINE: u64 = 497;
/// Repository-wide `unsafe` line baseline post-Wave-97 (`97A`-`97C`).
pub const M38_UNSAFE_LINES_BASELINE: u64 = 4176;

/// Verifies a bounded C-string scan finds NUL within `M38_ABI_PROP_MAX_BYTES`.
///
/// Models finding `M38-2`: `CStr::from_ptr` scans without an upper bound before
/// the post-hoc length check executes; callers must use a bounded `strnlen`.
pub fn check_cstr_bounded_scan(bytes: &[u8]) -> Result<usize, M38AuditError> {
    let limit = bytes.len().min(M38_ABI_PROP_MAX_BYTES + 1);
    let Some(nul_pos) = bytes[..limit].iter().position(|&b| b == 0) else {
        return Err(M38AuditError::UnterminatedCString);
    };
    if nul_pos > M38_ABI_PROP_MAX_BYTES {
        return Err(M38AuditError::NameTooLong);
    }
    Ok(nul_pos)
}

/// Verifies a borrowed `pw_properties_get` pointer has not been invalidated by
/// a subsequent `pw_properties_set` or `pw_properties_free` generation bump.
///
/// Models finding `M38-1`.
pub fn check_pw_prop_ptr_generation(
    issued_gen: u64,
    current_gen: u64,
    freed: bool,
) -> Result<(), M38AuditError> {
    if freed || issued_gen != current_gen {
        return Err(M38AuditError::DanglingPropertyPtr);
    }
    Ok(())
}

/// Verifies `pw_registry_bind` validates both liveness and `Registry` kind
/// before returning a bound handle.
///
/// Models finding `M38-3`.
pub fn check_pw_registry_bind_kind(
    is_live: bool,
    is_registry_kind: bool,
    handles_live: usize,
) -> Result<(), M38AuditError> {
    if !is_live || !is_registry_kind {
        return Err(M38AuditError::WrongHandleKind);
    }
    if handles_live >= M38_ABI_MAX_HANDLES {
        return Err(M38AuditError::CapacityExceeded);
    }
    Ok(())
}

/// Verifies an `extern "C"` ABI call fails closed whenever the fault bit is set.
///
/// Models finding `M38-3` / `M38-6`.
pub const fn check_abi_fault_gate(latch_word: u64) -> Result<(), M38AuditError> {
    if (latch_word & M38_ABI_FAULT_BIT) != 0 {
        return Err(M38AuditError::AbiFaulted);
    }
    Ok(())
}

/// Verifies a `u32` JACK handle ID survives the `c_int` return boundary without
/// sign-bit truncation or zero collision.
///
/// Models finding `M38-5`.
pub const fn check_jack_handle_encoding(raw_id: u32) -> Result<u32, M38AuditError> {
    if raw_id >= (i32::MAX as u32) {
        return Err(M38AuditError::HandleOverflow);
    }
    Ok(raw_id + 1)
}

/// Verifies both M38-local and repository-wide `unsafe-ratchet.json` bounds.
///
/// Models finding `M38-8`.
pub const fn check_unsafe_ratchet_containment(
    m38_blocks: u64,
    m38_lines: u64,
    repo_blocks: u64,
    repo_lines: u64,
    repo_missing_safety: u64,
) -> Result<(), M38AuditError> {
    if m38_blocks > M38_UNSAFE_M38_BLOCKS_MAX || m38_lines > M38_UNSAFE_M38_LINES_MAX {
        return Err(M38AuditError::UnsafeRatchetExceeded);
    }
    if repo_blocks > M38_UNSAFE_BLOCKS_BASELINE
        || repo_lines > M38_UNSAFE_LINES_BASELINE
        || repo_missing_safety > 209
    {
        return Err(M38AuditError::UnsafeRatchetExceeded);
    }
    Ok(())
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn cstr_bounded_scan_rejects_unterminated_and_oversize() {
        assert_eq!(check_cstr_bounded_scan(b"ok\0"), Ok(2));
        assert_eq!(
            check_cstr_bounded_scan(b"no-nul"),
            Err(M38AuditError::UnterminatedCString)
        );
        let mut exact = vec![b'a'; M38_ABI_PROP_MAX_BYTES];
        exact.push(0);
        assert_eq!(check_cstr_bounded_scan(&exact), Ok(M38_ABI_PROP_MAX_BYTES));

        let mut too_long = vec![b'a'; M38_ABI_PROP_MAX_BYTES + 1];
        too_long.push(0);
        assert_eq!(
            check_cstr_bounded_scan(&too_long),
            Err(M38AuditError::UnterminatedCString)
        );
    }

    #[test]
    fn prop_ptr_registry_fault_and_handle_gates() {
        assert_eq!(check_pw_prop_ptr_generation(4, 4, false), Ok(()));
        assert_eq!(
            check_pw_prop_ptr_generation(4, 5, false),
            Err(M38AuditError::DanglingPropertyPtr)
        );
        assert_eq!(
            check_pw_prop_ptr_generation(4, 4, true),
            Err(M38AuditError::DanglingPropertyPtr)
        );
        assert_eq!(check_pw_registry_bind_kind(true, true, 0), Ok(()));
        assert_eq!(
            check_pw_registry_bind_kind(true, false, 0),
            Err(M38AuditError::WrongHandleKind)
        );
        assert_eq!(
            check_pw_registry_bind_kind(true, true, M38_ABI_MAX_HANDLES),
            Err(M38AuditError::CapacityExceeded)
        );
        assert_eq!(check_abi_fault_gate(0), Ok(()));
        assert_eq!(
            check_abi_fault_gate(M38_ABI_FAULT_BIT),
            Err(M38AuditError::AbiFaulted)
        );
        assert_eq!(check_jack_handle_encoding(0), Ok(1));
        assert_eq!(
            check_jack_handle_encoding(i32::MAX as u32),
            Err(M38AuditError::HandleOverflow)
        );
    }

    #[test]
    fn unsafe_ratchet_containment_enforced() {
        assert_eq!(
            check_unsafe_ratchet_containment(1, 1, 497, 4176, 209),
            Ok(())
        );
        assert_eq!(
            check_unsafe_ratchet_containment(2, 1, 497, 4176, 209),
            Err(M38AuditError::UnsafeRatchetExceeded)
        );
        assert_eq!(
            check_unsafe_ratchet_containment(1, 1, 498, 4176, 209),
            Err(M38AuditError::UnsafeRatchetExceeded)
        );
        assert_eq!(
            check_unsafe_ratchet_containment(1, 1, 497, 4177, 209),
            Err(M38AuditError::UnsafeRatchetExceeded)
        );
    }
}
