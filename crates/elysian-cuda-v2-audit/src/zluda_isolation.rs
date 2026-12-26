//! ZLUDA userspace isolation, API trace symbol, and poison-handle audit helpers.

/// Maximum allowed CUDA driver API symbol length in differential traces.
pub const MAX_API_SYMBOL_LEN: usize = 128;
/// All-ones 64-bit poison handle sentinel rejected in differential traces.
pub const CUDA_POISON_HANDLE: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Verifies zero C++, ROCm, or LLVM libraries are linked into core crates.
#[inline]
#[must_use]
pub const fn is_core_isolation_preserved(
    userspace_only: bool,
    links_llvm_into_core: bool,
    links_rocm_into_core: bool,
    links_cpp_into_core: bool,
) -> bool {
    userspace_only && !links_llvm_into_core && !links_rocm_into_core && !links_cpp_into_core
}

/// Strictly validates a CUDA driver API symbol (`[A-Za-z_][A-Za-z0-9_]{0,127}`).
#[must_use]
pub const fn is_safe_cuda_symbol(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_API_SYMBOL_LEN {
        return false;
    }
    let first = bytes[0];
    let first_ok =
        (first >= b'a' && first <= b'z') || (first >= b'A' && first <= b'Z') || first == b'_';
    if !first_ok {
        return false;
    }
    let mut i = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        let ok = (b >= b'a' && b <= b'z')
            || (b >= b'A' && b <= b'Z')
            || (b >= b'0' && b <= b'9')
            || b == b'_';
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

/// Checks that a differential trace record has non-poison handle and safe symbol.
#[inline]
#[must_use]
pub const fn is_trace_record_safe(symbol: &[u8], handle_digest: u64) -> bool {
    is_safe_cuda_symbol(symbol) && handle_digest != CUDA_POISON_HANDLE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zluda_isolation_and_trace_record_checks() {
        assert!(is_core_isolation_preserved(true, false, false, false));
        assert!(!is_core_isolation_preserved(false, false, false, false));
        assert!(!is_core_isolation_preserved(true, true, false, false));
        assert!(!is_core_isolation_preserved(true, false, true, false));
        assert!(!is_core_isolation_preserved(true, false, false, true));

        assert!(is_trace_record_safe(b"cuGetExportTable", 0x1234));
        assert!(!is_trace_record_safe(
            b"cuGetExportTable",
            CUDA_POISON_HANDLE
        ));
        assert!(!is_trace_record_safe(b"bad;cmd", 0x1234));
        assert!(!is_trace_record_safe(b"1bad", 0x1234));
    }
}
