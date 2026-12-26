//! Dark-API `cuGetExportTable` UUID validation and `unsafe_lines` ratchet audit.

/// Exact byte length of a 128-bit UUID formatted as ASCII hexadecimal.
pub const UUID_HEX_LEN: usize = 32;
/// Minimum valid export table header size (`size_of::<usize>()` on 64-bit).
pub const MIN_EXPORT_TABLE_BYTES: usize = 8;
/// Pinned `elysian-realm` repository `unsafe_lines` ratchet ceiling.
pub const UNSAFE_LINES_BASELINE_MAX: u64 = 4_176;

/// Strictly validates a 32-byte ASCII hex UUID string.
#[must_use]
pub const fn is_valid_uuid_hex(bytes: &[u8]) -> bool {
    if bytes.len() != UUID_HEX_LEN {
        return false;
    }
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let ok = (b >= b'0' && b <= b'9') || (b >= b'a' && b <= b'f') || (b >= b'A' && b <= b'F');
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

/// Verifies fail-closed `cuGetExportTable` lookup outcome invariants.
#[inline]
#[must_use]
pub const fn is_export_lookup_fail_closed(
    registry_valid: bool,
    uuid_known: bool,
    returned_ptr_null: bool,
    returned_success: bool,
) -> bool {
    if !registry_valid || !uuid_known {
        return returned_ptr_null && !returned_success;
    }
    !returned_ptr_null && returned_success
}

/// Verifies an export table entry has non-empty name and minimum header size.
#[inline]
#[must_use]
pub const fn is_export_entry_valid(name_len: usize, size_bytes: usize) -> bool {
    name_len > 0 && size_bytes >= MIN_EXPORT_TABLE_BYTES
}

/// Verifies `unsafe_lines` has not regressed past the pinned ratchet baseline.
#[inline]
#[must_use]
pub const fn is_unsafe_ratchet_ok(current_lines: u64, baseline_max: u64) -> bool {
    current_lines <= baseline_max
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dark_api_uuid_and_ratchet_checks() {
        assert!(is_valid_uuid_hex(b"0123456789abcdef0123456789ABCDEF"));
        assert!(!is_valid_uuid_hex(b"0123456789abcdef"));
        assert!(!is_valid_uuid_hex(b"0123456789abcdef0123456789abcdeg"));

        assert!(is_export_lookup_fail_closed(true, true, false, true));
        assert!(is_export_lookup_fail_closed(true, false, true, false));
        assert!(is_export_lookup_fail_closed(false, true, true, false));
        assert!(!is_export_lookup_fail_closed(true, false, false, true));
        assert!(!is_export_lookup_fail_closed(false, true, false, true));

        assert!(is_export_entry_valid(4, 8));
        assert!(!is_export_entry_valid(0, 8));
        assert!(!is_export_entry_valid(4, 7));

        assert!(is_unsafe_ratchet_ok(4_175, UNSAFE_LINES_BASELINE_MAX));
        assert!(!is_unsafe_ratchet_ok(4_180, UNSAFE_LINES_BASELINE_MAX));
    }
}
