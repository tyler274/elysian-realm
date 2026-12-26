//! `ELYSPV16` disk shader-cache and SPIR-V 1.6 framing/CFG security checks.

/// Required lowercase hexadecimal length for a content-addressed cache key.
pub const CACHE_KEY_HEX_LEN: usize = 64;
/// Maximum SPIR-V payload bytes allowed in a cache entry (`16 MiB`).
pub const MAX_CACHE_ENTRY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum SPIR-V word count allowed by `validate_spirv_words`.
pub const MAX_SPIRV_WORDS: usize = 16_384;
/// SPIR-V magic number (`0x0723_0203`).
pub const SPV_MAGIC: u32 = 0x0723_0203;
/// SPIR-V 1.0 version word.
pub const SPV_VERSION_1_0: u32 = 0x0001_0000;
/// SPIR-V 1.6 version word.
pub const SPV_VERSION_1_6: u32 = 0x0001_0600;
/// Maximum nested structured CFG depth (`OpSelectionMerge`/`OpLoopMerge`).
pub const MAX_STRUCTURED_CFG_DEPTH: u32 = 64;

/// Strictly validates a 64-byte lowercase ASCII hex shader-cache key.
#[must_use]
pub const fn is_safe_shader_cache_key(bytes: &[u8]) -> bool {
    if bytes.len() != CACHE_KEY_HEX_LEN {
        return false;
    }
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let ok = (b >= b'0' && b <= b'9') || (b >= b'a' && b <= b'f');
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates a cache root path against empty input, NUL, backslashes, and `..`.
#[must_use]
pub fn is_safe_cache_root_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > 256 {
        return false;
    }
    if bytes.iter().any(|&b| b < 0x20 || b == 0x7F || b == b'\\') {
        return false;
    }
    !path.split('/').any(|seg| seg == "..")
}

/// Verifies fail-closed cache entry acceptance rules.
#[inline]
#[must_use]
pub const fn is_cache_entry_acceptable(
    is_symlink: bool,
    payload_bytes: usize,
    magic_ok: bool,
    version_ok: bool,
    digest_ok: bool,
) -> bool {
    !is_symlink
        && payload_bytes > 0
        && payload_bytes <= MAX_CACHE_ENTRY_BYTES
        && magic_ok
        && version_ok
        && digest_ok
}

/// Checks SPIR-V header framing invariants (`magic`, `1.0..=1.6`, non-zero bound,
/// and exact word-count framing with no truncation or zero-word loop).
#[must_use]
pub fn is_spirv_framing_safe(words: &[u32]) -> bool {
    if words.len() < 5 || words.len() > MAX_SPIRV_WORDS {
        return false;
    }
    if words[0] != SPV_MAGIC {
        return false;
    }
    let version = words[1];
    if !(SPV_VERSION_1_0..=SPV_VERSION_1_6).contains(&version) {
        return false;
    }
    if words[3] == 0 {
        return false;
    }
    let mut pc = 5usize;
    while pc < words.len() {
        let wc = (words[pc] >> 16) as usize;
        if wc == 0 {
            return false;
        }
        let Some(next) = pc.checked_add(wc) else {
            return false;
        };
        if next > words.len() {
            return false;
        }
        pc = next;
    }
    true
}

/// Checks structured CFG depth stays within [`MAX_STRUCTURED_CFG_DEPTH`].
#[inline]
#[must_use]
pub const fn is_cfg_depth_safe(depth: u32) -> bool {
    depth <= MAX_STRUCTURED_CFG_DEPTH
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shader_cache_and_spirv_framing_checks() {
        let good_key = b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let upper_key = b"E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855";
        assert!(is_safe_shader_cache_key(good_key));
        assert!(!is_safe_shader_cache_key(upper_key));
        assert!(!is_safe_shader_cache_key(b"../evil"));

        assert!(is_safe_cache_root_path("/agents/elysian/host/cache/spv"));
        assert!(!is_safe_cache_root_path("/agents/elysian/../etc"));
        assert!(!is_safe_cache_root_path(""));

        assert!(is_cache_entry_acceptable(false, 256, true, true, true));
        assert!(!is_cache_entry_acceptable(true, 256, true, true, true));
        assert!(!is_cache_entry_acceptable(false, 256, true, true, false));
        assert!(!is_cache_entry_acceptable(
            false,
            MAX_CACHE_ENTRY_BYTES + 1,
            true,
            true,
            true
        ));

        assert!(is_spirv_framing_safe(&[
            SPV_MAGIC,
            SPV_VERSION_1_6,
            0,
            2,
            0,
            0x0001_0001
        ]));
        assert!(!is_spirv_framing_safe(&[
            SPV_MAGIC,
            SPV_VERSION_1_6,
            0,
            2,
            0,
            0x0000_0001
        ]));
        assert!(!is_spirv_framing_safe(&[SPV_MAGIC, 0x0001_0900, 0, 2, 0]));
        assert!(is_cfg_depth_safe(64));
        assert!(!is_cfg_depth_safe(65));
    }
}
