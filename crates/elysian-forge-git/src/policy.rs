//! Pure-safe pre-receive policy engine, ref validation, DCO 1.1 trailer check,
//! and lock-free push/snapshot epoch fence (`DAB-1014`, `DAB-1012`).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU64, Ordering};

use elysian_forge_schema::entities::GitRefKind;

/// Maximum ref updates accepted in one atomic push batch.
pub const MAX_PUSH_UPDATES: usize = 64;
/// Maximum byte length permitted for a single Git ref name (`CWE-22`/`CWE-400`).
pub const MAX_REF_NAME_LEN: usize = 256;
/// Maximum slash-delimited nesting depth permitted for a Git ref name.
pub const MAX_REF_DEPTH: usize = 16;
/// Default maximum raw `git-receive-pack` request body size (`64 MiB`).
pub const MAX_RECEIVE_PACK_BYTES: usize = 64 * 1024 * 1024;
/// Default maximum declared object count in a pushed Git packfile (`CWE-400`).
pub const MAX_PACK_OBJECTS: u32 = 50_000;
/// Maximum permitted uncompressed-to-compressed packfile expansion ratio.
pub const MAX_PACK_EXPANSION_RATIO: u64 = 64;
/// Minimum valid Git packfile length (`12`-byte header + `20`-byte SHA-1 trailer).
pub const MIN_PACKFILE_BYTES: usize = 32;

/// Reason a pushed Git packfile failed pre-unpack `CWE-400` bounds checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PackfileReject {
    /// Request body exceeded the configured maximum byte size.
    TooLarge,
    /// Packfile was shorter than the mandatory header + trailer.
    Truncated,
    /// Missing `PACK` magic signature.
    InvalidMagic,
    /// Packfile version was not `2` or `3`.
    UnsupportedVersion(u32),
    /// Declared object count exceeded the configured quota.
    TooManyObjects(u32),
    /// Declared uncompressed size exceeded the expansion-ratio guard.
    ZipBombRatioExceeded,
}

/// Overflow-free `CWE-400` zip-bomb expansion-ratio guard.
#[must_use]
pub const fn is_pack_expansion_safe(
    compressed_bytes: u64,
    declared_uncompressed_bytes: u64,
    max_ratio: u64,
) -> bool {
    if compressed_bytes == 0 {
        return declared_uncompressed_bytes == 0;
    }
    (declared_uncompressed_bytes as u128) <= (compressed_bytes as u128) * (max_ratio as u128)
}

/// Validates a Git packfile header and size quotas before invoking `git receive-pack`.
pub fn validate_packfile_limits(
    pack: &[u8],
    max_bytes: usize,
    max_objects: u32,
    max_expansion_ratio: u64,
) -> Result<u32, PackfileReject> {
    if pack.len() > max_bytes {
        return Err(PackfileReject::TooLarge);
    }
    if pack.len() < MIN_PACKFILE_BYTES {
        return Err(PackfileReject::Truncated);
    }
    if &pack[0..4] != b"PACK" {
        return Err(PackfileReject::InvalidMagic);
    }
    let version = u32::from_be_bytes([pack[4], pack[5], pack[6], pack[7]]);
    if version != 2 && version != 3 {
        return Err(PackfileReject::UnsupportedVersion(version));
    }
    let obj_count = u32::from_be_bytes([pack[8], pack[9], pack[10], pack[11]]);
    if obj_count > max_objects {
        return Err(PackfileReject::TooManyObjects(obj_count));
    }
    // Lower bound: each non-empty object requires at least 1 compressed byte.
    let payload_bytes = (pack.len() - MIN_PACKFILE_BYTES) as u64;
    if obj_count > 0 && payload_bytes == 0 {
        return Err(PackfileReject::Truncated);
    }
    if !is_pack_expansion_safe(
        pack.len() as u64,
        (obj_count as u64).saturating_mul(16),
        max_expansion_ratio,
    ) {
        return Err(PackfileReject::ZipBombRatioExceeded);
    }
    Ok(obj_count)
}

/// Scans leading `git-receive-pack` pkt-lines using checked arithmetic and
/// returns the starting byte offset of an attached `PACK` payload, if any.
#[must_use]
pub fn find_pack_offset_in_receive_pack(body: &[u8]) -> Option<usize> {
    let mut pos = 0usize;
    let mut cmd_count = 0usize;
    while let Some(hdr_end) = pos.checked_add(4) {
        if hdr_end > body.len() {
            return None;
        }
        let len_str = std::str::from_utf8(&body[pos..hdr_end]).ok()?;
        let pkt_len = usize::from_str_radix(len_str, 16).ok()?;
        pos = hdr_end;
        if pkt_len == 0 {
            return if pos < body.len() { Some(pos) } else { None };
        }
        let payload_len = pkt_len.checked_sub(4)?;
        let next = pos.checked_add(payload_len)?;
        if next > body.len() || cmd_count >= MAX_PUSH_UPDATES {
            return None;
        }
        cmd_count += 1;
        pos = next;
    }
    None
}

/// Verdict code: push satisfies every security and policy gate.
pub const VERDICT_ACCEPT: u8 = 0;
/// Verdict code: commit carries no `gpgsig` signature block.
pub const VERDICT_REJECT_UNSIGNED: u8 = 1;
/// Verdict code: commit lacks a valid DCO 1.1 `Signed-off-by:` trailer.
pub const VERDICT_REJECT_MISSING_DCO: u8 = 2;
/// Verdict code: non-fast-forward update attempted on a protected ref.
pub const VERDICT_REJECT_NON_FF_PROTECTED: u8 = 3;
/// Verdict code: deletion attempted on a protected ref.
pub const VERDICT_REJECT_DELETE_PROTECTED: u8 = 4;
/// Verdict code: actor is not authorized to push to this repository.
pub const VERDICT_REJECT_UNTRUSTED_ACTOR: u8 = 5;
/// Verdict code: ref name failed strict syntax/path validation.
pub const VERDICT_REJECT_BAD_REF_NAME: u8 = 6;
/// Verdict code: push range contained zero commits when at least one was expected.
pub const VERDICT_REJECT_EMPTY_RANGE: u8 = 7;
/// Verdict code: commit signature failed ED25519 verification against allowlist.
pub const VERDICT_REJECT_BAD_SIGNATURE: u8 = 8;

/// Structured outcome of evaluating a push against repository policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PreReceiveVerdict {
    /// Push allowed.
    Accept = VERDICT_ACCEPT,
    /// Rejected: missing commit signature.
    RejectUnsigned = VERDICT_REJECT_UNSIGNED,
    /// Rejected: missing DCO 1.1 `Signed-off-by:` trailer.
    RejectMissingDco = VERDICT_REJECT_MISSING_DCO,
    /// Rejected: non-fast-forward push to a protected branch.
    RejectNonFastForwardProtected = VERDICT_REJECT_NON_FF_PROTECTED,
    /// Rejected: deleting a protected branch.
    RejectDeleteProtected = VERDICT_REJECT_DELETE_PROTECTED,
    /// Rejected: unauthorized actor.
    RejectUntrustedActor = VERDICT_REJECT_UNTRUSTED_ACTOR,
    /// Rejected: invalid ref name.
    RejectBadRefName = VERDICT_REJECT_BAD_REF_NAME,
    /// Rejected: empty commit range on non-delete update.
    RejectEmptyRange = VERDICT_REJECT_EMPTY_RANGE,
    /// Rejected: invalid or untrusted ED25519 SSH signature.
    RejectBadSignature = VERDICT_REJECT_BAD_SIGNATURE,
}

impl PreReceiveVerdict {
    /// Converts a compact verdict code into a typed enum value.
    #[must_use]
    pub const fn from_u8(code: u8) -> Self {
        match code {
            VERDICT_ACCEPT => Self::Accept,
            VERDICT_REJECT_UNSIGNED => Self::RejectUnsigned,
            VERDICT_REJECT_MISSING_DCO => Self::RejectMissingDco,
            VERDICT_REJECT_NON_FF_PROTECTED => Self::RejectNonFastForwardProtected,
            VERDICT_REJECT_DELETE_PROTECTED => Self::RejectDeleteProtected,
            VERDICT_REJECT_UNTRUSTED_ACTOR => Self::RejectUntrustedActor,
            VERDICT_REJECT_BAD_REF_NAME => Self::RejectBadRefName,
            VERDICT_REJECT_EMPTY_RANGE => Self::RejectEmptyRange,
            _ => Self::RejectBadSignature,
        }
    }

    /// True if and only if the push is accepted.
    #[must_use]
    pub const fn is_accepted(self) -> bool {
        matches!(self, Self::Accept)
    }

    /// Returns a concise protocol-safe rejection message for pkt-line output.
    #[must_use]
    pub const fn reason_str(self) -> &'static str {
        match self {
            Self::Accept => "ok",
            Self::RejectUnsigned => "unsigned commit rejected (ED25519 SSH signature required)",
            Self::RejectMissingDco => "missing DCO 1.1 Signed-off-by trailer",
            Self::RejectNonFastForwardProtected => "non-fast-forward push to protected ref denied",
            Self::RejectDeleteProtected => "deletion of protected ref denied",
            Self::RejectUntrustedActor => "actor is not authorized to push",
            Self::RejectBadRefName => "invalid git ref name",
            Self::RejectEmptyRange => "empty commit range rejected",
            Self::RejectBadSignature => "invalid or untrusted ED25519 SSH commit signature",
        }
    }
}

/// Pure scalar pre-receive decision kernel matching the unbounded Verus model.
///
/// Enforces fail-closed precedence:
/// 1. Valid ref name
/// 2. Authorized actor
/// 3. Protected-branch deletion denied
/// 4. Protected-branch non-fast-forward denied
/// 5. Signature present
/// 6. Signature cryptographically verified against allowed ED25519 keys
/// 7. DCO 1.1 `Signed-off-by:` trailer present
#[must_use]
#[allow(clippy::too_many_arguments)]
pub const fn evaluate_pre_receive_raw(
    sig_present: bool,
    sig_verified: bool,
    has_dco: bool,
    is_protected: bool,
    is_delete: bool,
    is_fast_forward: bool,
    actor_authorized: bool,
    ref_valid: bool,
) -> u8 {
    if !ref_valid {
        return VERDICT_REJECT_BAD_REF_NAME;
    }
    if !actor_authorized {
        return VERDICT_REJECT_UNTRUSTED_ACTOR;
    }
    if is_protected && is_delete {
        return VERDICT_REJECT_DELETE_PROTECTED;
    }
    if is_protected && !is_fast_forward {
        return VERDICT_REJECT_NON_FF_PROTECTED;
    }
    if !sig_present {
        return VERDICT_REJECT_UNSIGNED;
    }
    if !sig_verified {
        return VERDICT_REJECT_BAD_SIGNATURE;
    }
    if !has_dco {
        return VERDICT_REJECT_MISSING_DCO;
    }
    VERDICT_ACCEPT
}

/// Returns `true` when `ref_name` is a protected branch or release ref.
#[must_use]
#[inline]
pub fn is_protected_ref(ref_name: &str) -> bool {
    let b = ref_name.as_bytes();
    if b.len() < 15 || !b.starts_with(b"refs/heads/") {
        return false;
    }
    let rest = &b[11..];
    rest == b"main" || rest == b"master" || rest.starts_with(b"release/")
}

/// Classifies a validated Git ref name into the canonical schema [`GitRefKind`].
#[must_use]
#[inline]
pub fn classify_ref_kind(ref_name: &str) -> Option<GitRefKind> {
    if !is_valid_ref_name(ref_name) {
        return None;
    }
    let b = ref_name.as_bytes();
    match b.get(5).copied() {
        Some(b'h') if b.starts_with(b"refs/heads/") => Some(GitRefKind::Branch),
        Some(b't') if b.starts_with(b"refs/tags/") => Some(GitRefKind::Tag),
        Some(b'p') if b.starts_with(b"refs/pull/") => Some(GitRefKind::PullRequest),
        _ => None,
    }
}

/// Validates a Git ref name in a single zero-allocation byte pass against
/// path traversal (`..`, `.` segments, leading/trailing `.`), `.lock`
/// suffixes on any segment, control bytes, excessive depth, and malformed
/// endings (`CWE-22`, `CWE-400`).
#[must_use]
#[inline]
pub fn is_valid_ref_name(ref_name: &str) -> bool {
    let bytes = ref_name.as_bytes();
    if bytes.len() <= 5 || bytes.len() > MAX_REF_NAME_LEN || !bytes.starts_with(b"refs/") {
        return false;
    }
    let mut seg_start = 5usize;
    let mut slash_count = 1usize;
    let mut prev = b'/';
    let mut i = 5usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\') {
            return false;
        }
        if b == b'/' {
            let seg = &bytes[seg_start..i];
            if seg.is_empty()
                || seg[0] == b'.'
                || seg[seg.len() - 1] == b'.'
                || seg.ends_with(b".lock")
            {
                return false;
            }
            slash_count += 1;
            if slash_count > MAX_REF_DEPTH {
                return false;
            }
            seg_start = i + 1;
        } else if (b == b'.' && prev == b'.') || (b == b'{' && prev == b'@') {
            return false;
        }
        prev = b;
        i += 1;
    }
    let last_seg = &bytes[seg_start..];
    !last_seg.is_empty()
        && last_seg[0] != b'.'
        && last_seg[last_seg.len() - 1] != b'.'
        && !last_seg.ends_with(b".lock")
}

/// Validates a repository slug used in Smart HTTP and SSH paths.
#[must_use]
pub fn is_valid_repo_slug(slug: &str) -> bool {
    let trimmed = slug.strip_suffix(".git").unwrap_or(slug);
    if trimmed.is_empty() || trimmed.len() > 64 {
        return false;
    }
    if trimmed.starts_with('.') || trimmed.contains("..") {
        return false;
    }
    trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Checks whether a commit message contains a valid DCO 1.1 `Signed-off-by:`
/// trailer line (`Signed-off-by: Name <email@domain>`).
#[must_use]
pub fn has_dco_signoff(commit_message: &str) -> bool {
    for line in commit_message.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("Signed-off-by:") else {
            continue;
        };
        let rest = rest.trim();
        let Some(lt) = rest.find('<') else {
            continue;
        };
        let Some(gt) = rest.rfind('>') else {
            continue;
        };
        if gt <= lt + 1 || gt + 1 != rest.len() {
            continue;
        }
        let name = rest[..lt].trim();
        let email = rest[lt + 1..gt].trim();
        if !name.is_empty() && email.contains('@') && !email.contains(' ') {
            return true;
        }
    }
    false
}

/// Overflow-free monotonic snapshot/push sequence increment.
#[must_use]
pub const fn next_snapshot_seq(current: u64) -> Option<u64> {
    current.checked_add(1)
}

/// Lock-free fence serializing ref updates and monotonic post-push snapshot
/// sequence assignment.
pub struct PushUpdateFence {
    seq: AtomicU64,
}

impl PushUpdateFence {
    /// Initializes a fence at `initial_seq`.
    #[must_use]
    pub fn new(initial_seq: u64) -> Self {
        Self {
            seq: AtomicU64::new(initial_seq),
        }
    }

    /// Reads the latest committed sequence number.
    #[must_use]
    pub fn current_seq(&self) -> u64 {
        self.seq.load(Ordering::Acquire)
    }

    /// Atomically claims `expected_prev -> expected_prev + 1`.
    ///
    /// Returns `Some(expected_prev + 1)` to the single winning writer, or `None`
    /// on contention or overflow at `u64::MAX`.
    pub fn try_begin_push(&self, expected_prev: u64) -> Option<u64> {
        let next = next_snapshot_seq(expected_prev)?;
        match self
            .seq
            .compare_exchange(expected_prev, next, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Some(next),
            Err(_) => None,
        }
    }

    /// Advances the high-water sequence number monotonically.
    pub fn record_snapshot(&self, seq: u64) -> u64 {
        self.seq.fetch_max(seq, Ordering::AcqRel)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn policy_precedence_and_fail_closed_defaults() {
        assert_eq!(
            evaluate_pre_receive_raw(false, false, false, false, false, false, true, false),
            VERDICT_REJECT_BAD_REF_NAME
        );
        assert_eq!(
            evaluate_pre_receive_raw(true, true, true, true, true, false, false, true),
            VERDICT_REJECT_UNTRUSTED_ACTOR
        );
        assert_eq!(
            evaluate_pre_receive_raw(true, true, true, true, true, false, true, true),
            VERDICT_REJECT_DELETE_PROTECTED
        );
        assert_eq!(
            evaluate_pre_receive_raw(true, true, true, true, false, false, true, true),
            VERDICT_REJECT_NON_FF_PROTECTED
        );
        assert_eq!(
            evaluate_pre_receive_raw(false, false, true, true, false, true, true, true),
            VERDICT_REJECT_UNSIGNED
        );
        assert_eq!(
            evaluate_pre_receive_raw(true, false, true, true, false, true, true, true),
            VERDICT_REJECT_BAD_SIGNATURE
        );
        assert_eq!(
            evaluate_pre_receive_raw(true, true, false, true, false, true, true, true),
            VERDICT_REJECT_MISSING_DCO
        );
        assert_eq!(
            evaluate_pre_receive_raw(true, true, true, true, false, true, true, true),
            VERDICT_ACCEPT
        );
    }

    #[test]
    fn ref_and_repo_slug_validation() {
        assert!(is_valid_ref_name("refs/heads/main"));
        assert!(is_valid_ref_name("refs/heads/release/1.0"));
        assert!(!is_valid_ref_name("main"));
        assert!(!is_valid_ref_name("refs/heads/../etc/passwd"));
        assert!(!is_valid_ref_name("refs/heads/main.lock"));
        assert!(!is_valid_ref_name("refs/heads/bad name"));

        assert!(is_protected_ref("refs/heads/main"));
        assert!(is_protected_ref("refs/heads/master"));
        assert!(is_protected_ref("refs/heads/release/v1"));
        assert!(!is_protected_ref("refs/heads/topic/foo"));

        assert!(is_valid_repo_slug("demo.git"));
        assert!(is_valid_repo_slug("elysian-realm"));
        assert!(!is_valid_repo_slug("../passwd"));
        assert!(!is_valid_repo_slug("a/b"));
        assert!(!is_valid_repo_slug(".hidden"));
    }

    #[test]
    fn dco_trailer_parsing() {
        assert!(has_dco_signoff(
            "feat: hello\n\nSigned-off-by: Alice Dev <alice@example.org>\n"
        ));
        assert!(!has_dco_signoff("feat: hello\n\nNo trailer here\n"));
        assert!(!has_dco_signoff(
            "Signed-off-by: <missing-name@example.org>"
        ));
        assert!(!has_dco_signoff("Signed-off-by: Alice <not-an-email>"));
    }

    #[test]
    fn push_update_fence_claims_once() {
        let fence = PushUpdateFence::new(0);
        assert_eq!(fence.try_begin_push(0), Some(1));
        assert_eq!(fence.try_begin_push(0), None);
        assert_eq!(fence.current_seq(), 1);
        assert_eq!(fence.record_snapshot(0), 1);
        assert_eq!(fence.record_snapshot(7), 1);
        assert_eq!(fence.current_seq(), 7);
        assert_eq!(next_snapshot_seq(u64::MAX), None);
    }

    #[test]
    fn rejects_segment_traversal_lock_and_deep_refs_cwe22_cwe400() {
        assert!(!is_valid_ref_name("refs/./heads/main"));
        assert!(!is_valid_ref_name("refs/heads/.hidden/main"));
        assert!(!is_valid_ref_name("refs/heads/foo./bar"));
        assert!(!is_valid_ref_name("refs/heads/a.lock/b"));
        assert!(!is_valid_ref_name("refs/heads/foo@{bar}"));
        let deep = format!("refs/{}", "a/".repeat(MAX_REF_DEPTH) + "leaf");
        assert!(!is_valid_ref_name(&deep));
        assert_eq!(classify_ref_kind("refs/tags/v1.0.0"), Some(GitRefKind::Tag));
        assert_eq!(
            classify_ref_kind("refs/pull/42/head"),
            Some(GitRefKind::PullRequest)
        );
        assert_eq!(classify_ref_kind("refs/heads/.bad"), None);
    }

    #[test]
    fn packfile_limits_reject_zip_bomb_and_malformed_headers() {
        let mut pack = vec![0u8; 40];
        pack[0..4].copy_from_slice(b"PACK");
        pack[4..8].copy_from_slice(&2u32.to_be_bytes());
        pack[8..12].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(validate_packfile_limits(&pack, 1024, 10, 64), Ok(1));

        assert_eq!(
            validate_packfile_limits(&pack, 16, 10, 64),
            Err(PackfileReject::TooLarge)
        );
        assert_eq!(
            validate_packfile_limits(&pack[..20], 1024, 10, 64),
            Err(PackfileReject::Truncated)
        );
        let mut bad_magic = pack.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            validate_packfile_limits(&bad_magic, 1024, 10, 64),
            Err(PackfileReject::InvalidMagic)
        );
        let mut bad_ver = pack.clone();
        bad_ver[4..8].copy_from_slice(&99u32.to_be_bytes());
        assert_eq!(
            validate_packfile_limits(&bad_ver, 1024, 10, 64),
            Err(PackfileReject::UnsupportedVersion(99))
        );
        let mut too_many = pack.clone();
        too_many[8..12].copy_from_slice(&500u32.to_be_bytes());
        assert_eq!(
            validate_packfile_limits(&too_many, 1024, 10, 64),
            Err(PackfileReject::TooManyObjects(500))
        );
        assert!(!is_pack_expansion_safe(100, 100 * 65, 64));
        assert!(is_pack_expansion_safe(100, 100 * 64, 64));
        assert!(!is_pack_expansion_safe(0, 1, 64));
        assert!(is_pack_expansion_safe(u64::MAX, u64::MAX, 2));

        let cmd = b"0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 refs/heads/topic\n";
        let mut body = format!("{:04x}", cmd.len() + 4).into_bytes();
        body.extend_from_slice(cmd);
        body.extend_from_slice(b"0000");
        let off = body.len();
        body.extend_from_slice(&pack);
        assert_eq!(find_pack_offset_in_receive_pack(&body), Some(off));
    }
}
