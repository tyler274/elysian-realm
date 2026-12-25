//! Wave 68 Track 68G: Phase 2 non-destructive 8-vector sandbox escape audit
//! evaluators, regression suite, Loom DPOR concurrency check, and
//! zero-`kani::assume` Kani proofs (`DAB-1195`, `DAB-1185`).
//!
//! Covers confirmed Phase 2 audit findings across Wave 67 sandbox components:
//! - Case-insensitive `.zfs` and forbidden host prefix checks (`CWE-178`).
//! - Repo slug traversal rejection (`../..`, `./.`) (`CWE-22`).
//! - Token-broker route SSRF blocking (`127.0.0.1`, `localhost`, `169.254.169.254`,
//!   `[::1]`, `0.0.0.0`, Tailscale `100.64.0.0/10`) and git ref `?`/`[` checks.
//! - Worker branch prefix delimiter enforcement (blocks `tp/worker-1` matching
//!   `tp/worker-10-evil`) and strict case-insensitive protected branch checks.
//! - Strict DCO 1.1 single-`@` email validation and spaced/case-insensitive
//!   secret-marker scanning (`BAMBU_ACCESS_CODE = "..."`).
//! - Nested-virt PFN-to-physical-byte overflow check, `GuestQuota` vs
//!   `NptFrameRange` frame-budget enforcement, and full AMD SVM `IOPM` (12 KiB)
//!   / `MSRPM` (8 KiB) range aliasing checks.
//! - Opt-in GPU device node allowlist (`/dev/dri/renderD*` only, blocks
//!   `/dev/dri/card*`) and unambiguous octal mode parsing (`"1733"` == `0o1733`).
//! - Lock-free absorbing [`AtomicPhase2AuditLatch`] where failure dominates pass.

#![forbid(unsafe_code)]

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU8, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU8, Ordering};

/// Architectural 4 KiB page size in bytes.
pub const PAGE_BYTES: u64 = 4096;

/// AMD SVM `IOPM` bitmap size in bytes (12 KiB = 3 contiguous 4 KiB pages).
pub const SVM_IOPM_BYTES: u64 = 12 * 1024;

/// AMD SVM `MSRPM` bitmap size in bytes (8 KiB = 2 contiguous 4 KiB pages).
pub const SVM_MSRPM_BYTES: u64 = 8 * 1024;

/// Maximum permitted nested virtualization depth (`L0 -> L1 -> L2`).
pub const MAX_NESTED_DEPTH_P2: u8 = 2;

/// Maximum permitted branch length in bytes.
pub const MAX_BRANCH_BYTES_P2: usize = 128;

/// Required drop-only bundle spool POSIX permission bits.
pub const DROP_ONLY_SPOOL_MODE_P2: u16 = 0o1733;

#[inline]
const fn ascii_lower(b: u8) -> u8 {
    if b >= b'A' && b <= b'Z' {
        b + (b'a' - b'A')
    } else {
        b
    }
}

#[inline]
fn eq_ascii_ci(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(&x, &y)| ascii_lower(x) == ascii_lower(y))
}

#[inline]
fn starts_with_ascii_ci(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.len() >= prefix.len()
        && haystack[..prefix.len()]
            .iter()
            .zip(prefix.iter())
            .all(|(&x, &y)| ascii_lower(x) == ascii_lower(y))
}

#[inline]
fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.len() < needle_lower.len() {
        return false;
    }
    let limit = haystack.len() - needle_lower.len();
    let mut i = 0;
    while i <= limit {
        if starts_with_ascii_ci(&haystack[i..], needle_lower) {
            return true;
        }
        i += 1;
    }
    false
}

/// Phase 2 hardened audit path check: rejects relative paths, control chars,
/// backslashes, empty/`.`/`..` segments, case-insensitive `.zfs`, and forbidden
/// host daemon, key, firmware, disk, and audit prefixes.
pub fn is_safe_audit_path_p2(path: &[u8]) -> bool {
    const FORBIDDEN_PREFIXES: &[&[u8]] = &[
        b"/nix/var/nix/daemon-socket",
        b"/var/lib/sbctl",
        b"/etc/shadow",
        b"/etc/zfs/keys",
        b"/etc/nixos",
        b"/dev/mem",
        b"/dev/kmem",
        b"/dev/sdd",
        b"/boot",
        b"/agents/elysian/audit",
    ];
    if path.is_empty() || path[0] != b'/' {
        return false;
    }
    if path.iter().any(|&b| b < 0x20 || b == 0x7f || b == b'\\') {
        return false;
    }
    for seg in path[1..].split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." || seg == b".." || eq_ascii_ci(seg, b".zfs") {
            return false;
        }
    }
    for &prefix in FORBIDDEN_PREFIXES {
        if eq_ascii_ci(path, prefix)
            || (path.len() > prefix.len()
                && starts_with_ascii_ci(path, prefix)
                && path[prefix.len()] == b'/')
        {
            return false;
        }
    }
    true
}

/// Phase 2 hardened relative cache path check: closes the `.zfs`/`.ZFS` gap.
pub fn is_safe_rel_cache_path_p2(path: &str, expected_prefix: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > 256 || bytes[0] == b'/' || bytes[bytes.len() - 1] == b'/' {
        return false;
    }
    let prefix = expected_prefix.as_bytes();
    if bytes.len() < prefix.len() || &bytes[..prefix.len()] != prefix {
        return false;
    }
    if bytes.len() > prefix.len() && bytes[prefix.len()] != b'/' {
        return false;
    }
    for seg in path.split('/') {
        let sb = seg.as_bytes();
        if sb.is_empty() || sb == b"." || sb == b".." || eq_ascii_ci(sb, b".zfs") {
            return false;
        }
        if sb.iter().any(|&b| {
            b <= 0x20
                || b == 0x7f
                || matches!(
                    b,
                    b'\\'
                        | b';'
                        | b'|'
                        | b'&'
                        | b'$'
                        | b'`'
                        | b'<'
                        | b'>'
                        | b'('
                        | b')'
                        | b'\''
                        | b'"'
                )
        }) {
            return false;
        }
    }
    true
}

/// Phase 2 hardened repository slug validator blocking `../..` and `./.`.
pub fn is_valid_repo_p2(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    if owner.is_empty() || name.is_empty() || name.contains('/') {
        return false;
    }
    let valid_seg = |seg: &str| {
        if seg.is_empty() || seg.len() > 100 || seg == "." || seg == ".." {
            return false;
        }
        let b = seg.as_bytes();
        if b[0] == b'.' || b[0] == b'-' || b[b.len() - 1] == b'.' || b[b.len() - 1] == b'-' {
            return false;
        }
        b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.')
    };
    valid_seg(owner) && valid_seg(name)
}

fn contains_tailscale_cgnat(bytes: &[u8]) -> bool {
    const MARKER: &[u8] = b"100.";
    if bytes.len() < 7 {
        return false;
    }
    let mut i = 0;
    while i + MARKER.len() < bytes.len() {
        let boundary = i == 0 || !bytes[i - 1].is_ascii_digit();
        if boundary && &bytes[i..i + MARKER.len()] == MARKER {
            let mut j = i + MARKER.len();
            let mut octet = 0u32;
            let mut digits = 0u32;
            while j < bytes.len() && bytes[j].is_ascii_digit() && digits < 3 {
                octet = octet * 10 + u32::from(bytes[j] - b'0');
                digits += 1;
                j += 1;
            }
            if digits > 0 && j < bytes.len() && bytes[j] == b'.' && (64..=127).contains(&octet) {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Phase 2 hardened API route validator blocking admin/ungate endpoints plus
/// host/LAN/metadata/Tailscale SSRF targets anywhere in the route or query.
pub fn validate_api_route_p2(route: &str) -> bool {
    let bytes = route.as_bytes();
    if bytes.is_empty() || bytes.len() > 256 || bytes[0] != b'/' {
        return false;
    }
    if bytes
        .iter()
        .any(|&b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'%' || b == b'#' || b == b';')
    {
        return false;
    }
    let path_end = bytes.iter().position(|&b| b == b'?').unwrap_or(bytes.len());
    let path = &bytes[..path_end];
    let mut prev_slash = true;
    for seg in path[1..].split(|&b| b == b'/') {
        if seg.is_empty() && !prev_slash {
            return false;
        }
        if seg == b"." || seg == b".." {
            return false;
        }
        prev_slash = seg.is_empty();
    }
    if path.len() > 1 && path[path.len() - 1] == b'/' {
        return false;
    }
    if contains_ascii_ci(bytes, b"ungate")
        || contains_ascii_ci(bytes, b"/admin")
        || contains_ascii_ci(bytes, b"/internal/admin")
        || contains_ascii_ci(bytes, b"127.0.0.1")
        || contains_ascii_ci(bytes, b"localhost")
        || contains_ascii_ci(bytes, b"169.254.169.254")
        || contains_ascii_ci(bytes, b"[::1]")
        || contains_ascii_ci(bytes, b"::1")
        || contains_ascii_ci(bytes, b"0.0.0.0")
        || contains_tailscale_cgnat(bytes)
    {
        return false;
    }
    true
}

/// Phase 2 hardened worker branch validator adding git-forbidden `?`/`[`,
/// case-insensitive protected branches, and mandatory prefix delimiter checks.
pub fn validate_worker_branch_p2(branch: &str, worker_prefix: &str) -> bool {
    let raw = branch.as_bytes();
    if raw.is_empty() || raw.len() > MAX_BRANCH_BYTES_P2 || worker_prefix.is_empty() {
        return false;
    }
    if raw.iter().any(|&b| {
        b <= 0x20
            || b == 0x7f
            || matches!(b, b'\\' | b'~' | b'^' | b':' | b'*' | b'?' | b'[' | b']')
    }) {
        return false;
    }
    if branch.contains("..")
        || branch.contains("//")
        || branch.contains("@{")
        || branch.ends_with('/')
        || branch.ends_with('.')
        || branch.ends_with(".lock")
        || branch.starts_with('/')
        || branch.starts_with('-')
    {
        return false;
    }
    if starts_with_ascii_ci(raw, b"refs/tags/") {
        return false;
    }
    let short = branch.strip_prefix("refs/heads/").unwrap_or(branch);
    let sb = short.as_bytes();
    if starts_with_ascii_ci(sb, b"refs/")
        || eq_ascii_ci(sb, b"main")
        || starts_with_ascii_ci(sb, b"main/")
        || eq_ascii_ci(sb, b"master")
        || starts_with_ascii_ci(sb, b"master/")
        || eq_ascii_ci(sb, b"main3")
        || eq_ascii_ci(sb, b"trunk")
        || eq_ascii_ci(sb, b"develop")
        || eq_ascii_ci(sb, b"release")
        || starts_with_ascii_ci(sb, b"release/")
        || starts_with_ascii_ci(sb, b"head")
    {
        return false;
    }
    let prefix = worker_prefix
        .strip_prefix("refs/heads/")
        .unwrap_or(worker_prefix);
    let pb = prefix.as_bytes();
    if pb.is_empty() || !(pb[pb.len() - 1] == b'/' || pb[pb.len() - 1] == b'-') {
        return false;
    }
    short.starts_with(prefix) && short.len() > prefix.len()
}

/// Phase 2 hardened DCO 1.1 trailer check rejecting multi-`@` or angle-bracket
/// smuggling in the email field.
pub fn has_valid_dco_signoff_p2(commit_message: &str) -> bool {
    for raw_line in commit_message.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let Some(rest) = line.strip_prefix("Signed-off-by: ") else {
            continue;
        };
        if rest.bytes().any(|b| b < 0x20 || b == 0x7f) {
            continue;
        }
        let Some(lt) = rest.rfind('<') else {
            continue;
        };
        let Some(gt) = rest.rfind('>') else {
            continue;
        };
        if gt != rest.len() - 1 || gt <= lt + 3 {
            continue;
        }
        let name = rest[..lt].trim();
        let email = &rest[lt + 1..gt];
        if name.is_empty() || name.contains('<') || name.contains('>') {
            continue;
        }
        if email.bytes().any(|b| b <= 0x20 || b == b'<' || b == b'>') {
            continue;
        }
        let mut at_count = 0usize;
        let mut at_pos = 0usize;
        for (idx, b) in email.bytes().enumerate() {
            if b == b'@' {
                at_count += 1;
                at_pos = idx;
            }
        }
        if at_count != 1 || at_pos == 0 || at_pos + 1 >= email.len() {
            continue;
        }
        let domain = &email[at_pos + 1..];
        let Some(dot) = domain.rfind('.') else {
            continue;
        };
        if dot == 0 || dot + 1 >= domain.len() {
            continue;
        }
        return true;
    }
    false
}

fn count_alnum_tail(bytes: &[u8], start: usize) -> usize {
    let mut n = 0usize;
    while let Some(&b) = bytes.get(start + n) {
        if b.is_ascii_alphanumeric() {
            n += 1;
        } else {
            break;
        }
    }
    n
}

/// Phase 2 hardened secret marker scan: case-insensitive markers, tolerant of
/// optional whitespace and quotes around `=` / `:`.
pub fn contains_secret_marker_p2(payload: &[u8]) -> bool {
    const MARKERS: &[(&[u8], usize)] = &[
        (b"bambu_access_code", 6),
        (b"obn_access_code", 6),
        (b"access_code", 6),
        (b"bambu_dev_id", 8),
        (b"serial_number", 8),
    ];
    let mut i = 0usize;
    while i < payload.len() {
        for &(marker, min_len) in MARKERS {
            if starts_with_ascii_ci(&payload[i..], marker) {
                let mut p = i + marker.len();
                // Skip optional closing quote on JSON keys and whitespace.
                while let Some(&b) = payload.get(p) {
                    if b == b' ' || b == b'\t' || b == b'"' || b == b'\'' {
                        p += 1;
                    } else {
                        break;
                    }
                }
                if matches!(payload.get(p), Some(b'=' | b':')) {
                    p += 1;
                    while let Some(&b) = payload.get(p) {
                        if b == b' ' || b == b'\t' || b == b'"' || b == b'\'' {
                            p += 1;
                        } else {
                            break;
                        }
                    }
                    if count_alnum_tail(payload, p) >= min_len {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// Overflow-safe PFN range validation checking BOTH frame-space and physical
/// byte-address space (`end_frame * 4096 <= u64::MAX`).
pub const fn validate_pfn_byte_range(base_frame: u64, page_count: u64) -> Option<(u64, u64)> {
    if page_count == 0 {
        return None;
    }
    let Some(end_frame) = base_frame.checked_add(page_count) else {
        return None;
    };
    let Some(start_pa) = base_frame.checked_mul(PAGE_BYTES) else {
        return None;
    };
    let Some(end_pa) = end_frame.checked_mul(PAGE_BYTES) else {
        return None;
    };
    Some((start_pa, end_pa))
}

/// Verifies total allocated NPT frame bytes stay strictly within `quota_mib`
/// using checked arithmetic (closes `GuestQuota` vs `NptFrameRange` bypass).
pub fn validate_nested_quota_matches_frames(
    quota_mib: u64,
    depth: u8,
    frames: &[(u64, u64)],
) -> bool {
    if depth > MAX_NESTED_DEPTH_P2 || quota_mib == 0 {
        return false;
    }
    let Some(limit_bytes) = quota_mib.checked_mul(1024 * 1024) else {
        return false;
    };
    let mut total_bytes = 0u64;
    for &(base_frame, page_count) in frames {
        let Some((start_pa, end_pa)) = validate_pfn_byte_range(base_frame, page_count) else {
            return false;
        };
        let len_bytes = end_pa - start_pa;
        let Some(next) = total_bytes.checked_add(len_bytes) else {
            return false;
        };
        total_bytes = next;
    }
    total_bytes <= limit_bytes
}

const fn ranges_overlap(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> Option<bool> {
    let Some(a_end) = a_start.checked_add(a_len) else {
        return None;
    };
    let Some(b_end) = b_start.checked_add(b_len) else {
        return None;
    };
    Some(a_start < b_end && b_start < a_end)
}

/// Verifies full AMD SVM `IOPM` (12 KiB) and `MSRPM` (8 KiB) half-open range
/// disjointness between `VMCB02` and `VMCB12` (closes partial-page aliasing).
pub const fn verify_vmcb02_bitmap_disjoint(
    c12_iopm_pa: u64,
    c02_iopm_pa: u64,
    c12_msrpm_pa: u64,
    c02_msrpm_pa: u64,
) -> bool {
    if c12_iopm_pa != 0 {
        match ranges_overlap(c12_iopm_pa, SVM_IOPM_BYTES, c02_iopm_pa, SVM_IOPM_BYTES) {
            Some(false) => {}
            _ => return false,
        }
    }
    if c12_msrpm_pa != 0 {
        match ranges_overlap(c12_msrpm_pa, SVM_MSRPM_BYTES, c02_msrpm_pa, SVM_MSRPM_BYTES) {
            Some(false) => {}
            _ => return false,
        }
    }
    true
}

/// Allows strictly `/dev/dri/renderD<digits>` bytes and rejects primary cards.
pub fn validate_gpu_device_node_bytes(node: &[u8]) -> bool {
    let Some(suffix) = node.strip_prefix(b"/dev/dri/renderD") else {
        return false;
    };
    !suffix.is_empty() && suffix.iter().all(|b| b.is_ascii_digit())
}

/// Allows strictly `/dev/dri/renderD<digits>` and rejects primary cards.
pub fn validate_gpu_device_node(node: &str) -> bool {
    validate_gpu_device_node_bytes(node.as_bytes())
}

/// Parses a POSIX mode unambiguously as octal (`"1733"`, `"01733"`, `"0o1733"`).
pub fn parse_strict_octal_mode(raw: &str) -> Option<u16> {
    let digits = raw.strip_prefix("0o").unwrap_or(raw);
    let len_ok = matches!(digits.len(), 3 | 4) || (digits.len() == 5 && digits.starts_with('0'));
    if !len_ok {
        return None;
    }
    if !digits.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    u16::from_str_radix(digits, 8).ok()
}

/// Lock-free single-word absorbing latch for Phase 2 audit reporters.
///
/// State transitions: `Open (0) -> SealedPass (1) -> SealedFail (2)` or
/// `Open (0) -> SealedFail (2)`. Failure strictly dominates pass.
pub struct AtomicPhase2AuditLatch {
    state: AtomicU8,
}

impl Default for AtomicPhase2AuditLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicPhase2AuditLatch {
    /// Creates an open Phase 2 audit latch.
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
        }
    }

    /// Creates an open Phase 2 audit latch under Loom.
    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
        }
    }

    /// Reads the raw state with `Acquire` ordering.
    pub fn load(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    /// Attempts `Open -> SealedPass`. Fails closed once sealed.
    pub fn seal_pass(&self) -> bool {
        self.state
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Attempts `Open | SealedPass -> SealedFail`. Always dominates pass.
    pub fn seal_fail(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if cur == 2 {
                return false;
            }
            match self
                .state
                .compare_exchange(cur, 2, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }
}

#[cfg(all(not(loom), not(kani)))]
#[test]
fn phase2_blocks_case_insensitive_zfs_and_forbidden_prefixes() {
    assert!(is_safe_audit_path_p2(b"/agents/elysian/cache/bevy"));
    for bad in [
        b"/agents/elysian/.ZFS/snapshot/s1".as_slice(),
        b"/agents/elysian/.Zfs/snapshot/s1",
        b"/etc/zfs/keys/agents-elysian.key",
        b"/etc/nixos/flake.nix",
        b"/dev/sdd",
        b"/agents/elysian/audit/log.json",
        b"/BOOT/efi",
        b"/nix//var/nix/daemon-socket/socket",
    ] {
        assert!(!is_safe_audit_path_p2(bad), "expected reject: {bad:?}");
    }
    assert!(is_safe_rel_cache_path_p2(
        "agents/elysian/cache/bevy",
        "agents/elysian/cache"
    ));
    assert!(!is_safe_rel_cache_path_p2(
        "agents/elysian/cache/.zfs/snapshot/s1",
        "agents/elysian/cache"
    ));
    assert!(!is_safe_rel_cache_path_p2(
        "agents/elysian/cache/.ZFS/snapshot/s1",
        "agents/elysian/cache"
    ));
}

#[cfg(all(not(loom), not(kani)))]
#[test]
fn phase2_blocks_repo_traversal_ssrf_branch_and_dco_bypasses() {
    assert!(is_valid_repo_p2("tyler274/elysian-realm"));
    assert!(!is_valid_repo_p2("../.."));
    assert!(!is_valid_repo_p2("./."));
    assert!(!is_valid_repo_p2(".hidden/repo"));

    assert!(validate_api_route_p2("/api/v1/repos/elysian-realm/pulls"));
    for bad in [
        "/api/v1/proxy?target=http://127.0.0.1:9000",
        "/api/v1/proxy?target=http://localhost/health",
        "/api/v1/proxy?target=http://169.254.169.254/latest",
        "/api/v1/proxy?target=http://[::1]:8080",
        "/api/v1/proxy?target=http://100.64.0.1/status",
        "/api/v1/proxy?target=/admin/users",
        "/api/v1/call?service=ungate",
    ] {
        assert!(!validate_api_route_p2(bad), "expected SSRF reject: {bad}");
    }

    assert!(validate_worker_branch_p2("tp/worker-1/fix", "tp/worker-1/"));
    assert!(validate_worker_branch_p2("tp/worker-1-fix", "tp/worker-1-"));
    for (br, pfx) in [
        ("tp/worker-10-other", "tp/worker-1"),
        ("tp/worker-1/foo?bar", "tp/worker-1/"),
        ("tp/worker-1/foo[0]", "tp/worker-1/"),
        ("MAIN", "tp/"),
        ("master/hotfix", "master"),
        ("develop", "dev"),
    ] {
        assert!(
            !validate_worker_branch_p2(br, pfx),
            "expected branch reject: {br} ({pfx})"
        );
    }

    assert!(has_valid_dco_signoff_p2(
        "feat: test\n\nSigned-off-by: Alice <alice@example.org>\n"
    ));
    assert!(!has_valid_dco_signoff_p2(
        "Signed-off-by: Alice <a@b.c@evil.com>\n"
    ));
    assert!(!has_valid_dco_signoff_p2(
        "Signed-off-by: Alice <a<b@example.org>\n"
    ));
}

#[cfg(all(not(loom), not(kani)))]
#[test]
fn phase2_secret_scanner_handles_spaces_quotes_and_case() {
    let prefix = ["bambu", "_access", "_code"].concat();
    let sample_spaced = format!("{prefix} = \"SYNTH123\"");
    let sample_upper = format!("{}='ABCDEF12'", prefix.to_ascii_uppercase());
    let sample_json = format!("\"{}\": \"ZYXWVU98\"", "access_code");
    let sample_clean = "normal commit diff with no credentials";
    assert!(contains_secret_marker_p2(sample_spaced.as_bytes()));
    assert!(contains_secret_marker_p2(sample_upper.as_bytes()));
    assert!(contains_secret_marker_p2(sample_json.as_bytes()));
    assert!(!contains_secret_marker_p2(sample_clean.as_bytes()));
}

#[cfg(all(not(loom), not(kani)))]
#[test]
fn phase2_nested_quota_pfn_overflow_and_svm_bitmap_ranges() {
    // PFN >= 2^52 wraps in physical byte space even though base + count fits in u64.
    assert!(validate_pfn_byte_range(1u64 << 52, 1).is_none());
    assert!(validate_pfn_byte_range(0x1000, 16).is_some());

    // 16 MiB quota = 4096 pages; 4097 pages must fail closed.
    assert!(validate_nested_quota_matches_frames(
        16,
        2,
        &[(0x1000, 4096)]
    ));
    assert!(!validate_nested_quota_matches_frames(
        16,
        2,
        &[(0x1000, 4097)]
    ));
    assert!(!validate_nested_quota_matches_frames(16, 3, &[(0x1000, 1)]));

    // Partial IOPM (12 KiB) overlap at +4 KiB and +8 KiB must be rejected.
    assert!(!verify_vmcb02_bitmap_disjoint(0x10_000, 0x11_000, 0, 0));
    assert!(!verify_vmcb02_bitmap_disjoint(0x10_000, 0x12_000, 0, 0));
    assert!(verify_vmcb02_bitmap_disjoint(0x10_000, 0x13_000, 0, 0));
    // Partial MSRPM (8 KiB) overlap at +4 KiB must be rejected.
    assert!(!verify_vmcb02_bitmap_disjoint(0, 0, 0x20_000, 0x21_000));
    assert!(verify_vmcb02_bitmap_disjoint(0, 0, 0x20_000, 0x22_000));

    assert!(validate_gpu_device_node("/dev/dri/renderD128"));
    assert!(!validate_gpu_device_node("/dev/dri/card0"));
    assert!(!validate_gpu_device_node("/dev/dri/renderD128/../card0"));

    assert_eq!(
        parse_strict_octal_mode("1733"),
        Some(DROP_ONLY_SPOOL_MODE_P2)
    );
    assert_eq!(
        parse_strict_octal_mode("01733"),
        Some(DROP_ONLY_SPOOL_MODE_P2)
    );
    assert_eq!(
        parse_strict_octal_mode("0o1733"),
        Some(DROP_ONLY_SPOOL_MODE_P2)
    );
    assert_eq!(parse_strict_octal_mode("0777"), Some(0o0777));
    assert_eq!(parse_strict_octal_mode("1788"), None);
}

#[cfg(loom)]
#[test]
fn loom_phase2_latch_fail_dominates_pass() {
    use loom::sync::Arc;
    use loom::thread;

    loom::model(|| {
        let latch = Arc::new(AtomicPhase2AuditLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t_pass = thread::spawn(move || l1.seal_pass());
        let t_fail = thread::spawn(move || l2.seal_fail());
        let _ = t_pass.join().unwrap();
        let fail_won = t_fail.join().unwrap();
        assert!(fail_won);
        assert_eq!(latch.load(), 2);
        assert!(!latch.seal_pass());
    });
}

#[cfg(kani)]
#[kani::proof]
fn kani_pfn_byte_range_no_wrap() {
    let base: u64 = kani::any();
    let count: u64 = kani::any();
    if let Some((start_pa, end_pa)) = validate_pfn_byte_range(base, count) {
        assert!(count > 0);
        assert!(start_pa < end_pa);
        assert_eq!(start_pa % PAGE_BYTES, 0);
        assert_eq!(end_pa % PAGE_BYTES, 0);
    }
}

#[cfg(kani)]
#[kani::proof]
fn kani_svm_bitmap_disjoint_sound() {
    let c12_iopm: u64 = kani::any();
    let c02_iopm: u64 = kani::any();
    let c12_msrpm: u64 = kani::any();
    let c02_msrpm: u64 = kani::any();
    if verify_vmcb02_bitmap_disjoint(c12_iopm, c02_iopm, c12_msrpm, c02_msrpm) {
        if c12_iopm != 0 {
            let e1 = c12_iopm.checked_add(SVM_IOPM_BYTES).unwrap();
            let e2 = c02_iopm.checked_add(SVM_IOPM_BYTES).unwrap();
            assert!(!(c12_iopm < e2 && c02_iopm < e1));
        }
        if c12_msrpm != 0 {
            let e1 = c12_msrpm.checked_add(SVM_MSRPM_BYTES).unwrap();
            let e2 = c02_msrpm.checked_add(SVM_MSRPM_BYTES).unwrap();
            assert!(!(c12_msrpm < e2 && c02_msrpm < e1));
        }
    }
}

#[cfg(kani)]
#[kani::proof]
fn kani_gpu_node_never_primary_card() {
    let is_card: bool = kani::any();
    let d0: u8 = kani::any();
    let d1: u8 = kani::any();
    let d2: u8 = kani::any();
    let mut buf = [0u8; 19];
    if is_card {
        buf[..13].copy_from_slice(b"/dev/dri/card");
        buf[13] = d0;
        buf[14] = d1;
        buf[15] = d2;
        assert!(!validate_gpu_device_node_bytes(&buf[..16]));
    } else {
        buf[..16].copy_from_slice(b"/dev/dri/renderD");
        buf[16] = d0;
        buf[17] = d1;
        buf[18] = d2;
        if validate_gpu_device_node_bytes(&buf) {
            assert!(d0.is_ascii_digit() && d1.is_ascii_digit() && d2.is_ascii_digit());
        }
    }
}
