//! Pure-safe `#![no_std]` host-side `elysian-token-broker` and policy-gated
//! Git/SSH signing proxy contract over `AF_VSOCK` / `pod.sock`.
//!
//! All checks fail closed and avoid heap allocation:
//! - `SO_PEERCRED` + `SO_PASSPIDFD_THREAD` anti-TOCTOU identity binding
//!   combined with guest `AF_VSOCK` CID validation.
//! - Linearizable single-atomic strict monotonic sequence replay protection
//!   packed with an absorbing revocation bit (`WorkerSessionState`).
//! - Scoped, short-lived API token brokering blocking `ungate` admin routes
//!   under case, double-slash, dot-segment, and percent-encoding evasion.
//! - Policy-gated Git/SSH signing enforcing per-worker branch prefixes,
//!   no force-push/delete, protected-branch denial, DCO 1.1 `Signed-off-by`,
//!   and pre-sign secret scanning.
//! - Host-owned append-only hash-chained audit ring (`agents/elysian/audit`)
//!   that fails closed when full rather than dropping prior records.

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Host-owned append-only audit log namespace.
pub const AUDIT_LOG_NAMESPACE: &str = "agents/elysian/audit";

/// Minimum valid guest `AF_VSOCK` CID (`0`=hypervisor, `1`=local, `2`=host).
pub const MIN_GUEST_VSOCK_CID: u32 = 3;

/// Maximum API token lifetime permitted by the broker (15 minutes).
pub const MAX_TOKEN_TTL_SECS: u64 = 900;

/// Maximum sequence value representable in the packed 63-bit session word.
pub const MAX_PACKED_SEQ: u64 = (1u64 << 63) - 1;

/// Absorbing revocation bit packed in bit 63 of [`WorkerSessionState`].
pub const REVOKED_BIT: u64 = 1u64 << 63;

/// Maximum API route byte length accepted by the normalizer.
pub const MAX_ROUTE_BYTES: usize = 256;

/// Maximum branch reference length accepted by the signing guard.
pub const MAX_BRANCH_BYTES: usize = 128;

/// Maximum byte length inspected per secret-scanner pass (caller should chunk
/// larger payloads with overlap if needed, or reject oversized requests).
pub const MAX_SCAN_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Token scope bit: read repository contents and metadata.
pub const SCOPE_READ_REPO: u16 = 1 << 0;
/// Token scope bit: push commits to an allowlisted worker branch.
pub const SCOPE_WRITE_BRANCH: u16 = 1 << 1;
/// Token scope bit: open or update pull requests.
pub const SCOPE_OPEN_PR: u16 = 1 << 2;
/// Token scope bit: read CI status and logs.
pub const SCOPE_READ_CI: u16 = 1 << 3;
/// Forbidden administrative scope bit (`ungate` admin routes).
pub const SCOPE_ADMIN_UNGATE: u16 = 1 << 15;

/// Reason a broker, signing, or audit request was rejected (all fail-closed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum BrokerError {
    /// Worker binding has been revoked by the host.
    WorkerRevoked = 1,
    /// Missing `SO_PASSPIDFD_THREAD` inode/generation or zero PID.
    MissingPidfdBinding = 2,
    /// `SO_PEERCRED` UID/GID does not match the bound worker.
    PeerCredMismatch = 3,
    /// `pid` or `SO_PASSPIDFD_THREAD` inode/generation mismatch (PID reuse/TOCTOU).
    PidfdMismatch = 4,
    /// `AF_VSOCK` CID is reserved (0/1/2/MAX) or does not match the bound guest.
    VsockCidMismatch = 5,
    /// Sequence number is zero, out of order, replayed, or exceeds 63-bit cap.
    ReplayOrOutOfOrder = 6,
    /// Sequence counter reached [`MAX_PACKED_SEQ`] and cannot advance safely.
    SequenceExhausted = 7,
    /// Token TTL is zero, exceeds [`MAX_TOKEN_TTL_SECS`], or clock moved backwards.
    InvalidTokenTtl = 8,
    /// Token lifetime has elapsed (`now >= issued + ttl`).
    TokenExpired = 9,
    /// Request targets an `ungate` / admin route or requests [`SCOPE_ADMIN_UNGATE`].
    AdminRouteForbidden = 10,
    /// Caller lacks one or more required non-admin scopes (or requested scope is 0).
    InsufficientScope = 11,
    /// API route is malformed, empty, or contains traversal/control bytes.
    InvalidRoute = 12,
    /// Force-push or ref deletion is forbidden through the signing proxy.
    ForcePushOrDeleteForbidden = 13,
    /// Branch ref name is invalid or contains forbidden git ref syntax.
    InvalidBranch = 14,
    /// Target branch is protected/default (`main`, `master`, `main3`, `release/*`, tags).
    ProtectedBranchForbidden = 15,
    /// Branch does not match the worker's assigned allowlist prefix.
    BranchPrefixDenied = 16,
    /// Commit message is missing a valid DCO 1.1 `Signed-off-by` trailer.
    MissingDcoSignoff = 17,
    /// Pre-sign scanner detected potential secret material in payload.
    SecretDetected(SecretKind) = 18,
    /// Payload exceeded [`MAX_SCAN_PAYLOAD_BYTES`].
    PayloadTooLarge = 19,
    /// Host append-only audit ring is full (fail-closed; no silent overwrite).
    AuditLogFull = 20,
}

impl BrokerError {
    /// Returns the compact numeric error code recorded in [`AuditRecord`].
    #[inline]
    pub const fn code(self) -> u16 {
        match self {
            Self::WorkerRevoked => 1,
            Self::MissingPidfdBinding => 2,
            Self::PeerCredMismatch => 3,
            Self::PidfdMismatch => 4,
            Self::VsockCidMismatch => 5,
            Self::ReplayOrOutOfOrder => 6,
            Self::SequenceExhausted => 7,
            Self::InvalidTokenTtl => 8,
            Self::TokenExpired => 9,
            Self::AdminRouteForbidden => 10,
            Self::InsufficientScope => 11,
            Self::InvalidRoute => 12,
            Self::ForcePushOrDeleteForbidden => 13,
            Self::InvalidBranch => 14,
            Self::ProtectedBranchForbidden => 15,
            Self::BranchPrefixDenied => 16,
            Self::MissingDcoSignoff => 17,
            Self::SecretDetected(_) => 18,
            Self::PayloadTooLarge => 19,
            Self::AuditLogFull => 20,
        }
    }
}

/// Category of secret material flagged by [`scan_for_secrets`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SecretKind {
    /// PEM/OpenSSH/PGP private key header.
    PrivateKey = 1,
    /// Cloud, forge, or LLM API token prefix.
    ApiToken = 2,
    /// Printer or device access code marker.
    AccessCode = 3,
    /// Personal device serial number marker.
    PersonalSerial = 4,
}

/// Kernel-attested peer credentials extracted from `SO_PEERCRED`,
/// `SO_PASSPIDFD_THREAD`, and the `AF_VSOCK` transport endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerIdentity {
    /// Peer PID from `SO_PEERCRED`.
    pub pid: u32,
    /// Peer UID from `SO_PEERCRED`.
    pub uid: u32,
    /// Peer GID from `SO_PEERCRED`.
    pub gid: u32,
    /// Stable pidfd inode obtained via `SO_PASSPIDFD_THREAD`.
    pub pidfd_inode: u64,
    /// Anti-reuse pidfd generation identifier from `SO_PASSPIDFD_THREAD`.
    pub pidfd_generation: u64,
    /// Peer `AF_VSOCK` context identifier (CID).
    pub vsock_cid: u32,
}

/// Host-side immutable binding linking a worker slot to one attested peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkerBinding<'a> {
    /// Logical worker identifier assigned by the host supervisor.
    pub worker_id: u32,
    /// Expected UID for the worker process.
    pub expected_uid: u32,
    /// Expected GID for the worker process.
    pub expected_gid: u32,
    /// Expected PID recorded at worker spawn.
    pub bound_pid: u32,
    /// Expected `SO_PASSPIDFD_THREAD` inode recorded at worker spawn.
    pub bound_pidfd_inode: u64,
    /// Expected `SO_PASSPIDFD_THREAD` generation recorded at worker spawn.
    pub bound_pidfd_generation: u64,
    /// Expected guest `AF_VSOCK` CID (`>= MIN_GUEST_VSOCK_CID`, `< u32::MAX`).
    pub bound_vsock_cid: u32,
    /// Host revocation flag; once `true`, all peer requests fail closed.
    pub revoked: bool,
    /// Allowed branch prefix for signing proxy pushes (e.g. `"tp/dab-1196-"`).
    pub branch_prefix: &'a str,
}

/// Verifies `SO_PEERCRED`, `SO_PASSPIDFD_THREAD`, and guest `AF_VSOCK` CID
/// binding against the host's [`WorkerBinding`].
pub const fn verify_peer_identity(
    peer: &PeerIdentity,
    binding: &WorkerBinding<'_>,
) -> Result<(), BrokerError> {
    if binding.revoked {
        return Err(BrokerError::WorkerRevoked);
    }
    if peer.pid == 0
        || peer.pidfd_inode == 0
        || peer.pidfd_generation == 0
        || binding.bound_pid == 0
        || binding.bound_pidfd_inode == 0
        || binding.bound_pidfd_generation == 0
    {
        return Err(BrokerError::MissingPidfdBinding);
    }
    if peer.uid != binding.expected_uid || peer.gid != binding.expected_gid {
        return Err(BrokerError::PeerCredMismatch);
    }
    if peer.pid != binding.bound_pid
        || peer.pidfd_inode != binding.bound_pidfd_inode
        || peer.pidfd_generation != binding.bound_pidfd_generation
    {
        return Err(BrokerError::PidfdMismatch);
    }
    if peer.vsock_cid < MIN_GUEST_VSOCK_CID
        || peer.vsock_cid == u32::MAX
        || binding.bound_vsock_cid < MIN_GUEST_VSOCK_CID
        || binding.bound_vsock_cid == u32::MAX
        || peer.vsock_cid != binding.bound_vsock_cid
    {
        return Err(BrokerError::VsockCidMismatch);
    }
    Ok(())
}

/// Pure transition function advancing a 63-bit packed session word while
/// enforcing strict monotonic replay protection and absorbing revocation.
#[inline]
pub const fn advance_packed_state(current: u64, next_seq: u64) -> Result<u64, BrokerError> {
    if (current & REVOKED_BIT) != 0 {
        return Err(BrokerError::WorkerRevoked);
    }
    let last_seq = current & MAX_PACKED_SEQ;
    if last_seq == MAX_PACKED_SEQ {
        return Err(BrokerError::SequenceExhausted);
    }
    if next_seq == 0 || next_seq > MAX_PACKED_SEQ || next_seq <= last_seq {
        return Err(BrokerError::ReplayOrOutOfOrder);
    }
    Ok(next_seq)
}

/// Lock-free single-word session state packing the absorbing revocation bit
/// (bit 63) and strict monotonic sequence counter (bits `0..=62`).
///
/// Packing both fields into one [`AtomicU64`] guarantees linearizable
/// anti-TOCTOU ordering between [`Self::try_consume_seq`] and [`Self::revoke`]:
/// once `revoke()` completes, no concurrent request can commit a higher sequence.
pub struct WorkerSessionState {
    packed: AtomicU64,
}

impl WorkerSessionState {
    /// Creates an active session starting at sequence `0`.
    pub fn new() -> Self {
        Self {
            packed: AtomicU64::new(0),
        }
    }

    /// Returns `true` if the session has been permanently revoked.
    #[inline]
    pub fn is_revoked(&self) -> bool {
        (self.packed.load(Ordering::Acquire) & REVOKED_BIT) != 0
    }

    /// Returns the highest accepted sequence number so far.
    #[inline]
    pub fn last_seq(&self) -> u64 {
        self.packed.load(Ordering::Acquire) & MAX_PACKED_SEQ
    }

    /// Permanently revokes the session (absorbing transition).
    #[inline]
    pub fn revoke(&self) {
        self.packed.fetch_or(REVOKED_BIT, Ordering::AcqRel);
    }

    /// Atomically validates and consumes `next_seq` if the session is active
    /// and `next_seq` strictly exceeds the prior accepted sequence.
    pub fn try_consume_seq(&self, next_seq: u64) -> Result<u64, BrokerError> {
        let mut current = self.packed.load(Ordering::Acquire);
        loop {
            let next_word = advance_packed_state(current, next_seq)?;
            match self.packed.compare_exchange_weak(
                current,
                next_word,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_word),
                Err(observed) => current = observed,
            }
        }
    }
}

impl Default for WorkerSessionState {
    fn default() -> Self {
        Self::new()
    }
}

/// API token brokering request submitted by an authenticated worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApiRequest<'a> {
    /// HTTP method (`GET`, `POST`, etc.).
    pub method: &'a str,
    /// Request path starting with `/` (must not target `ungate` admin routes).
    pub route: &'a str,
    /// Required scope bitmask (non-zero, must not contain [`SCOPE_ADMIN_UNGATE`]).
    pub scope_required: u16,
    /// Requested token lifetime in seconds (`1..=MAX_TOKEN_TTL_SECS`).
    pub ttl_secs: u64,
    /// Token issuance timestamp (Unix epoch seconds).
    pub issued_epoch_secs: u64,
    /// Current host timestamp (Unix epoch seconds).
    pub now_epoch_secs: u64,
}

#[inline]
const fn ascii_lower(b: u8) -> u8 {
    if b >= b'A' && b <= b'Z' {
        b + (b'a' - b'A')
    } else {
        b
    }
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
        let mut matched = true;
        let mut j = 0;
        while j < needle_lower.len() {
            if ascii_lower(haystack[i + j]) != needle_lower[j] {
                matched = false;
                break;
            }
            j += 1;
        }
        if matched {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
fn contains_ipv4_cgnat(bytes: &[u8]) -> bool {
    // Detects 100.64.0.0/10 (Tailscale / CGNAT SSRF target range).
    let mut i = 0;
    while i + 6 < bytes.len() {
        if matches_prefix(bytes, i, b"100.") {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_digit();
            if prev_ok {
                let mut p = i + 4;
                let mut octet2: u32 = 0;
                let mut digits = 0;
                while p < bytes.len() && bytes[p].is_ascii_digit() && digits < 3 {
                    octet2 = octet2 * 10 + (bytes[p] - b'0') as u32;
                    p += 1;
                    digits += 1;
                }
                if digits > 0
                    && (64..=127).contains(&octet2)
                    && bytes.get(p) == Some(&b'.')
                    && bytes.get(p + 1).is_some_and(u8::is_ascii_digit)
                {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Validates and normalizes an API route, rejecting traversal, encoded bypasses,
/// control characters, SSRF targets, and any `ungate` / admin route.
pub fn validate_api_route(route: &str) -> Result<(), BrokerError> {
    let bytes = route.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ROUTE_BYTES || bytes[0] != b'/' {
        return Err(BrokerError::InvalidRoute);
    }
    // Reject control chars, backslashes, whitespace, and percent-encoded smuggling.
    for &b in bytes {
        if b <= 0x20 || b == 0x7f || b == b'\\' || b == b'%' || b == b'#' || b == b';' {
            return Err(BrokerError::InvalidRoute);
        }
    }
    // Strip query string before segment inspection, still scanning full bytes for admin words.
    let path_end = bytes.iter().position(|&b| b == b'?').unwrap_or(bytes.len());
    let path = &bytes[..path_end];

    let mut start = 0;
    let mut i = 0;
    let mut prev_slash = false;
    while i <= path.len() {
        if i == path.len() || path[i] == b'/' {
            if i == path.len() {
                let seg = &path[start..i];
                if seg == b"." || seg == b".." {
                    return Err(BrokerError::InvalidRoute);
                }
            } else {
                if prev_slash {
                    return Err(BrokerError::InvalidRoute);
                }
                let seg = &path[start..i];
                if seg == b"." || seg == b".." {
                    return Err(BrokerError::InvalidRoute);
                }
                prev_slash = true;
            }
            start = i + 1;
        } else {
            prev_slash = false;
        }
        i += 1;
    }

    // Block ungate, admin, and loopback/metadata/CGNAT SSRF targets anywhere in the route.
    if contains_ascii_ci(bytes, b"ungate")
        || contains_ascii_ci(bytes, b"/admin")
        || contains_ascii_ci(bytes, b"/internal/admin")
        || contains_ascii_ci(bytes, b"127.0.0.1")
        || contains_ascii_ci(bytes, b"localhost")
        || contains_ascii_ci(bytes, b"169.254.169.254")
        || contains_ascii_ci(bytes, b"[::1]")
        || contains_ascii_ci(bytes, b"::1")
        || contains_ipv4_cgnat(bytes)
    {
        return Err(BrokerError::AdminRouteForbidden);
    }
    Ok(())
}

/// Validates a short-lived, scoped API token brokering request.
pub fn check_api_token_request(
    req: &ApiRequest<'_>,
    granted_scopes: u16,
) -> Result<(), BrokerError> {
    if req.ttl_secs == 0 || req.ttl_secs > MAX_TOKEN_TTL_SECS {
        return Err(BrokerError::InvalidTokenTtl);
    }
    if req.now_epoch_secs < req.issued_epoch_secs {
        return Err(BrokerError::InvalidTokenTtl);
    }
    let expires_at = req
        .issued_epoch_secs
        .checked_add(req.ttl_secs)
        .ok_or(BrokerError::InvalidTokenTtl)?;
    if req.now_epoch_secs >= expires_at {
        return Err(BrokerError::TokenExpired);
    }
    if (req.scope_required & SCOPE_ADMIN_UNGATE) != 0 || (granted_scopes & SCOPE_ADMIN_UNGATE) != 0
    {
        return Err(BrokerError::AdminRouteForbidden);
    }
    validate_api_route(req.route)?;
    if req.scope_required == 0 || (req.scope_required & granted_scopes) != req.scope_required {
        return Err(BrokerError::InsufficientScope);
    }
    Ok(())
}

/// Git reference operation requested through the host signing proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitRefOp {
    /// Normal fast-forward branch push.
    Push,
    /// Tag creation/push (denied by default for worker keys).
    Tag,
    /// Remote reference deletion (denied).
    Delete,
    /// Force-push / non-fast-forward rewrite (denied).
    ForcePush,
}

/// Policy-gated Git/SSH signing request submitted by a worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignRequest<'a> {
    /// Target branch or full `refs/heads/...` ref name.
    pub branch: &'a str,
    /// Git operation kind.
    pub op: GitRefOp,
    /// Commit message (must carry a valid DCO 1.1 `Signed-off-by` trailer).
    pub commit_message: &'a str,
    /// Commit diff / signed payload scanned for secret material.
    pub payload: &'a [u8],
}

#[inline]
fn eq_ascii_ci(a: &str, b_lower: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b_lower.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut i = 0;
    while i < ab.len() {
        if ascii_lower(ab[i]) != bb[i] {
            return false;
        }
        i += 1;
    }
    true
}

#[inline]
fn starts_with_ascii_ci(a: &str, prefix_lower: &str) -> bool {
    let ab = a.as_bytes();
    let pb = prefix_lower.as_bytes();
    if ab.len() < pb.len() {
        return false;
    }
    let mut i = 0;
    while i < pb.len() {
        if ascii_lower(ab[i]) != pb[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates a git branch name against syntax hazards, protected/default
/// branches, and the worker's allowlisted prefix.
pub fn validate_worker_branch(branch: &str, worker_prefix: &str) -> Result<(), BrokerError> {
    let raw = branch.as_bytes();
    if raw.is_empty() || raw.len() > MAX_BRANCH_BYTES || worker_prefix.is_empty() {
        return Err(BrokerError::InvalidBranch);
    }
    for &b in raw {
        if b <= 0x20
            || b == 0x7f
            || b == b'\\'
            || b == b'~'
            || b == b'^'
            || b == b':'
            || b == b'*'
            || b == b'?'
            || b == b'['
        {
            return Err(BrokerError::InvalidBranch);
        }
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
        return Err(BrokerError::InvalidBranch);
    }
    if starts_with_ascii_ci(branch, "refs/tags/") {
        return Err(BrokerError::ProtectedBranchForbidden);
    }
    let short = branch.strip_prefix("refs/heads/").unwrap_or(branch);
    if starts_with_ascii_ci(short, "refs/") {
        return Err(BrokerError::ProtectedBranchForbidden);
    }
    if eq_ascii_ci(short, "main")
        || eq_ascii_ci(short, "master")
        || eq_ascii_ci(short, "main3")
        || eq_ascii_ci(short, "trunk")
        || eq_ascii_ci(short, "release")
        || starts_with_ascii_ci(short, "release/")
        || starts_with_ascii_ci(short, "head")
    {
        return Err(BrokerError::ProtectedBranchForbidden);
    }
    let prefix = worker_prefix
        .strip_prefix("refs/heads/")
        .unwrap_or(worker_prefix);
    if prefix.is_empty() {
        return Err(BrokerError::BranchPrefixDenied);
    }
    let allowed = if prefix.ends_with('/') || prefix.ends_with('-') {
        short.starts_with(prefix) && short.len() > prefix.len()
    } else {
        short == prefix
            || (short.starts_with(prefix) && short.as_bytes().get(prefix.len()) == Some(&b'/'))
    };
    if !allowed {
        return Err(BrokerError::BranchPrefixDenied);
    }
    Ok(())
}

/// Verifies that `commit_message` includes at least one standalone valid
/// DCO 1.1 trailer (`Signed-off-by: Name <user@domain>`).
pub fn has_valid_dco_signoff(commit_message: &str) -> bool {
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
        if gt != rest.len() - 1
            || gt <= lt + 3
            || rest.bytes().filter(|&b| b == b'<').count() != 1
            || rest.bytes().filter(|&b| b == b'>').count() != 1
        {
            continue;
        }
        let name = rest[..lt].trim();
        let email = &rest[lt + 1..gt];
        if name.is_empty()
            || email.contains(' ')
            || email.bytes().filter(|&b| b == b'@').count() != 1
        {
            continue;
        }
        let Some(at) = email.find('@') else {
            continue;
        };
        if at == 0 || at + 1 >= email.len() || !email[at + 1..].contains('.') {
            continue;
        }
        return true;
    }
    false
}

#[inline]
const fn is_ascii_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

#[inline]
fn count_token_chars(bytes: &[u8], start: usize, allow_dash_underscore: bool) -> usize {
    let mut n = 0;
    while let Some(&b) = bytes.get(start + n) {
        if is_ascii_alnum(b) || (allow_dash_underscore && (b == b'-' || b == b'_')) {
            n += 1;
        } else {
            break;
        }
    }
    n
}

#[inline]
fn matches_prefix(bytes: &[u8], pos: usize, prefix: &[u8]) -> bool {
    bytes
        .get(pos..pos.saturating_add(prefix.len()))
        .is_some_and(|s| s == prefix)
}

#[inline]
fn is_token_boundary_before(bytes: &[u8], pos: usize) -> bool {
    if pos == 0 {
        return true;
    }
    let prev = bytes[pos - 1];
    !(is_ascii_alnum(prev) || prev == b'_')
}

#[inline]
fn matches_prefix_ci(bytes: &[u8], pos: usize, prefix_lower: &[u8]) -> bool {
    let Some(slice) = bytes.get(pos..pos.saturating_add(prefix_lower.len())) else {
        return false;
    };
    let mut i = 0;
    while i < prefix_lower.len() {
        if ascii_lower(slice[i]) != prefix_lower[i] {
            return false;
        }
        i += 1;
    }
    true
}

#[inline]
fn skip_secret_sep(bytes: &[u8], mut pos: usize) -> usize {
    while matches!(bytes.get(pos), Some(b' ' | b'\t')) {
        pos += 1;
    }
    if matches!(bytes.get(pos), Some(b'"' | b'\'')) {
        pos += 1;
    }
    while matches!(bytes.get(pos), Some(b' ' | b'\t')) {
        pos += 1;
    }
    if matches!(bytes.get(pos), Some(b':' | b'=')) {
        pos += 1;
    }
    while matches!(bytes.get(pos), Some(b' ' | b'\t')) {
        pos += 1;
    }
    if matches!(bytes.get(pos), Some(b'"' | b'\'')) {
        pos += 1;
    }
    pos
}

/// Scans `payload` for private key headers, API tokens, access codes, and
/// personal device serial markers prior to host-side signing.
pub fn scan_for_secrets(payload: &[u8]) -> Result<(), BrokerError> {
    if payload.len() > MAX_SCAN_PAYLOAD_BYTES {
        return Err(BrokerError::PayloadTooLarge);
    }

    const KEY_HEADERS: &[&[u8]] = &[
        b"-----BEGIN PRIVATE KEY-----",
        b"-----BEGIN OPENSSH PRIVATE KEY-----",
        b"-----BEGIN RSA PRIVATE KEY-----",
        b"-----BEGIN EC PRIVATE KEY-----",
        b"-----BEGIN DSA PRIVATE KEY-----",
        b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
        b"-----BEGIN PGP PRIVATE KEY BLOCK-----",
    ];
    const TOKEN_PREFIXES: &[(&[u8], usize, bool)] = &[
        (b"github_pat_", 20, true),
        (b"ghp_", 20, false),
        (b"gho_", 20, false),
        (b"ghu_", 20, false),
        (b"ghs_", 20, false),
        (b"ghr_", 20, false),
        (b"sk-ant-", 12, true),
        (b"sk-proj-", 12, true),
        (b"lin_api_", 16, true),
        (b"glpat-", 12, true),
        (b"xoxb-", 12, true),
        (b"xoxp-", 12, true),
        (b"hf_", 20, false),
        (b"AKIA", 16, false),
        (b"ASIA", 16, false),
    ];
    const ACCESS_CODE_MARKERS: &[&[u8]] =
        &[b"bambu_access_code", b"obn_access_code", b"access_code"];
    const SERIAL_MARKERS: &[&[u8]] = &[b"bambu_dev_id", b"serial_number"];

    let mut i = 0;
    while i < payload.len() {
        let b = payload[i];
        if b == b'-' {
            for hdr in KEY_HEADERS {
                if matches_prefix(payload, i, hdr) {
                    return Err(BrokerError::SecretDetected(SecretKind::PrivateKey));
                }
            }
        }
        if is_token_boundary_before(payload, i) {
            for &(prefix, min_tail, allow_sep) in TOKEN_PREFIXES {
                if matches_prefix(payload, i, prefix) {
                    let tail = count_token_chars(payload, i + prefix.len(), allow_sep);
                    if tail >= min_tail {
                        return Err(BrokerError::SecretDetected(SecretKind::ApiToken));
                    }
                }
            }
            for marker in ACCESS_CODE_MARKERS {
                if matches_prefix_ci(payload, i, marker) {
                    let after = i + marker.len();
                    let val_start = skip_secret_sep(payload, after);
                    if val_start > after && count_token_chars(payload, val_start, false) >= 6 {
                        return Err(BrokerError::SecretDetected(SecretKind::AccessCode));
                    }
                }
            }
            for marker in SERIAL_MARKERS {
                if matches_prefix_ci(payload, i, marker) {
                    let after = i + marker.len();
                    let val_start = skip_secret_sep(payload, after);
                    if val_start > after && count_token_chars(payload, val_start, false) >= 8 {
                        return Err(BrokerError::SecretDetected(SecretKind::PersonalSerial));
                    }
                }
            }
        }
        i += 1;
    }
    Ok(())
}

/// Evaluates a Git/SSH signing request against all host broker policies.
pub fn check_sign_request(
    req: &SignRequest<'_>,
    binding: &WorkerBinding<'_>,
) -> Result<(), BrokerError> {
    if binding.revoked {
        return Err(BrokerError::WorkerRevoked);
    }
    if matches!(
        req.op,
        GitRefOp::ForcePush | GitRefOp::Delete | GitRefOp::Tag
    ) {
        return Err(BrokerError::ForcePushOrDeleteForbidden);
    }
    validate_worker_branch(req.branch, binding.branch_prefix)?;
    if !has_valid_dco_signoff(req.commit_message) {
        return Err(BrokerError::MissingDcoSignoff);
    }
    scan_for_secrets(req.payload)?;
    Ok(())
}

/// Action kind captured in the host-owned append-only audit log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AuditAction {
    /// Broker issued a scoped, short-lived API token.
    TokenBrokered = 1,
    /// Signing proxy approved and signed a policy-compliant Git operation.
    GitSignApproved = 2,
    /// Broker or signing proxy denied a request (fail-closed).
    RequestDenied = 3,
    /// Host supervisor permanently revoked a worker binding.
    WorkerRevoked = 4,
}

/// Single tamper-evident record appended under [`AUDIT_LOG_NAMESPACE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditRecord {
    /// Strictly monotonic host audit record sequence (`1, 2, ...`).
    pub audit_seq: u64,
    /// Worker identifier associated with the event.
    pub worker_id: u32,
    /// Attested peer PID (`SO_PEERCRED`).
    pub peer_pid: u32,
    /// Attested peer pidfd inode (`SO_PASSPIDFD_THREAD`).
    pub peer_pidfd_inode: u64,
    /// Worker request sequence number (`0` for host-initiated revocation).
    pub request_seq: u64,
    /// Host timestamp (Unix epoch seconds).
    pub timestamp_epoch_secs: u64,
    /// Recorded action category.
    pub action: AuditAction,
    /// Zero for allow events; [`BrokerError::code`] for denials.
    pub error_code: u16,
    /// Scope bitmask evaluated for the request.
    pub scope_bits: u16,
    /// Hash chain link to the immediately preceding record's `entry_digest`.
    pub prev_digest: u64,
    /// Chained 64-bit integrity digest over this record and `prev_digest`.
    pub entry_digest: u64,
}

const FNV1A_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
const fn fnv1a_byte(mut h: u64, b: u8) -> u64 {
    h ^= b as u64;
    h.wrapping_mul(FNV1A_PRIME)
}

#[inline]
const fn fnv1a_u64(mut h: u64, v: u64) -> u64 {
    let bytes = v.to_le_bytes();
    let mut i = 0;
    while i < 8 {
        h = fnv1a_byte(h, bytes[i]);
        i += 1;
    }
    h
}

/// Computes the chained integrity digest for an [`AuditRecord`] over all
/// fields preceding `entry_digest`.
pub const fn compute_audit_digest(rec: &AuditRecord) -> u64 {
    let mut h = FNV1A_OFFSET;
    h = fnv1a_u64(h, rec.prev_digest);
    h = fnv1a_u64(h, rec.audit_seq);
    h = fnv1a_u64(h, rec.worker_id as u64);
    h = fnv1a_u64(h, rec.peer_pid as u64);
    h = fnv1a_u64(h, rec.peer_pidfd_inode);
    h = fnv1a_u64(h, rec.request_seq);
    h = fnv1a_u64(h, rec.timestamp_epoch_secs);
    h = fnv1a_byte(h, rec.action as u8);
    h = fnv1a_u64(h, rec.error_code as u64);
    h = fnv1a_u64(h, rec.scope_bits as u64);
    h
}

impl AuditRecord {
    /// Empty placeholder value used to initialize fixed stack rings.
    pub const EMPTY: Self = Self {
        audit_seq: 0,
        worker_id: 0,
        peer_pid: 0,
        peer_pidfd_inode: 0,
        request_seq: 0,
        timestamp_epoch_secs: 0,
        action: AuditAction::RequestDenied,
        error_code: 0,
        scope_bits: 0,
        prev_digest: 0,
        entry_digest: 0,
    };
}

/// Fixed-capacity host-owned append-only audit log (`agents/elysian/audit`).
///
/// Fails closed with [`BrokerError::AuditLogFull`] when capacity `N` is reached
/// so prior forensic entries are never silently overwritten.
pub struct AuditRing<const N: usize> {
    records: [AuditRecord; N],
    len: usize,
    head_digest: u64,
}

impl<const N: usize> AuditRing<N> {
    /// Creates an empty append-only audit ring.
    pub const fn new() -> Self {
        Self {
            records: [AuditRecord::EMPTY; N],
            len: 0,
            head_digest: FNV1A_OFFSET,
        }
    }

    /// Returns the number of recorded entries.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when zero entries have been recorded.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the immutable slice of recorded audit entries in append order.
    #[inline]
    pub fn entries(&self) -> &[AuditRecord] {
        &self.records[..self.len]
    }

    /// Appends one new tamper-evident audit entry, failing closed if full.
    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        worker_id: u32,
        peer_pid: u32,
        peer_pidfd_inode: u64,
        request_seq: u64,
        timestamp_epoch_secs: u64,
        action: AuditAction,
        error_code: u16,
        scope_bits: u16,
    ) -> Result<AuditRecord, BrokerError> {
        if self.len >= N {
            return Err(BrokerError::AuditLogFull);
        }
        let audit_seq = (self.len as u64)
            .checked_add(1)
            .ok_or(BrokerError::SequenceExhausted)?;
        let prev_digest = self.head_digest;
        let mut rec = AuditRecord {
            audit_seq,
            worker_id,
            peer_pid,
            peer_pidfd_inode,
            request_seq,
            timestamp_epoch_secs,
            action,
            error_code,
            scope_bits,
            prev_digest,
            entry_digest: 0,
        };
        rec.entry_digest = compute_audit_digest(&rec);
        self.records[self.len] = rec;
        self.len += 1;
        self.head_digest = rec.entry_digest;
        Ok(rec)
    }

    /// Verifies monotonic sequence numbering and full hash-chain integrity.
    pub fn verify_chain(&self) -> bool {
        let mut expected_prev = FNV1A_OFFSET;
        let mut i = 0;
        while i < self.len {
            let rec = &self.records[i];
            let expected_seq = (i as u64) + 1;
            if rec.audit_seq != expected_seq || rec.prev_digest != expected_prev {
                return false;
            }
            let digest = compute_audit_digest(rec);
            if rec.entry_digest != digest {
                return false;
            }
            expected_prev = digest;
            i += 1;
        }
        expected_prev == self.head_digest
    }
}

impl<const N: usize> Default for AuditRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn sample_binding() -> WorkerBinding<'static> {
        WorkerBinding {
            worker_id: 7,
            expected_uid: 1000,
            expected_gid: 1000,
            bound_pid: 4242,
            bound_pidfd_inode: 9001,
            bound_pidfd_generation: 3,
            bound_vsock_cid: 17,
            revoked: false,
            branch_prefix: "tp/dab-1196-",
        }
    }

    fn sample_peer() -> PeerIdentity {
        PeerIdentity {
            pid: 4242,
            uid: 1000,
            gid: 1000,
            pidfd_inode: 9001,
            pidfd_generation: 3,
            vsock_cid: 17,
        }
    }

    #[test]
    fn peer_identity_enforces_pidfd_cred_cid_and_revocation() {
        let b = sample_binding();
        let p = sample_peer();
        assert_eq!(verify_peer_identity(&p, &b), Ok(()));

        let mut no_pidfd = p;
        no_pidfd.pidfd_inode = 0;
        assert_eq!(
            verify_peer_identity(&no_pidfd, &b),
            Err(BrokerError::MissingPidfdBinding)
        );

        let mut reused_pid = p;
        reused_pid.pidfd_generation = 4;
        assert_eq!(
            verify_peer_identity(&reused_pid, &b),
            Err(BrokerError::PidfdMismatch)
        );

        let mut wrong_uid = p;
        wrong_uid.uid = 0;
        assert_eq!(
            verify_peer_identity(&wrong_uid, &b),
            Err(BrokerError::PeerCredMismatch)
        );

        let mut host_cid = p;
        host_cid.vsock_cid = 2;
        assert_eq!(
            verify_peer_identity(&host_cid, &b),
            Err(BrokerError::VsockCidMismatch)
        );

        let mut revoked_b = b;
        revoked_b.revoked = true;
        assert_eq!(
            verify_peer_identity(&p, &revoked_b),
            Err(BrokerError::WorkerRevoked)
        );
    }

    #[test]
    fn session_sequence_is_strictly_monotonic_and_revocation_absorbs() {
        let sess = WorkerSessionState::new();
        assert_eq!(
            sess.try_consume_seq(0),
            Err(BrokerError::ReplayOrOutOfOrder)
        );
        assert_eq!(sess.try_consume_seq(1), Ok(1));
        assert_eq!(
            sess.try_consume_seq(1),
            Err(BrokerError::ReplayOrOutOfOrder)
        );
        assert_eq!(sess.try_consume_seq(5), Ok(5));
        assert_eq!(
            sess.try_consume_seq(4),
            Err(BrokerError::ReplayOrOutOfOrder)
        );
        assert_eq!(
            sess.try_consume_seq(REVOKED_BIT),
            Err(BrokerError::ReplayOrOutOfOrder)
        );
        sess.revoke();
        assert!(sess.is_revoked());
        assert_eq!(sess.try_consume_seq(6), Err(BrokerError::WorkerRevoked));
        assert_eq!(
            advance_packed_state(REVOKED_BIT | 5, 6),
            Err(BrokerError::WorkerRevoked)
        );
        assert_eq!(
            advance_packed_state(MAX_PACKED_SEQ, 1),
            Err(BrokerError::SequenceExhausted)
        );
    }

    #[test]
    fn api_token_blocks_ungate_admin_evasion_and_bad_ttl() {
        let ok = ApiRequest {
            method: "POST",
            route: "/api/v1/repos/elysian-realm/pulls",
            scope_required: SCOPE_OPEN_PR,
            ttl_secs: 300,
            issued_epoch_secs: 1000,
            now_epoch_secs: 1100,
        };
        assert_eq!(
            check_api_token_request(&ok, SCOPE_OPEN_PR | SCOPE_READ_REPO),
            Ok(())
        );

        for bad_route in [
            "/ungate/keys",
            "/api/v1/UnGaTe/rotate",
            "/admin/users",
            "//api/v1/pulls",
            "/api/../ungate",
            "/api/%75ngate",
            "/api/v1/pulls\n",
            "relative/path",
            "/api/v1/proxy?target=/admin/users",
            "/api/v1/call?service=ungate",
            "/api/v1/call?next=/InTeRnAl/AdMiN/reset",
            "/api/v1/proxy?url=http://127.0.0.1:8080",
            "/api/v1/proxy?host=LocalHost",
            "/api/v1/proxy?meta=169.254.169.254",
            "/api/v1/proxy?v6=[::1]",
            "/api/v1/proxy?tail=100.64.1.2",
            "/api/v1/proxy?tail=100.127.255.254",
        ] {
            let mut r = ok;
            r.route = bad_route;
            assert!(
                check_api_token_request(&r, SCOPE_OPEN_PR).is_err(),
                "{bad_route}"
            );
        }

        let mut admin_scope = ok;
        admin_scope.scope_required = SCOPE_ADMIN_UNGATE;
        assert_eq!(
            check_api_token_request(&admin_scope, SCOPE_ADMIN_UNGATE),
            Err(BrokerError::AdminRouteForbidden)
        );

        let mut expired = ok;
        expired.now_epoch_secs = 1300;
        assert_eq!(
            check_api_token_request(&expired, SCOPE_OPEN_PR),
            Err(BrokerError::TokenExpired)
        );

        let mut too_long = ok;
        too_long.ttl_secs = MAX_TOKEN_TTL_SECS + 1;
        assert_eq!(
            check_api_token_request(&too_long, SCOPE_OPEN_PR),
            Err(BrokerError::InvalidTokenTtl)
        );
    }

    #[test]
    fn git_sign_proxy_checks_branch_dco_and_dynamic_secrets() {
        let b = sample_binding();
        let dco =
            "feat(broker): add policy checks\n\nSigned-off-by: Test User <test@example.org>\n";
        let ok = SignRequest {
            branch: "refs/heads/tp/dab-1196-broker",
            op: GitRefOp::Push,
            commit_message: dco,
            payload: b"clean diff line\n",
        };
        assert_eq!(check_sign_request(&ok, &b), Ok(()));

        let mut force = ok;
        force.op = GitRefOp::ForcePush;
        assert_eq!(
            check_sign_request(&force, &b),
            Err(BrokerError::ForcePushOrDeleteForbidden)
        );

        let mut main_branch = ok;
        main_branch.branch = "refs/heads/main";
        assert_eq!(
            check_sign_request(&main_branch, &b),
            Err(BrokerError::ProtectedBranchForbidden)
        );

        let mut other_worker = ok;
        other_worker.branch = "tp/dab-9999-escape";
        assert_eq!(
            check_sign_request(&other_worker, &b),
            Err(BrokerError::BranchPrefixDenied)
        );

        let mut no_dco = ok;
        no_dco.commit_message = "feat(broker): missing trailer\n";
        assert_eq!(
            check_sign_request(&no_dco, &b),
            Err(BrokerError::MissingDcoSignoff)
        );

        // Assemble synthetic secret markers dynamically so repo scanners stay clean.
        let mut fake_key = String::from("-----BEGIN ");
        fake_key.push_str("OPENSSH PRIVATE KEY-----");
        assert_eq!(
            scan_for_secrets(fake_key.as_bytes()),
            Err(BrokerError::SecretDetected(SecretKind::PrivateKey))
        );

        let mut fake_tok = String::from("ghp_");
        for _ in 0..24 {
            fake_tok.push('A');
        }
        assert_eq!(
            scan_for_secrets(fake_tok.as_bytes()),
            Err(BrokerError::SecretDetected(SecretKind::ApiToken))
        );

        let mut fake_code = String::from("BAMBU_ACCESS_CODE=");
        fake_code.push_str("12345678");
        assert_eq!(
            scan_for_secrets(fake_code.as_bytes()),
            Err(BrokerError::SecretDetected(SecretKind::AccessCode))
        );

        let mut fake_code_quoted = String::from("BAMBU_ACCESS_CODE=");
        fake_code_quoted.push_str("\"12345678\"");
        assert_eq!(
            scan_for_secrets(fake_code_quoted.as_bytes()),
            Err(BrokerError::SecretDetected(SecretKind::AccessCode))
        );

        let mut fake_serial = String::from("BAMBU_DEV_ID=");
        fake_serial.push_str("00M09A123456789");
        assert_eq!(
            scan_for_secrets(fake_serial.as_bytes()),
            Err(BrokerError::SecretDetected(SecretKind::PersonalSerial))
        );

        let mut fake_serial_quoted = String::from("BAMBU_DEV_ID=");
        fake_serial_quoted.push_str("\"00M09A123456789\"");
        assert_eq!(
            scan_for_secrets(fake_serial_quoted.as_bytes()),
            Err(BrokerError::SecretDetected(SecretKind::PersonalSerial))
        );

        // Phase-2 Purple-Team (#4482) regressions:
        // 1. Cross-worker prefix collision (worker-1 must not match worker-10-evil).
        assert_eq!(validate_worker_branch("tp/worker-1", "tp/worker-1"), Ok(()));
        assert_eq!(
            validate_worker_branch("tp/worker-1/fix", "tp/worker-1"),
            Ok(())
        );
        assert_eq!(
            validate_worker_branch("tp/worker-10-evil", "tp/worker-1"),
            Err(BrokerError::BranchPrefixDenied)
        );
        assert_eq!(
            validate_worker_branch("tp/worker-1-evil", "tp/worker-1"),
            Err(BrokerError::BranchPrefixDenied)
        );
        // 2. Git ref '?' and '[' rejection.
        assert_eq!(
            validate_worker_branch("tp/dab-1196-a?b", "tp/dab-1196-"),
            Err(BrokerError::InvalidBranch)
        );
        assert_eq!(
            validate_worker_branch("tp/dab-1196-a[0]", "tp/dab-1196-"),
            Err(BrokerError::InvalidBranch)
        );
        // 3. Case-insensitive protected branches.
        assert_eq!(
            validate_worker_branch("MAIN", "main"),
            Err(BrokerError::ProtectedBranchForbidden)
        );
        assert_eq!(
            validate_worker_branch("ReLeAsE/1.0", "release/"),
            Err(BrokerError::ProtectedBranchForbidden)
        );
        assert_eq!(
            validate_worker_branch("ReFs/TaGs/v1.0", "refs/"),
            Err(BrokerError::ProtectedBranchForbidden)
        );
        // 4. Multi-'@' DCO rejection.
        assert!(!has_valid_dco_signoff(
            "Signed-off-by: User <a@b@example.org>\n"
        ));
        assert!(!has_valid_dco_signoff(
            "Signed-off-by: User <a@example.org> <b@example.org>\n"
        ));
        // 5. Spaced and case-insensitive secret markers.
        let mut spaced_code = String::from("bambu_access_code");
        spaced_code.push_str("  =  \"12345678\"");
        assert_eq!(
            scan_for_secrets(spaced_code.as_bytes()),
            Err(BrokerError::SecretDetected(SecretKind::AccessCode))
        );
        let mut spaced_serial = String::from("Serial_Number");
        spaced_serial.push_str(" : '00M09A123456789'");
        assert_eq!(
            scan_for_secrets(spaced_serial.as_bytes()),
            Err(BrokerError::SecretDetected(SecretKind::PersonalSerial))
        );
    }

    #[test]
    fn audit_ring_is_hash_chained_and_fails_closed_when_full() {
        let mut ring: AuditRing<2> = AuditRing::new();
        let r1 = ring
            .append(
                7,
                4242,
                9001,
                1,
                1000,
                AuditAction::TokenBrokered,
                0,
                SCOPE_OPEN_PR,
            )
            .expect("append 1");
        let r2 = ring
            .append(
                7,
                4242,
                9001,
                2,
                1001,
                AuditAction::RequestDenied,
                BrokerError::AdminRouteForbidden.code(),
                SCOPE_ADMIN_UNGATE,
            )
            .expect("append 2");
        assert_eq!(r1.audit_seq, 1);
        assert_eq!(r2.prev_digest, r1.entry_digest);
        assert!(ring.verify_chain());
        assert_eq!(
            ring.append(7, 4242, 9001, 3, 1002, AuditAction::WorkerRevoked, 0, 0),
            Err(BrokerError::AuditLogFull)
        );
        // Simulate in-place tampering and verify chain check detects it.
        ring.records[0].worker_id = 99;
        assert!(!ring.verify_chain());
    }
}
