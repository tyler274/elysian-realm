//! Fail-closed release gate aggregation across all 11 required assurance
//! domains (`DAB-414`).

use alloc::string::String;
use alloc::vec::Vec;

/// Total number of mandatory assurance domains for a release gate decision.
pub const REQUIRED_DOMAIN_COUNT: usize = 11;

/// Bitmask with bits `0..REQUIRED_DOMAIN_COUNT` set (`0x07FF`).
pub const ALL_DOMAINS_MASK: u16 = 0x07FF;

/// Canonical assurance domain covered by the unified release gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum AssuranceDomain {
    /// HSRForge / shader & asset compilation oracle.
    HsrForge = 0,
    /// Multi-hypervisor / multi-OS nested virtualization matrix oracle.
    NestedVirt = 1,
    /// `relibc` / POSIX libc conformance oracle.
    Libc = 2,
    /// GPUDirect Storage / LLM prefetch & fallback oracle.
    GdsLlm = 3,
    /// CUDA ecosystem ABI and runtime conformance oracle.
    CudaEcosystem = 4,
    /// ONNX-on-CUDA runtime conformance oracle.
    Onnx = 5,
    /// PyTorch-on-CUDA runtime conformance oracle.
    Pytorch = 6,
    /// First-party GPU conformance oracle.
    FirstpartyGpu = 7,
    /// Browser compatibility oracle.
    BrowserCompat = 8,
    /// OCI container runtime compatibility oracle.
    OciOracle = 9,
    /// End-to-end checkout, guardrail, deploy, fault-injection, and rollback oracle.
    E2eDeploy = 10,
}

impl AssuranceDomain {
    /// All 11 mandatory domains in deterministic canonical order.
    pub const ALL: [Self; REQUIRED_DOMAIN_COUNT] = [
        Self::HsrForge,
        Self::NestedVirt,
        Self::Libc,
        Self::GdsLlm,
        Self::CudaEcosystem,
        Self::Onnx,
        Self::Pytorch,
        Self::FirstpartyGpu,
        Self::BrowserCompat,
        Self::OciOracle,
        Self::E2eDeploy,
    ];

    /// Stable machine-readable domain identifier used in JSON reports.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HsrForge => "hsrforge",
            Self::NestedVirt => "nested-virt",
            Self::Libc => "libc",
            Self::GdsLlm => "gds-llm",
            Self::CudaEcosystem => "cuda-ecosystem",
            Self::Onnx => "onnx",
            Self::Pytorch => "pytorch",
            Self::FirstpartyGpu => "firstparty-gpu",
            Self::BrowserCompat => "browser-compat",
            Self::OciOracle => "oci-oracle",
            Self::E2eDeploy => "e2e-deploy",
        }
    }

    /// Zero-based canonical index (`0..REQUIRED_DOMAIN_COUNT`).
    #[inline]
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Single-bit presence mask (`1u16 << self.index()`).
    #[inline]
    #[must_use]
    pub const fn bit(self) -> u16 {
        1u16 << (self as u32)
    }
}

/// Verdict reported by one domain oracle.
///
/// [`DomainVerdict::HardwareBlocked`] carries a validated canonical ticket ID
/// (`DAB-<digits>`) and is strictly distinct from [`DomainVerdict::Pass`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainVerdict {
    /// Domain oracle passed with full software verification evidence.
    Pass,
    /// Domain oracle failed or violated a required contract invariant.
    Fail {
        /// Human-readable failure reason (RFC 8259-escaped on JSON output).
        reason: String,
    },
    /// Domain check is blocked on physical hardware tracked by a canonical ticket.
    HardwareBlocked {
        /// Canonical blocker ticket identifier (`DAB-<digits>`).
        ticket: String,
    },
}

/// One domain submission passed into [`aggregate_release_gate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainEntry {
    /// Assurance domain represented by this entry.
    pub domain: AssuranceDomain,
    /// Domain verdict (`Pass`, `Fail`, or `HardwareBlocked`).
    pub verdict: DomainVerdict,
    /// `true` iff the domain's formal proof manifest entry is bound (`unbound=0`).
    pub proof_bound: bool,
}

/// Unified fail-closed release gate outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ReleaseGateDecision {
    /// Gate failed (at least one failure, missing domain, duplicate, or unbound proof).
    Fail = 0,
    /// All 11 domains present and proof-bound with zero failures, but at least
    /// one domain is blocked on physical hardware. Never equivalent to `Pass`.
    BlockedOnHardware = 1,
    /// All 11 domains present, proof-bound, and strictly `Pass`.
    Pass = 2,
}

impl ReleaseGateDecision {
    /// Stable lowercase identifier emitted in JSON summaries.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fail => "fail",
            Self::BlockedOnHardware => "hardware_blocked",
            Self::Pass => "pass",
        }
    }

    /// Returns `true` strictly for [`ReleaseGateDecision::Pass`].
    #[inline]
    #[must_use]
    pub const fn is_pass(self) -> bool {
        matches!(self, Self::Pass)
    }

    /// Decodes a 2-bit latch tag into a [`ReleaseGateDecision`], failing closed
    /// to [`ReleaseGateDecision::Fail`] on reserved tag values.
    #[inline]
    #[must_use]
    pub const fn from_tag(tag: u8) -> Self {
        match tag & 0x3 {
            2 => Self::Pass,
            1 => Self::BlockedOnHardware,
            _ => Self::Fail,
        }
    }
}

/// Complete deterministic output of [`aggregate_release_gate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateAggregation {
    /// Overall fail-closed gate decision.
    pub decision: ReleaseGateDecision,
    /// Count of entries with [`DomainVerdict::Pass`].
    pub passed_count: usize,
    /// Count of entries with [`DomainVerdict::Fail`].
    pub failed_count: usize,
    /// Count of entries with [`DomainVerdict::HardwareBlocked`].
    pub hardware_blocked_count: usize,
    /// Bitmask of required domains absent from the submission.
    pub missing_mask: u16,
    /// Bitmask of domains submitted more than once.
    pub duplicate_mask: u16,
    /// Bitmask of domains with `proof_bound == false`.
    pub unbound_proof_mask: u16,
    /// Submitted entries sorted deterministically by [`AssuranceDomain::index`].
    pub entries: Vec<DomainEntry>,
}

/// Fail-closed validation or latch error returned by `elysian-assurance-gate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateError {
    /// Hardware-blocker ticket ID is malformed (expected canonical `DAB-<digits>`).
    InvalidTicketId,
    /// Gate latch has already been sealed and rejects mutation.
    LatchSealed,
    /// Supplied latch epoch does not match or exceeds `MAX_EPOCH`.
    EpochMismatch,
    /// Attempted to downgrade or illegally transition latch state.
    InvalidLatchTransition,
}

/// Returns `true` iff `ticket` matches canonical `DAB-<nonzero><digits>*` with
/// total byte length `<= 16` (no whitespace, sign, leading zero, or control bytes).
#[must_use]
pub fn is_valid_ticket_id(ticket: &str) -> bool {
    let bytes = ticket.as_bytes();
    if bytes.len() < 5 || bytes.len() > 16 {
        return false;
    }
    if bytes[0] != b'D' || bytes[1] != b'A' || bytes[2] != b'B' || bytes[3] != b'-' {
        return false;
    }
    if bytes[4] < b'1' || bytes[4] > b'9' {
        return false;
    }
    let mut i = 5;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            return false;
        }
        i += 1;
    }
    true
}

/// Pure arithmetic release-gate classifier shared with Kani and Verus proofs.
///
/// Returns `ReleaseGateDecision::Fail` unless all 11 domains are present with
/// zero duplicates, zero unbound proofs, and zero failures. Returns
/// `ReleaseGateDecision::BlockedOnHardware` when `blocked_count > 0`, and
/// `ReleaseGateDecision::Pass` only when `passed_count == 11` and
/// `blocked_count == 0`.
#[inline]
#[must_use]
pub const fn classify_gate_decision(
    seen_mask: u16,
    duplicate_mask: u16,
    unbound_proof_mask: u16,
    passed_count: u8,
    failed_count: u8,
    blocked_count: u8,
) -> ReleaseGateDecision {
    if seen_mask != ALL_DOMAINS_MASK
        || duplicate_mask != 0
        || unbound_proof_mask != 0
        || failed_count > 0
    {
        return ReleaseGateDecision::Fail;
    }
    let total = (passed_count as u16) + (blocked_count as u16);
    if total != REQUIRED_DOMAIN_COUNT as u16 {
        return ReleaseGateDecision::Fail;
    }
    if blocked_count > 0 {
        return ReleaseGateDecision::BlockedOnHardware;
    }
    if passed_count == REQUIRED_DOMAIN_COUNT as u8 {
        ReleaseGateDecision::Pass
    } else {
        ReleaseGateDecision::Fail
    }
}

/// Aggregates domain verdicts into a single fail-closed [`GateAggregation`].
///
/// Rejects malformed `HardwareBlocked` ticket identifiers with
/// [`GateError::InvalidTicketId`]. Any missing domain, duplicate domain,
/// unbound proof, or `Fail` verdict produces [`ReleaseGateDecision::Fail`].
/// Any remaining `HardwareBlocked` verdict produces
/// [`ReleaseGateDecision::BlockedOnHardware`], never `Pass`.
pub fn aggregate_release_gate(entries: &[DomainEntry]) -> Result<GateAggregation, GateError> {
    let mut seen_mask: u16 = 0;
    let mut duplicate_mask: u16 = 0;
    let mut unbound_proof_mask: u16 = 0;
    let mut passed_count: usize = 0;
    let mut failed_count: usize = 0;
    let mut hardware_blocked_count: usize = 0;

    let mut sorted = Vec::with_capacity(entries.len());
    for entry in entries {
        if let DomainVerdict::HardwareBlocked { ticket } = &entry.verdict
            && !is_valid_ticket_id(ticket)
        {
            return Err(GateError::InvalidTicketId);
        }
        let bit = entry.domain.bit();
        if (seen_mask & bit) != 0 {
            duplicate_mask |= bit;
        }
        seen_mask |= bit;
        if !entry.proof_bound {
            unbound_proof_mask |= bit;
        }
        match &entry.verdict {
            DomainVerdict::Pass => passed_count = passed_count.saturating_add(1),
            DomainVerdict::Fail { .. } => failed_count = failed_count.saturating_add(1),
            DomainVerdict::HardwareBlocked { .. } => {
                hardware_blocked_count = hardware_blocked_count.saturating_add(1);
            }
        }
        sorted.push(entry.clone());
    }

    sorted.sort_by_key(|e| e.domain.index());
    let missing_mask = ALL_DOMAINS_MASK & !seen_mask;
    let decision = classify_gate_decision(
        seen_mask,
        duplicate_mask,
        unbound_proof_mask,
        passed_count.min(u8::MAX as usize) as u8,
        failed_count.min(u8::MAX as usize) as u8,
        hardware_blocked_count.min(u8::MAX as usize) as u8,
    );

    Ok(GateAggregation {
        decision,
        passed_count,
        failed_count,
        hardware_blocked_count,
        missing_mask,
        duplicate_mask,
        unbound_proof_mask,
        entries: sorted,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use alloc::string::ToString;

    fn all_pass() -> Vec<DomainEntry> {
        AssuranceDomain::ALL
            .iter()
            .map(|&domain| DomainEntry {
                domain,
                verdict: DomainVerdict::Pass,
                proof_bound: true,
            })
            .collect()
    }

    #[test]
    fn ticket_id_validation_is_strict() {
        assert!(is_valid_ticket_id("DAB-1"));
        assert!(is_valid_ticket_id("DAB-638"));
        assert!(is_valid_ticket_id("DAB-1213"));
        assert!(!is_valid_ticket_id(""));
        assert!(!is_valid_ticket_id("DAB-"));
        assert!(!is_valid_ticket_id("DAB-0"));
        assert!(!is_valid_ticket_id("DAB-0638"));
        assert!(!is_valid_ticket_id("DAB-+638"));
        assert!(!is_valid_ticket_id("TYL-638"));
        assert!(!is_valid_ticket_id("DAB-638\n"));
        assert!(!is_valid_ticket_id("DAB-1234567890123"));
    }

    #[test]
    fn aggregator_enforces_all_domains_and_never_conflates_hw_blocked_with_pass() {
        let ok = aggregate_release_gate(&all_pass()).unwrap();
        assert_eq!(ok.decision, ReleaseGateDecision::Pass);
        assert_eq!(ok.passed_count, REQUIRED_DOMAIN_COUNT);
        assert_eq!(ok.missing_mask, 0);
        assert_eq!(ok.duplicate_mask, 0);
        assert_eq!(ok.unbound_proof_mask, 0);

        let mut blocked = all_pass();
        blocked[1].verdict = DomainVerdict::HardwareBlocked {
            ticket: "DAB-638".to_string(),
        };
        let b = aggregate_release_gate(&blocked).unwrap();
        assert_eq!(b.decision, ReleaseGateDecision::BlockedOnHardware);
        assert!(!b.decision.is_pass());
        assert_eq!(b.hardware_blocked_count, 1);

        let mut missing = all_pass();
        missing.pop();
        let m = aggregate_release_gate(&missing).unwrap();
        assert_eq!(m.decision, ReleaseGateDecision::Fail);
        assert_eq!(m.missing_mask, AssuranceDomain::E2eDeploy.bit());

        let mut dup = all_pass();
        dup.push(dup[0].clone());
        let d = aggregate_release_gate(&dup).unwrap();
        assert_eq!(d.decision, ReleaseGateDecision::Fail);
        assert_eq!(d.duplicate_mask, AssuranceDomain::HsrForge.bit());

        let mut unbound = all_pass();
        unbound[4].proof_bound = false;
        let u = aggregate_release_gate(&unbound).unwrap();
        assert_eq!(u.decision, ReleaseGateDecision::Fail);
        assert_eq!(u.unbound_proof_mask, AssuranceDomain::CudaEcosystem.bit());

        let mut bad_ticket = all_pass();
        bad_ticket[1].verdict = DomainVerdict::HardwareBlocked {
            ticket: "".to_string(),
        };
        assert_eq!(
            aggregate_release_gate(&bad_ticket),
            Err(GateError::InvalidTicketId)
        );
    }

    #[test]
    fn fail_overrides_hardware_blocked() {
        let mut entries = all_pass();
        entries[1].verdict = DomainVerdict::HardwareBlocked {
            ticket: "DAB-638".to_string(),
        };
        entries[3].verdict = DomainVerdict::Fail {
            reason: "gds mismatch".to_string(),
        };
        let agg = aggregate_release_gate(&entries).unwrap();
        assert_eq!(agg.decision, ReleaseGateDecision::Fail);
        assert_eq!(agg.failed_count, 1);
        assert_eq!(agg.hardware_blocked_count, 1);
    }
}
