//! Safety-critical Requirements Traceability Matrix (RTM) verifier covering
//! `DO-178C`, `ISO 26262`, `IEC 61508`, and `AMC 20-193`.

/// Functional safety / assurance standard governing a requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafetyStandard {
    /// Airborne software (`DO-178C` DAL-A..D).
    Do178c,
    /// Automotive functional safety (`ISO 26262` ASIL-A..D).
    Iso26262,
    /// Industrial functional safety (`IEC 61508` SIL-1..4).
    Iec61508,
    /// Airborne multi-core processors (`AMC 20-193` IDAL-A..D).
    Amc20193,
}

/// Normalized criticality tier mapped across the four supported standards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Criticality {
    /// Lowest tier (DAL-D / QM / SIL-1 / IDAL-D).
    Low,
    /// Moderate tier (DAL-C / ASIL-B / SIL-2 / IDAL-C).
    Medium,
    /// High safety-critical tier (DAL-B / ASIL-C / SIL-3 / IDAL-B).
    High,
    /// Highest safety-critical tier (DAL-A / ASIL-D / SIL-4 / IDAL-A).
    Catastrophic,
}

impl Criticality {
    /// Returns `true` for safety-critical tiers that forbid waivers and demand
    /// both test and formal verification evidence.
    #[must_use]
    pub const fn is_safety_critical(self) -> bool {
        matches!(self, Criticality::High | Criticality::Catastrophic)
    }
}

/// Verification lifecycle state for a single requirement row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationStatus {
    /// No completed verification evidence attached.
    Unverified,
    /// Verification is still in progress.
    InProgress,
    /// All required verification evidence passed.
    Verified,
    /// Formally waived (forbidden for `High` and `Catastrophic` tiers).
    Waived,
}

/// Single requirement entry in an RTM completeness audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequirementRecord {
    /// Unique numeric requirement identifier.
    pub id: u64,
    /// Governing standard.
    pub standard: SafetyStandard,
    /// Normalized criticality tier.
    pub criticality: Criticality,
    /// Requirement traces to an architecture/design artifact.
    pub has_design_link: bool,
    /// Requirement traces to an implementation artifact.
    pub has_impl_link: bool,
    /// Dynamic test evidence exists and passed.
    pub has_test_evidence: bool,
    /// Formal verification evidence (Kani/Verus/Miri/Loom) exists and passed.
    pub has_formal_evidence: bool,
    /// Waiver carries explicit safety-officer sign-off.
    pub waiver_signed: bool,
    /// Lifecycle status.
    pub status: VerificationStatus,
}

/// Errors emitted when an RTM audit fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtmError {
    /// Matrix contained zero requirements.
    EmptyMatrix,
    /// Duplicate requirement ID detected.
    DuplicateId {
        /// Conflicting requirement ID.
        id: u64,
    },
    /// Safety-critical (`High`/`Catastrophic`) requirement attempted a waiver.
    CriticalWaiverForbidden {
        /// Requirement ID attempting waiver.
        id: u64,
    },
    /// Requirement lacked mandatory links, evidence, or `Verified` status.
    IncompleteRequirement {
        /// Incomplete requirement ID.
        id: u64,
    },
    /// Verification artifacts exist that trace to no requirement.
    OrphanEvidence {
        /// Number of orphaned artifacts.
        count: usize,
    },
}

/// Summary returned when an RTM audit passes completely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtmSummary {
    /// Total requirements checked.
    pub total: usize,
    /// Safety-critical (`High`/`Catastrophic`) requirements verified.
    pub critical_verified: usize,
    /// Non-critical requirements satisfied by signed waiver.
    pub waived: usize,
}

/// Pure fail-closed completeness check for one [`RequirementRecord`].
#[must_use]
pub const fn is_requirement_complete(req: RequirementRecord) -> bool {
    if !req.has_design_link || !req.has_impl_link {
        return false;
    }
    if req.criticality.is_safety_critical() {
        return matches!(req.status, VerificationStatus::Verified)
            && req.has_test_evidence
            && req.has_formal_evidence;
    }
    match req.status {
        VerificationStatus::Verified => req.has_test_evidence,
        VerificationStatus::Waived => req.waiver_signed,
        VerificationStatus::Unverified | VerificationStatus::InProgress => false,
    }
}

/// Verify an entire RTM matrix fail-closed.
pub fn verify_rtm_matrix(
    records: &[RequirementRecord],
    orphan_evidence_count: usize,
) -> Result<RtmSummary, RtmError> {
    if records.is_empty() {
        return Err(RtmError::EmptyMatrix);
    }
    if orphan_evidence_count > 0 {
        return Err(RtmError::OrphanEvidence {
            count: orphan_evidence_count,
        });
    }

    let mut critical_verified = 0usize;
    let mut waived = 0usize;

    for (i, &req) in records.iter().enumerate() {
        for &prev in &records[..i] {
            if prev.id == req.id {
                return Err(RtmError::DuplicateId { id: req.id });
            }
        }
        if req.criticality.is_safety_critical() && matches!(req.status, VerificationStatus::Waived)
        {
            return Err(RtmError::CriticalWaiverForbidden { id: req.id });
        }
        if !is_requirement_complete(req) {
            return Err(RtmError::IncompleteRequirement { id: req.id });
        }
        if req.criticality.is_safety_critical() {
            critical_verified += 1;
        } else if matches!(req.status, VerificationStatus::Waived) {
            waived += 1;
        }
    }

    Ok(RtmSummary {
        total: records.len(),
        critical_verified,
        waived,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verified_critical(id: u64, standard: SafetyStandard) -> RequirementRecord {
        RequirementRecord {
            id,
            standard,
            criticality: Criticality::Catastrophic,
            has_design_link: true,
            has_impl_link: true,
            has_test_evidence: true,
            has_formal_evidence: true,
            waiver_signed: false,
            status: VerificationStatus::Verified,
        }
    }

    #[test]
    fn rtm_passes_complete_matrix_and_rejects_gaps_fail_closed() {
        let ok_records = [
            verified_critical(1, SafetyStandard::Do178c),
            verified_critical(2, SafetyStandard::Iso26262),
            verified_critical(3, SafetyStandard::Iec61508),
            RequirementRecord {
                id: 4,
                standard: SafetyStandard::Amc20193,
                criticality: Criticality::Low,
                has_design_link: true,
                has_impl_link: true,
                has_test_evidence: false,
                has_formal_evidence: false,
                waiver_signed: true,
                status: VerificationStatus::Waived,
            },
        ];
        let summary = verify_rtm_matrix(&ok_records, 0).unwrap();
        assert_eq!(summary.total, 4);
        assert_eq!(summary.critical_verified, 3);
        assert_eq!(summary.waived, 1);

        assert_eq!(verify_rtm_matrix(&[], 0), Err(RtmError::EmptyMatrix));
        assert_eq!(
            verify_rtm_matrix(&ok_records, 2),
            Err(RtmError::OrphanEvidence { count: 2 })
        );

        let mut dup = ok_records;
        dup[1].id = 1;
        assert_eq!(
            verify_rtm_matrix(&dup, 0),
            Err(RtmError::DuplicateId { id: 1 })
        );

        let mut waived_crit = ok_records;
        waived_crit[0].status = VerificationStatus::Waived;
        waived_crit[0].waiver_signed = true;
        assert_eq!(
            verify_rtm_matrix(&waived_crit, 0),
            Err(RtmError::CriticalWaiverForbidden { id: 1 })
        );

        let mut no_formal = ok_records;
        no_formal[2].has_formal_evidence = false;
        assert_eq!(
            verify_rtm_matrix(&no_formal, 0),
            Err(RtmError::IncompleteRequirement { id: 3 })
        );
    }
}
