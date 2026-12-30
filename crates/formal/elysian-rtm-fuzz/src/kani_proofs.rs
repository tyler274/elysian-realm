//! Zero-assumption Kani proofs for `elysian-rtm-fuzz` (`DAB-225`).

use crate::corpus::{CorpusPromoter, PromoteOutcome};
use crate::elysiatrace::{
    ELYSIATRACE_HEADER_LEN, ELYSIATRACE_VERSION, TraceError, encode_elysiatrace_header,
    minimize_crash_payload, parse_elysiatrace,
};
use crate::rtm::{
    Criticality, RequirementRecord, SafetyStandard, VerificationStatus, is_requirement_complete,
};

#[kani::proof]
fn proof_rtm_critical_requirements_fail_closed() {
    let is_catastrophic: bool = kani::any();
    let status = match kani::any::<u8>() % 4 {
        0 => VerificationStatus::Unverified,
        1 => VerificationStatus::InProgress,
        2 => VerificationStatus::Verified,
        _ => VerificationStatus::Waived,
    };
    let req = RequirementRecord {
        id: kani::any(),
        standard: match kani::any::<u8>() % 4 {
            0 => SafetyStandard::Do178c,
            1 => SafetyStandard::Iso26262,
            2 => SafetyStandard::Iec61508,
            _ => SafetyStandard::Amc20193,
        },
        criticality: if is_catastrophic {
            Criticality::Catastrophic
        } else {
            Criticality::High
        },
        has_design_link: kani::any(),
        has_impl_link: kani::any(),
        has_test_evidence: kani::any(),
        has_formal_evidence: kani::any(),
        waiver_signed: kani::any(),
        status,
    };
    let expected = req.has_design_link
        && req.has_impl_link
        && req.has_test_evidence
        && req.has_formal_evidence
        && matches!(status, VerificationStatus::Verified);
    assert_eq!(is_requirement_complete(req), expected);
}

#[kani::proof]
fn proof_elysiatrace_header_roundtrip_and_reject_bad_magic() {
    let flags: u8 = kani::any();
    let hdr = encode_elysiatrace_header(flags, 0);
    assert_eq!(hdr.len(), ELYSIATRACE_HEADER_LEN);
    let (parsed, payload) = parse_elysiatrace(&hdr).expect("valid header must parse");
    assert_eq!(parsed.version, ELYSIATRACE_VERSION);
    assert_eq!(parsed.flags, flags);
    assert_eq!(parsed.payload_len, 0);
    assert!(payload.is_empty());

    let bad_byte: u8 = kani::any();
    let mut corrupt = hdr;
    corrupt[0] = bad_byte;
    if bad_byte != b'E' {
        assert_eq!(parse_elysiatrace(&corrupt), Err(TraceError::BadMagic));
    }
    assert_eq!(parse_elysiatrace(&hdr[..4]), Err(TraceError::TooShort));
}

#[kani::proof]
#[kani::unwind(4)]
fn proof_minimize_preserves_monotonic_length() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let target: u8 = kani::any();
    let input = [b0, b1];
    let res = minimize_crash_payload(&input, |s| match s {
        [x] => *x == target,
        [x, y] => *x == target || *y == target,
        _ => false,
    });
    assert!(res.payload.len() <= input.len());
    if res.reproduced {
        let contains = match res.payload {
            [x] => *x == target,
            [x, y] => *x == target || *y == target,
            _ => false,
        };
        assert!(contains);
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn proof_corpus_promoter_dedup_and_capacity_bound() {
    let d0: u64 = kani::any();
    let d1: u64 = kani::any();
    let promoter = CorpusPromoter::<2>::new();
    let r0 = promoter.try_promote(d0);
    assert!(matches!(r0, PromoteOutcome::Promoted { slot: 0, .. }));
    let r0_dup = promoter.try_promote(d0);
    assert!(matches!(r0_dup, PromoteOutcome::Duplicate { slot: 0, .. }));

    let r1 = promoter.try_promote(d1);
    let norm0 = if d0 == 0 { 1 } else { d0 };
    let norm1 = if d1 == 0 { 1 } else { d1 };
    if norm0 == norm1 {
        assert!(matches!(r1, PromoteOutcome::Duplicate { slot: 0, .. }));
        assert_eq!(promoter.promoted_count(), 1);
    } else {
        assert!(matches!(r1, PromoteOutcome::Promoted { slot: 1, .. }));
        assert_eq!(promoter.promoted_count(), 2);
    }
}
