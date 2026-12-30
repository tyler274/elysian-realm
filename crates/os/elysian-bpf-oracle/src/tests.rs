//! Host and Miri unit/integration regressions for `elysian-bpf-oracle`.

use alloc::string::String;
use alloc::vec;

use crate::conformance::{
    BpfEcosystem, BpfProgType, ConformanceEntry, ConformanceError, MAX_BPF_INSNS,
    MAX_BPF_STACK_BYTES, TestOutcome, is_valid_case_name, pass_rate_bps,
    validate_conformance_matrix,
};
use crate::ledger::{
    AtomicSoundnessLedger, VerdictComparison, VerifierVerdict, compare_verdicts, pack_ledger,
    render_ledger_json, unpack_ledger,
};
use crate::pcc::{
    MLDSA44_PK_LEN, MLDSA44_SIG_LEN, MLDSA65_PK_LEN, MLDSA65_SIG_LEN, MLDSA87_PK_LEN,
    MLDSA87_SIG_LEN, MlDsaEnvelope, MlDsaLevel, PCC_CERT_VERSION, PCC_ENVELOPE_DOMAIN,
    PccCertificate, PccError, constant_time_eq_32, mldsa_envelope_lengths_valid,
    validate_pcc_envelope,
};

fn sample_matrix() -> alloc::vec::Vec<ConformanceEntry> {
    vec![
        ConformanceEntry {
            ecosystem: BpfEcosystem::SelftestsBpf,
            case_name: String::from("verifier/bounds_check_1"),
            prog_type: BpfProgType::Xdp,
            insn_count: 120,
            stack_bytes: 64,
            outcome: TestOutcome::Pass,
        },
        ConformanceEntry {
            ecosystem: BpfEcosystem::Libbpf,
            case_name: String::from("core/reloc_field_exists"),
            prog_type: BpfProgType::Tracepoint,
            insn_count: 256,
            stack_bytes: 128,
            outcome: TestOutcome::Pass,
        },
        ConformanceEntry {
            ecosystem: BpfEcosystem::Scx,
            case_name: String::from("scx_simple/dispatch_cpu"),
            prog_type: BpfProgType::SchedExt,
            insn_count: 512,
            stack_bytes: 256,
            outcome: TestOutcome::Pass,
        },
        ConformanceEntry {
            ecosystem: BpfEcosystem::Aya,
            case_name: String::from("maps/ringbuf_reserve_submit"),
            prog_type: BpfProgType::Tc,
            insn_count: 192,
            stack_bytes: 96,
            outcome: TestOutcome::Pass,
        },
    ]
}

#[test]
fn conformance_matrix_validates_all_four_ecosystems_and_rejects_bad_rows() {
    let mut entries = sample_matrix();
    let summary = validate_conformance_matrix(&entries).unwrap();
    assert_eq!(summary.total, 4);
    assert_eq!(summary.passed, 4);
    assert_eq!(summary.pass_rate_bps, 10_000);
    assert_eq!(pass_rate_bps(0, 0), 0);
    assert_eq!(pass_rate_bps(3, 4), 7_500);
    assert_eq!(pass_rate_bps(9, 4), 10_000);

    assert_eq!(
        validate_conformance_matrix(&[]),
        Err(ConformanceError::EmptyMatrix)
    );

    entries.push(entries[0].clone());
    assert_eq!(
        validate_conformance_matrix(&entries),
        Err(ConformanceError::DuplicateCase)
    );

    entries.pop();
    entries[0].insn_count = MAX_BPF_INSNS + 1;
    assert_eq!(
        validate_conformance_matrix(&entries),
        Err(ConformanceError::InvalidInsnCount)
    );

    entries[0].insn_count = 64;
    entries[0].stack_bytes = MAX_BPF_STACK_BYTES + 1;
    assert_eq!(
        validate_conformance_matrix(&entries),
        Err(ConformanceError::StackOverflow)
    );

    for bad in [
        "",
        "/abs",
        "a//b",
        "a/../b",
        "a/.ZFS/snap",
        "a\\b",
        "a/b/",
        "a b",
        "a\nb",
    ] {
        assert!(!is_valid_case_name(bad), "accepted {bad:?}");
    }
}

#[test]
fn pcc_and_fips204_mldsa_envelope_fail_closed() {
    let prog_sha = [0x11u8; 32];
    let cert_sha = [0x22u8; 32];
    let cert = PccCertificate {
        version: PCC_CERT_VERSION,
        program_sha256: prog_sha,
        max_stack_bytes: 256,
        max_insn_count: 4_096,
        helper_allowlist_mask: 0x0f,
        terminates_proven: true,
        mem_bounds_proven: true,
        type_safety_proven: true,
        no_leak_proven: true,
        expires_at_epoch: 2_000,
    };
    let env = MlDsaEnvelope {
        level: MlDsaLevel::MlDsa65,
        key_id: 7,
        public_key_len: MLDSA65_PK_LEN,
        signature_len: MLDSA65_SIG_LEN,
        domain_tag: String::from(PCC_ENVELOPE_DOMAIN),
        cert_sha256: cert_sha,
        backend_sig_verified: true,
    };
    assert!(validate_pcc_envelope(&cert, &env, 1_000, &prog_sha, &cert_sha).is_ok());
    assert!(mldsa_envelope_lengths_valid(
        44,
        MLDSA44_PK_LEN,
        MLDSA44_SIG_LEN
    ));
    assert!(mldsa_envelope_lengths_valid(
        65,
        MLDSA65_PK_LEN,
        MLDSA65_SIG_LEN
    ));
    assert!(mldsa_envelope_lengths_valid(
        87,
        MLDSA87_PK_LEN,
        MLDSA87_SIG_LEN
    ));
    assert!(!mldsa_envelope_lengths_valid(
        65,
        MLDSA44_PK_LEN,
        MLDSA65_SIG_LEN
    ));
    assert!(!mldsa_envelope_lengths_valid(
        99,
        MLDSA87_PK_LEN,
        MLDSA87_SIG_LEN
    ));

    assert_eq!(
        validate_pcc_envelope(&cert, &env, 2_000, &prog_sha, &cert_sha),
        Err(PccError::ExpiredCertificate)
    );

    let mut missing_proof = cert;
    missing_proof.no_leak_proven = false;
    assert_eq!(
        validate_pcc_envelope(&missing_proof, &env, 1_000, &prog_sha, &cert_sha),
        Err(PccError::IncompleteProofObligations)
    );

    let mut wrong_prog = prog_sha;
    wrong_prog[31] ^= 0x01;
    assert_eq!(
        validate_pcc_envelope(&cert, &env, 1_000, &wrong_prog, &cert_sha),
        Err(PccError::ProgramDigestMismatch)
    );
    assert!(!constant_time_eq_32(&prog_sha, &wrong_prog));

    let mut bad_domain = env.clone();
    bad_domain.domain_tag = String::from("other-domain");
    assert_eq!(
        validate_pcc_envelope(&cert, &bad_domain, 1_000, &prog_sha, &cert_sha),
        Err(PccError::InvalidDomainTag)
    );

    let mut unverified = env;
    unverified.backend_sig_verified = false;
    assert_eq!(
        validate_pcc_envelope(&cert, &unverified, 1_000, &prog_sha, &cert_sha),
        Err(PccError::UnverifiedSignature)
    );
}

#[test]
fn soundness_ledger_classifies_pairs_and_latches_false_accept() {
    assert_eq!(
        compare_verdicts(VerifierVerdict::Accept, VerifierVerdict::Accept),
        VerdictComparison::SoundMatch
    );
    assert_eq!(
        compare_verdicts(VerifierVerdict::Reject, VerifierVerdict::Reject),
        VerdictComparison::SoundMatch
    );
    assert_eq!(
        compare_verdicts(VerifierVerdict::Reject, VerifierVerdict::Accept),
        VerdictComparison::UnsoundFalseAccept
    );
    assert_eq!(
        compare_verdicts(VerifierVerdict::Accept, VerifierVerdict::Reject),
        VerdictComparison::FalseReject
    );
    assert_eq!(
        compare_verdicts(VerifierVerdict::Timeout, VerifierVerdict::Accept),
        VerdictComparison::Inconclusive
    );

    let packed = pack_ledger(12, 3, 1, true);
    let unpacked = unpack_ledger(packed);
    assert_eq!(unpacked.matches, 12);
    assert_eq!(unpacked.false_rejects, 3);
    assert_eq!(unpacked.inconclusive, 1);
    assert!(unpacked.unsound_accept_seen);
    assert!(!unpacked.is_release_sound());

    let ledger = AtomicSoundnessLedger::new();
    assert!(!ledger.snapshot().is_release_sound());
    assert_eq!(
        ledger.record(VerifierVerdict::Accept, VerifierVerdict::Accept),
        VerdictComparison::SoundMatch
    );
    assert!(ledger.snapshot().is_release_sound());
    assert_eq!(
        ledger.record(VerifierVerdict::Reject, VerifierVerdict::Accept),
        VerdictComparison::UnsoundFalseAccept
    );
    assert!(!ledger.snapshot().is_release_sound());
    assert_eq!(
        ledger.record(VerifierVerdict::Reject, VerifierVerdict::Reject),
        VerdictComparison::SoundMatch
    );
    let snap = ledger.snapshot();
    assert!(snap.unsound_accept_seen);
    assert_eq!(snap.matches, 2);
    assert!(!snap.is_release_sound());
    assert!(render_ledger_json(&snap).contains("\"release_sound\":false"));
}
