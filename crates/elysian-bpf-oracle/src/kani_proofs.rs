//! Zero-`kani::assume` bounded model-checking proofs for `elysian-bpf-oracle`.

use crate::conformance::{MAX_BPF_INSNS, MAX_BPF_STACK_BYTES, MAX_PASS_RATE_BPS, pass_rate_bps};
use crate::ledger::{
    CMP_FALSE_REJECT, CMP_INCONCLUSIVE, CMP_SOUND_MATCH, CMP_UNSOUND_FALSE_ACCEPT, MAX_LANE_COUNT,
    classify_verdict_code, pack_ledger, unpack_ledger,
};
use crate::pcc::{
    MLDSA44_PK_LEN, MLDSA44_SIG_LEN, MLDSA65_PK_LEN, MLDSA65_SIG_LEN, MLDSA87_PK_LEN,
    MLDSA87_SIG_LEN, PCC_CERT_VERSION, mldsa_envelope_lengths_valid, pcc_cert_valid_raw,
};

#[kani::proof]
fn kani_pass_rate_bps_bounded() {
    let passed: usize = kani::any();
    for total in [0usize, 1, 3, 7, 100, 10_000] {
        let bps = pass_rate_bps(passed, total);
        assert!(bps <= MAX_PASS_RATE_BPS);
        if total == 0 {
            assert_eq!(bps, 0);
        }
    }
}

#[kani::proof]
fn kani_pcc_cert_valid_fail_closed() {
    let version: u16 = kani::any();
    let stack: u32 = kani::any();
    let insns: u32 = kani::any();
    let terminates: bool = kani::any();
    let mem_bounds: bool = kani::any();
    let type_safe: bool = kani::any();
    let no_leak: bool = kani::any();
    let now_epoch: u64 = kani::any();
    let expires_epoch: u64 = kani::any();

    if pcc_cert_valid_raw(
        version,
        stack,
        insns,
        terminates,
        mem_bounds,
        type_safe,
        no_leak,
        now_epoch,
        expires_epoch,
    ) {
        assert!(version == PCC_CERT_VERSION);
        assert!(stack <= MAX_BPF_STACK_BYTES);
        assert!(insns > 0 && insns <= MAX_BPF_INSNS);
        assert!(terminates && mem_bounds && type_safe && no_leak);
        assert!(now_epoch < expires_epoch);
    }
}

#[kani::proof]
fn kani_mldsa_fips204_lengths_exact() {
    let level: u8 = kani::any();
    let pk_len: usize = kani::any();
    let sig_len: usize = kani::any();

    if mldsa_envelope_lengths_valid(level, pk_len, sig_len) {
        assert!(
            (level == 44 && pk_len == MLDSA44_PK_LEN && sig_len == MLDSA44_SIG_LEN)
                || (level == 65 && pk_len == MLDSA65_PK_LEN && sig_len == MLDSA65_SIG_LEN)
                || (level == 87 && pk_len == MLDSA87_PK_LEN && sig_len == MLDSA87_SIG_LEN)
        );
    }
}

#[kani::proof]
fn kani_verdict_classification_total_and_safe() {
    let r: u8 = kani::any();
    let c: u8 = kani::any();
    let out = classify_verdict_code(r, c);
    assert!(
        out == CMP_SOUND_MATCH
            || out == CMP_UNSOUND_FALSE_ACCEPT
            || out == CMP_FALSE_REJECT
            || out == CMP_INCONCLUSIVE
    );
    if r == 1 && c == 0 {
        assert_eq!(out, CMP_UNSOUND_FALSE_ACCEPT);
    }
    if out == CMP_SOUND_MATCH {
        assert!((r == 0 && c == 0) || (r == 1 && c == 1));
    }
}

#[kani::proof]
fn kani_ledger_pack_unpack_roundtrip_and_unsound_blocks_release() {
    let m: u64 = kani::any();
    let fr: u64 = kani::any();
    let inc: u64 = kani::any();
    let unsound: bool = kani::any();

    let snap = unpack_ledger(pack_ledger(m, fr, inc, unsound));
    assert_eq!(snap.matches, m & MAX_LANE_COUNT);
    assert_eq!(snap.false_rejects, fr & MAX_LANE_COUNT);
    assert_eq!(snap.inconclusive, inc & MAX_LANE_COUNT);
    assert_eq!(snap.unsound_accept_seen, unsound);
    if snap.is_release_sound() {
        assert!(!unsound);
        assert!(snap.matches > 0);
        assert!(snap.false_rejects == 0);
        assert!(snap.inconclusive == 0);
    }
}
