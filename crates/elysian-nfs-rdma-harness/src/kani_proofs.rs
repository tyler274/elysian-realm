//! Bounded Kani model-checking harnesses (zero `kani::assume`).

use crate::export::{
    NfsStateId, SQUASH_NOBODY_ID, SquashMode, squash_credentials, validate_stateid,
};
use crate::rdma_transport::{
    MAX_MR_BYTES, MAX_RPCRDMA_CHUNKS, MAX_RPCRDMA_CREDITS, MAX_RPCRDMA_MSG_BYTES, RPCRDMA_VERSION,
    RdmaMemoryRegion, RpcrdmaHeader, validate_mr_access, validate_rpcrdma_header,
};

#[kani::proof]
fn kani_squash_credentials_always_eliminates_root() {
    let uid: u32 = kani::any();
    let gid: u32 = kani::any();
    let m_tag: u8 = kani::any();
    let mode = match m_tag % 3 {
        0 => SquashMode::RootSquash,
        1 => SquashMode::AllSquash,
        _ => SquashMode::NoRootSquash,
    };
    let (out_uid, out_gid) = squash_credentials(uid, gid, mode);
    assert_ne!(out_uid, 0);
    assert_ne!(out_gid, 0);
    if matches!(mode, SquashMode::AllSquash | SquashMode::NoRootSquash) {
        assert_eq!(out_uid, SQUASH_NOBODY_ID);
        assert_eq!(out_gid, SQUASH_NOBODY_ID);
    }
}

#[kani::proof]
fn kani_stateid_strictly_monotonic_and_unforged() {
    let expected: [u8; 12] = [0xA5; 12];
    let seq1: u32 = kani::any();
    let seq2: u32 = kani::any();
    let s1 = NfsStateId {
        seqid: seq1,
        other: expected,
    };
    let s2 = NfsStateId {
        seqid: seq2,
        other: expected,
    };
    if validate_stateid(s1, expected, 0).is_ok() {
        assert!(seq1 != 0 && seq1 != u32::MAX);
        if validate_stateid(s2, expected, seq1).is_ok() {
            assert!(seq2 > seq1 && seq2 != u32::MAX);
        }
    }
}

#[kani::proof]
fn kani_rpcrdma_header_bounds_sound() {
    let header = RpcrdmaHeader {
        version: kani::any(),
        credits: kani::any(),
        read_chunks: kani::any(),
        write_chunks: kani::any(),
        msg_len: kani::any(),
    };
    if validate_rpcrdma_header(header).is_ok() {
        assert_eq!(header.version, RPCRDMA_VERSION);
        assert!(header.credits >= 1 && header.credits <= MAX_RPCRDMA_CREDITS);
        assert!(header.read_chunks <= MAX_RPCRDMA_CHUNKS);
        assert!(header.write_chunks <= MAX_RPCRDMA_CHUNKS);
        assert!(header.msg_len >= 1 && header.msg_len <= MAX_RPCRDMA_MSG_BYTES);
    }
}

#[kani::proof]
fn kani_mr_access_prevents_uaf_cross_pd_and_oob() {
    let mr = RdmaMemoryRegion {
        pd_id: kani::any(),
        lkey: kani::any(),
        rkey: kani::any(),
        iova: kani::any(),
        len: kani::any(),
        revoked: kani::any(),
    };
    let caller_pd: u32 = kani::any();
    let presented_rkey: u32 = kani::any();
    let req_iova: u64 = kani::any();
    let req_len: u64 = kani::any();

    if validate_mr_access(mr, caller_pd, presented_rkey, req_iova, req_len).is_ok() {
        assert!(!mr.revoked);
        assert_eq!(caller_pd, mr.pd_id);
        assert!(mr.rkey != 0 && mr.rkey != u32::MAX && presented_rkey == mr.rkey);
        assert!(mr.len >= 1 && mr.len <= MAX_MR_BYTES);
        assert!(req_len >= 1 && req_len <= MAX_MR_BYTES);
        let mr_end = mr.iova + mr.len;
        let req_end = req_iova + req_len;
        assert!(req_iova >= mr.iova && req_end <= mr_end);
    }
}

#[kani::proof]
fn kani_forged_stateid_other_always_rejected() {
    let expected: [u8; 12] = [0x11; 12];
    let mut forged: [u8; 12] = expected;
    let idx: usize = (kani::any::<u8>() as usize) % 12;
    let delta: u8 = kani::any();
    if delta != 0 {
        forged[idx] ^= delta;
        let s = NfsStateId {
            seqid: 1,
            other: forged,
        };
        assert!(validate_stateid(s, expected, 0).is_err());
    }
}
