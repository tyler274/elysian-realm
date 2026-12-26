//! Zero-assumption Kani harnesses for `elysian-pipewire-proto`.

use crate::header::{MAX_FDS_PER_MSG, MAX_MSG_BYTES, PwHeader, decode_header, encode_header};
use crate::pod::{MAX_POD_BYTES, POD_ALIGN, align8};
use crate::proxy::{MAX_PROTO_EPOCH, pack_proto_word, unpack_proto_word};

#[kani::proof]
fn kani_header_pack_unpack_roundtrip() {
    let h = PwHeader {
        id: kani::any(),
        opcode: kani::any(),
        size: kani::any(),
        seq: kani::any(),
        n_fds: kani::any(),
    };
    if let Ok(bytes) = encode_header(h) {
        assert!(h.size <= MAX_MSG_BYTES);
        assert!(h.n_fds <= MAX_FDS_PER_MSG);
        assert_eq!(decode_header(&bytes), Ok(h));
    }
}

#[kani::proof]
fn kani_proto_word_roundtrip() {
    let faulted: bool = kani::any();
    let epoch: u64 = kani::any();
    let clamped = if epoch > MAX_PROTO_EPOCH {
        MAX_PROTO_EPOCH
    } else {
        epoch
    };
    let word = pack_proto_word(faulted, epoch);
    let (f2, e2) = unpack_proto_word(word);
    assert_eq!(f2, faulted);
    assert_eq!(e2, clamped);
}

#[kani::proof]
fn kani_pod_align8_bounded() {
    let len: usize = kani::any();
    if len <= MAX_POD_BYTES {
        let padded = align8(len).expect("align8 cannot overflow below MAX_POD_BYTES");
        assert!(padded >= len);
        assert_eq!(padded % POD_ALIGN, 0);
        assert!(padded - len < POD_ALIGN);
    }
}
