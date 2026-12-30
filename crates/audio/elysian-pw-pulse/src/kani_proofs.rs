use super::*;

#[kani::proof]
fn kani_frame_header_roundtrip_and_bounds() {
    let hdr = FrameHeader {
        length: kani::any(),
        channel: kani::any(),
        offset_hi: kani::any(),
        offset_lo: kani::any(),
        flags: kani::any(),
    };
    let mut buf = [0u8; PA_NATIVE_DESCRIPTOR_BYTES];
    match encode_frame_header(&hdr, &mut buf) {
        Ok(n) => {
            assert!(n == PA_NATIVE_DESCRIPTOR_BYTES);
            assert!(hdr.length >= 1 && hdr.length <= PA_MAX_FRAME_BYTES);
            assert!(decode_frame_header(&buf) == Ok(hdr));
        }
        Err(PulseError::InvalidLength) => {
            assert!(hdr.length == 0 || hdr.length > PA_MAX_FRAME_BYTES);
        }
        Err(_) => panic!("unexpected encode error"),
    }
}

#[kani::proof]
fn kani_pulse_latch_absorbing_and_monotonic() {
    let epoch: u64 = kani::any();
    let faulted: bool = kani::any();
    let packed = pack_pulse_latch(epoch, faulted);
    let (u_epoch, u_fault) = unpack_pulse_latch(packed);
    assert!(u_epoch <= PULSE_MAX_EPOCH);
    assert!(u_fault == faulted);
    if epoch <= PULSE_MAX_EPOCH {
        assert!(u_epoch == epoch);
    } else {
        assert!(u_epoch == PULSE_MAX_EPOCH);
    }
}

#[kani::proof]
fn kani_pulse_tag_u32_roundtrip() {
    let val: u32 = kani::any();
    let mut buf = [0u8; 8];
    let mut w = TagWriter::new(&mut buf);
    assert!(w.write_u32(val).is_ok());
    let len = w.len();
    let mut r = TagReader::new(&buf[..len]).unwrap();
    assert!(r.read_next() == Ok(TagValue::U32(val)));
}
