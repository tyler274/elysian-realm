//! Zero-`kani::assume` Kani harnesses for `elysian-pipewire-daemon`.

use crate::midi_bt::{ump_word_count, validate_ump_packet};
use crate::session::{
    LOW_LATENCY_MAX_FRAMES, LOW_LATENCY_MIN_FRAMES, pack_daemon_latch, unpack_daemon_latch,
    validate_low_latency_quantum,
};
use crate::video_dmabuf::{DmaBufFormat, DmaBufVideoDesc, MAX_DMABUF_BYTES, validate_dmabuf_video};

#[kani::proof]
fn kani_daemon_latch_fault_absorbing() {
    let faulted: bool = kani::any();
    let active: bool = kani::any();
    let xruns: u32 = kani::any();
    let word = pack_daemon_latch(faulted, active, xruns);
    assert_eq!(unpack_daemon_latch(word), (faulted, active, xruns));
    if faulted {
        let next = pack_daemon_latch(true, false, xruns.saturating_add(1));
        let (nf, na, _) = unpack_daemon_latch(next);
        assert!(nf && !na);
    }
}

#[kani::proof]
fn kani_low_latency_quantum_bounded() {
    let rate: u32 = kani::any();
    let frames: u32 = kani::any();
    if let Ok(ns) = validate_low_latency_quantum(rate, frames) {
        assert!(frames >= LOW_LATENCY_MIN_FRAMES && frames <= LOW_LATENCY_MAX_FRAMES);
        assert!(ns > 0 && ns <= 2_000_000);
    }
}

#[kani::proof]
fn kani_ump_word_count_bounded() {
    let msg_type: u8 = kani::any();
    if let Some(cnt) = ump_word_count(msg_type) {
        assert!(cnt >= 1 && cnt <= 4);
    }
    let w0: u32 = kani::any();
    if let Ok((mt, grp)) = validate_ump_packet(&[w0]) {
        assert!(ump_word_count(mt) == Some(1));
        assert!(grp < 16);
    }
}

#[kani::proof]
fn kani_dmabuf_video_bounded() {
    let desc = DmaBufVideoDesc {
        width: kani::any(),
        height: kani::any(),
        planes: kani::any(),
        fd_count: kani::any(),
        stride_bytes: kani::any(),
        format: DmaBufFormat::Nv12,
        modifier: 0,
    };
    if let Ok(total) = validate_dmabuf_video(&desc) {
        assert!(total > 0 && total <= MAX_DMABUF_BYTES);
        assert_eq!(desc.fd_count, desc.planes);
    }
}

#[kani::proof]
fn kani_socket_name_validation_bounded() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    if crate::transport::is_valid_socket_name_bytes(&[b0, b1]) {
        assert!(b0 != b'.' && b0 != b'-' && b0 != b'/' && b1 != b'/');
        assert!(b0.is_ascii_alphanumeric() || b0 == b'_');
        assert!(b1.is_ascii_alphanumeric() || b1 == b'.' || b1 == b'_' || b1 == b'-');
    }
    assert!(!crate::transport::is_valid_socket_name_bytes(&[]));
}

#[kani::proof]
fn kani_control_frame_bounds() {
    let len: usize = kani::any();
    if len <= 15 {
        let buf = [0u8; 15];
        assert!(crate::transport::validate_control_frame(&buf[..len]).is_err());
    }
}
