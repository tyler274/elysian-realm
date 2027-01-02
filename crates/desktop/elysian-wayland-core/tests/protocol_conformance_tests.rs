//! Pure-safe Tier 2 C-ABI Wayland wire protocol conformance tests and
//! `cfg!(miri)`-gated commit/wire microbenchmark (`DAB-3674`, Milestone M66).
//!
//! Validates exact little-endian wire layout, 4-byte padding, signed 24.8
//! `wl_fixed_t` representation, fragmented frame reassembly, `SCM_RIGHTS`
//! FD-budget bounds, global/object registry rules, and session latch latency
//! percentiles without any C dependency or `unsafe` code.

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::Instant;

use elysian_wayland_core::error::WaylandError;
use elysian_wayland_core::latch::WaylandSessionLatch;
use elysian_wayland_core::registry::{
    DEFAULT_GLOBALS, MAX_WL_GLOBALS, MIN_SERVER_OBJECT_ID, ObjectRegistry, WL_DISPLAY_ID,
    WlInterface,
};
use elysian_wayland_core::wire::{
    ArgType, FdBudget, MAX_STREAM_BUFFER_BYTES, MAX_WL_ARGS, WlArg, WlFixed, WlFrameStream,
    WlHeader, decode_message, encode_message,
};
use elysian_wayland_core::{MAX_WL_FDS_PER_MSG, WL_HEADER_BYTES};

/// Nearest-rank latency percentile summary measured in nanoseconds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct LatencySummary {
    sample_count: usize,
    min_ns: u64,
    p50_ns: u64,
    p95_ns: u64,
    p99_ns: u64,
    max_ns: u64,
}

fn nearest_rank(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len().saturating_mul(pct))
        .div_ceil(100)
        .saturating_sub(1);
    sorted[idx.min(sorted.len() - 1)]
}

fn compute_percentiles(samples: &mut [u64]) -> LatencySummary {
    if samples.is_empty() {
        return LatencySummary::default();
    }
    samples.sort_unstable();
    LatencySummary {
        sample_count: samples.len(),
        min_ns: samples[0],
        p50_ns: nearest_rank(samples, 50),
        p95_ns: nearest_rank(samples, 95),
        p99_ns: nearest_rank(samples, 99),
        max_ns: samples[samples.len() - 1],
    }
}

#[test]
fn wl_wire_header_little_endian_abi_layout() {
    assert_eq!(WL_HEADER_BYTES, 8);
    let hdr = WlHeader {
        object_id: 0x0102_0304,
        opcode: 0x0506,
        size: 16,
    };
    let wire = hdr.encode().unwrap();
    assert_eq!(wire, [0x04, 0x03, 0x02, 0x01, 0x06, 0x05, 0x10, 0x00]);
    let decoded = WlHeader::decode(&wire).unwrap();
    assert_eq!(decoded, hdr);
    assert_eq!(decoded.payload_len(), 8);

    for short_len in 0..WL_HEADER_BYTES {
        assert!(matches!(
            WlHeader::decode(&wire[..short_len]),
            Err(WaylandError::TruncatedFrame { .. })
        ));
    }
    assert!(matches!(
        WlHeader {
            object_id: 0,
            opcode: 0,
            size: 8,
        }
        .validate(),
        Err(WaylandError::ObjectIdZero)
    ));
    for bad_sz in [0u16, 4, 7] {
        assert!(matches!(
            WlHeader {
                object_id: 1,
                opcode: 0,
                size: bad_sz,
            }
            .validate(),
            Err(WaylandError::InvalidHeaderSize(_))
        ));
    }
    for unaligned_sz in [9u16, 10, 11, u16::MAX] {
        assert!(matches!(
            WlHeader {
                object_id: 1,
                opcode: 0,
                size: unaligned_sz,
            }
            .validate(),
            Err(WaylandError::UnalignedSize(_))
        ));
    }
}

#[test]
fn wl_wire_string_and_array_4byte_padding_conformance() {
    for len in [0usize, 1, 2, 3, 4, 5, 7, 8] {
        let text = "a".repeat(len);
        let (s_frame, s_fds) = encode_message(3, 2, &[WlArg::String(text.clone())]).unwrap();
        assert_eq!(s_fds, 0);
        assert_eq!(s_frame.len() % 4, 0);
        let expected_wire_len = len + 1;
        let expected_padded = (expected_wire_len + 3) & !3;
        assert_eq!(s_frame.len(), WL_HEADER_BYTES + 4 + expected_padded);
        let s_msg = decode_message(&s_frame, &[ArgType::String], 0).unwrap();
        assert_eq!(s_msg.args, vec![WlArg::String(text)]);

        let data: Vec<u8> = (0..len).map(|i| u8::try_from(i + 1).unwrap_or(0)).collect();
        let (a_frame, a_fds) = encode_message(4, 1, &[WlArg::Array(data.clone())]).unwrap();
        assert_eq!(a_fds, 0);
        assert_eq!(a_frame.len() % 4, 0);
        let arr_padded = (len + 3) & !3;
        assert_eq!(a_frame.len(), WL_HEADER_BYTES + 4 + arr_padded);
        let a_msg = decode_message(&a_frame, &[ArgType::Array], 0).unwrap();
        assert_eq!(a_msg.args, vec![WlArg::Array(data)]);
    }

    // Zero-length wire string lacks the required trailing NUL byte.
    let mut zero_str_frame = Vec::new();
    zero_str_frame.extend_from_slice(
        &WlHeader {
            object_id: 2,
            opcode: 0,
            size: 12,
        }
        .encode()
        .unwrap(),
    );
    zero_str_frame.extend_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        decode_message(&zero_str_frame, &[ArgType::String], 0),
        Err(WaylandError::StringMissingNul)
    ));

    // Missing trailing NUL byte.
    let mut no_nul_frame = Vec::new();
    no_nul_frame.extend_from_slice(
        &WlHeader {
            object_id: 2,
            opcode: 0,
            size: 16,
        }
        .encode()
        .unwrap(),
    );
    no_nul_frame.extend_from_slice(&4u32.to_le_bytes());
    no_nul_frame.extend_from_slice(b"abcd");
    assert!(matches!(
        decode_message(&no_nul_frame, &[ArgType::String], 0),
        Err(WaylandError::StringMissingNul)
    ));

    // Interior NUL byte.
    let mut inner_nul_frame = Vec::new();
    inner_nul_frame.extend_from_slice(
        &WlHeader {
            object_id: 2,
            opcode: 0,
            size: 16,
        }
        .encode()
        .unwrap(),
    );
    inner_nul_frame.extend_from_slice(&4u32.to_le_bytes());
    inner_nul_frame.extend_from_slice(b"a\0b\0");
    assert!(matches!(
        decode_message(&inner_nul_frame, &[ArgType::String], 0),
        Err(WaylandError::StringMissingNul)
    ));

    // Invalid UTF-8 bytes with valid NUL terminator.
    let mut bad_utf8_frame = Vec::new();
    bad_utf8_frame.extend_from_slice(
        &WlHeader {
            object_id: 2,
            opcode: 0,
            size: 16,
        }
        .encode()
        .unwrap(),
    );
    bad_utf8_frame.extend_from_slice(&3u32.to_le_bytes());
    bad_utf8_frame.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x00]);
    assert!(matches!(
        decode_message(&bad_utf8_frame, &[ArgType::String], 0),
        Err(WaylandError::InvalidStringEncoding)
    ));

    // Trailing unconsumed payload bytes rejected.
    let (extra, _) = encode_message(2, 1, &[WlArg::Uint(1), WlArg::Uint(2)]).unwrap();
    assert!(matches!(
        decode_message(&extra, &[ArgType::Uint], 0),
        Err(WaylandError::TrailingPayloadBytes(4))
    ));
}

#[test]
fn wl_fixed_24_8_signed_abi_bounds() {
    assert_eq!(WlFixed::from_int(0).raw(), 0);
    assert_eq!(WlFixed::from_f64(1.0).unwrap().raw(), 256);
    assert_eq!(WlFixed::from_f64(-1.0).unwrap().raw(), -256);
    assert_eq!(WlFixed::from_f64(0.5).unwrap().raw(), 128);
    assert_eq!(WlFixed::from_f64(-0.5).unwrap().raw(), -128);
    assert_eq!(WlFixed::from_f64(1.0 / 256.0).unwrap().raw(), 1);
    assert_eq!(WlFixed::from_f64(-1.75).unwrap().to_int_trunc(), -1);
    assert_eq!(WlFixed::from_f64(1e20).unwrap().raw(), i32::MAX);
    assert_eq!(WlFixed::from_f64(-1e20).unwrap().raw(), i32::MIN);
    assert!(WlFixed::from_f64(f64::NAN).is_err());
    assert!(WlFixed::from_f64(f64::INFINITY).is_err());
    assert!(WlFixed::from_f64(f64::NEG_INFINITY).is_err());
}

#[test]
fn wl_stream_fragmentation_and_oversize_bounds() {
    let msgs = [
        encode_message(1, 0, &[]).unwrap(),
        encode_message(2, 1, &[WlArg::String("wl_surface".to_string())]).unwrap(),
        encode_message(
            3,
            4,
            &[
                WlArg::Array(vec![0xAA, 0xBB, 0xCC]),
                WlArg::Fixed(WlFixed::from_f64(2.25).unwrap()),
                WlArg::Fd,
            ],
        )
        .unwrap(),
    ];

    let mut stream = WlFrameStream::new();
    let mut combined = Vec::new();
    for (bytes, _) in &msgs {
        combined.extend_from_slice(bytes);
    }

    let mut recovered = Vec::new();
    for byte in &combined {
        stream.push(std::slice::from_ref(byte)).unwrap();
        while let Some(frame) = stream.next_frame().unwrap() {
            recovered.push(frame);
        }
    }
    assert_eq!(stream.buffered_len(), 0);
    assert_eq!(recovered.len(), msgs.len());
    for (got, (expected, _)) in recovered.iter().zip(&msgs) {
        assert_eq!(got, expected);
    }

    let mut full_stream = WlFrameStream::new();
    let oversize = vec![0u8; MAX_STREAM_BUFFER_BYTES + 1];
    assert!(matches!(
        full_stream.push(&oversize),
        Err(WaylandError::MessageTooLarge { .. })
    ));
}

#[test]
fn wl_registry_and_fd_budget_conformance() {
    assert_eq!(WL_DISPLAY_ID, 1);
    assert_eq!(MIN_SERVER_OBJECT_ID, 0xFF00_0000);

    let mut reg = ObjectRegistry::with_default_globals();
    assert_eq!(reg.globals().count(), DEFAULT_GLOBALS.len());
    assert!(reg.destroy(WL_DISPLAY_ID).is_err());

    let first_global = reg.globals().next().copied().unwrap();
    reg.remove_global(first_global.name).unwrap();
    assert!(matches!(
        reg.bind_global(first_global.name, 2, 1),
        Err(WaylandError::GlobalNotFound(_))
    ));

    while reg.globals().count() < MAX_WL_GLOBALS {
        reg.advertise_global(WlInterface::WlOutput, 1).unwrap();
    }
    assert!(matches!(
        reg.advertise_global(WlInterface::WlOutput, 1),
        Err(WaylandError::TooManyGlobals { .. })
    ));

    let too_many_args = vec![WlArg::Uint(0); MAX_WL_ARGS + 1];
    assert!(matches!(
        encode_message(2, 0, &too_many_args),
        Err(WaylandError::TooManyArgs { .. })
    ));
    let too_many_sig = vec![ArgType::Uint; MAX_WL_ARGS + 1];
    assert!(matches!(
        decode_message(&[0u8; WL_HEADER_BYTES], &too_many_sig, 0),
        Err(WaylandError::TooManyArgs { .. })
    ));

    let too_many_fds = vec![WlArg::Fd; MAX_WL_FDS_PER_MSG + 1];
    assert!(matches!(
        encode_message(2, 0, &too_many_fds),
        Err(WaylandError::FdBudgetExceeded { .. })
    ));

    let mut budget = FdBudget::default();
    budget.reserve(MAX_WL_FDS_PER_MSG).unwrap();
    budget.release(MAX_WL_FDS_PER_MSG).unwrap();
    assert_eq!(budget.in_flight(), 0);
    assert!(matches!(budget.release(1), Err(WaylandError::FdUnderflow)));
}

#[test]
fn wl_error_display_and_std_error_conformance() {
    let errors: [WaylandError; 4] = [
        WaylandError::ObjectIdZero,
        WaylandError::UnalignedSize(10),
        WaylandError::FdUnderflow,
        WaylandError::FdCountMismatch {
            expected: 2,
            attached: 1,
        },
    ];
    for err in &errors {
        let msg = format!("{err}");
        assert!(!msg.is_empty());
        let _: &dyn std::error::Error = err;
    }
}

#[test]
fn wl_wire_encode_decode_and_commit_latch_bench() {
    let (warmup, iters) = if cfg!(miri) { (1, 4) } else { (16, 200) };
    let latch = WaylandSessionLatch::new();
    let sig = [
        ArgType::Object,
        ArgType::Uint,
        ArgType::Fixed,
        ArgType::String,
        ArgType::Fd,
    ];

    for _ in 0..warmup {
        let serial = latch.next_serial();
        let _ = latch.record_commit();
        let args = [
            WlArg::Object(10),
            WlArg::Uint(serial),
            WlArg::Fixed(WlFixed::from_int(12)),
            WlArg::String("commit".to_string()),
            WlArg::Fd,
        ];
        let (frame, fds) = encode_message(10, 6, &args).unwrap();
        let _ = black_box(decode_message(&frame, &sig, fds).unwrap());
    }

    let mut samples = Vec::with_capacity(iters);
    let mut prev_serial = 0u32;
    for _ in 0..iters {
        let start = Instant::now();
        let serial = latch.next_serial();
        let _ = latch.record_commit();
        let args = [
            WlArg::Object(10),
            WlArg::Uint(serial),
            WlArg::Fixed(WlFixed::from_int(12)),
            WlArg::String("commit".to_string()),
            WlArg::Fd,
        ];
        let (frame, fds) = encode_message(10, 6, &args).unwrap();
        let decoded = black_box(decode_message(&frame, &sig, fds).unwrap());
        let elapsed_ns = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        samples.push(elapsed_ns);
        assert!(serial > prev_serial);
        prev_serial = serial;
        assert_eq!(decoded.fd_count, 1);
    }

    let summary = compute_percentiles(&mut samples);
    assert_eq!(summary.sample_count, iters);
    assert!(summary.min_ns <= summary.p50_ns);
    assert!(summary.p50_ns <= summary.p95_ns);
    assert!(summary.p95_ns <= summary.p99_ns);
    assert!(summary.p99_ns <= summary.max_ns);
    assert_eq!(latch.commit_count(), (warmup + iters) as u64);
    eprintln!(
        "[bench] wl_wire_commit_roundtrip n={} min={}ns p50={}ns p95={}ns p99={}ns max={}ns",
        summary.sample_count,
        summary.min_ns,
        summary.p50_ns,
        summary.p95_ns,
        summary.p99_ns,
        summary.max_ns
    );
}
