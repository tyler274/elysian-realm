//! End-to-end conformance and oracle tests for `elysian-cuda-p2p-oracle`.

use elysian_cuda_p2p_oracle::cuda_conformance::{
    CudaContextModel, CudaError, Dim3, GpuDeviceSpec, LaunchConfig, validate_launch,
};
use elysian_cuda_p2p_oracle::diff_oracle::{
    OracleVerdict, P2pDiffSnapshot, RegressionBudget, evaluate_p2p_snapshot,
    summarize_sorted_latencies,
};
use elysian_cuda_p2p_oracle::p2p_dmabuf::{
    AcsIsolationFlags, DMA_BUF_SYNC_READ, DMA_BUF_SYNC_WRITE, DmabufDescriptor, DmabufRsrcTable,
    IO_REGBUF_TYPE_DMABUF, IO_REGBUF_TYPE_EMPTY, IO_REGBUF_TYPE_UADDR, IO_URING_REGBUF_DESC_SIZE,
    IORING_RSRC_REGISTER_SPARSE, IORING_RSRC_UPDATE_EXTENDED, IOVA_POISON_U64, IoUringRegbufDesc,
    P2P_PAGE_SIZE, P2pError, P2pTransfer, P2pTransferPlan, PcieBdf, plan_p2p_or_bounce,
    validate_acs_p2p_isolation,
};
use elysian_cuda_p2p_oracle::tts_audio::{
    DEFAULT_TTS_SAMPLE_RATE_HZ, WAV_HEADER_BYTES, WavError, analyze_wav_signal,
    encode_synthetic_tts_cue, parse_and_validate_wav, signal_is_healthy_cue,
};

#[test]
fn cuda_conformance_launch_alloc_and_streams() {
    let spec = GpuDeviceSpec::rtx_5090_sm120();
    let mut ctx = CudaContextModel::new(spec);

    let ok_cfg = LaunchConfig {
        grid: Dim3 { x: 16, y: 2, z: 1 },
        block: Dim3 { x: 256, y: 2, z: 1 },
        shared_mem_bytes: 16 * 1024,
        stream_id: 0,
    };
    assert_eq!(validate_launch(&spec, &ok_cfg), Ok(512));

    let bad_threads = LaunchConfig {
        block: Dim3 {
            x: 1024,
            y: 2,
            z: 1,
        },
        ..ok_cfg
    };
    assert_eq!(
        validate_launch(&spec, &bad_threads),
        Err(CudaError::LaunchBoundsExceeded)
    );

    let bad_smem = LaunchConfig {
        shared_mem_bytes: spec.max_shared_mem_per_block + 1,
        ..ok_cfg
    };
    assert_eq!(
        validate_launch(&spec, &bad_smem),
        Err(CudaError::SharedMemExceeded)
    );

    let ada = GpuDeviceSpec::rtx_2000_ada_sm89();
    assert_eq!(ada.sm_major, 8);
    assert_eq!(ada.sm_minor, 9);

    let h1 = ctx.alloc(1).unwrap();
    assert_eq!(ctx.used_bytes(), 256);
    assert_eq!(
        ctx.alloc(spec.total_vram_bytes),
        Err(CudaError::OutOfMemory)
    );
    assert_eq!(ctx.free(h1), Ok(256));
    assert_eq!(ctx.used_bytes(), 0);
    assert_eq!(ctx.free(h1), Err(CudaError::InvalidHandle));

    let ev = ctx.record_launch(&ok_cfg).unwrap();
    assert!(!ctx.is_stream_idle(0));
    assert_eq!(ctx.wait_event(0, ev + 1), Err(CudaError::InvalidStream));
    ctx.wait_event(0, ev).unwrap();
    assert!(ctx.is_stream_idle(0));
}

#[test]
fn dmabuf_p2p_registration_zero_copy_and_faults() {
    // Linux 7.4 include/uapi/linux/io_uring.h:777,808,813-829 parity.
    assert_eq!(IORING_RSRC_REGISTER_SPARSE, 1 << 0);
    assert_eq!(IORING_RSRC_UPDATE_EXTENDED, 1 << 1);
    assert_eq!(IO_REGBUF_TYPE_EMPTY, 0);
    assert_eq!(IO_REGBUF_TYPE_UADDR, 1);
    assert_eq!(IO_REGBUF_TYPE_DMABUF, 2);
    assert_eq!(
        core::mem::size_of::<IoUringRegbufDesc>(),
        IO_URING_REGBUF_DESC_SIZE
    );
    assert_eq!(core::mem::offset_of!(IoUringRegbufDesc, reg_type), 0);
    assert_eq!(core::mem::offset_of!(IoUringRegbufDesc, flags), 4);
    assert_eq!(core::mem::offset_of!(IoUringRegbufDesc, size), 8);
    assert_eq!(core::mem::offset_of!(IoUringRegbufDesc, uaddr), 16);
    assert_eq!(core::mem::offset_of!(IoUringRegbufDesc, dmabuf_fd), 24);
    assert_eq!(core::mem::offset_of!(IoUringRegbufDesc, target_fd), 28);
    assert_eq!(core::mem::offset_of!(IoUringRegbufDesc, resv), 32);
    let nvme = PcieBdf {
        domain: 0,
        bus: 1,
        device: 0,
        function: 0,
    };
    let gpu = PcieBdf {
        domain: 0,
        bus: 3,
        device: 0,
        function: 0,
    };
    let other_domain = PcieBdf {
        domain: 1,
        bus: 3,
        device: 0,
        function: 0,
    };

    let mut table = DmabufRsrcTable::new(0x1_0000_0000);
    let desc = DmabufDescriptor {
        buf_id: 42,
        total_size: 16 * P2P_PAGE_SIZE,
        iova_base: 0x0010_0000,
        nvme_bdf: nvme,
        gpu_bdf: gpu,
        peer_accessible_bar: true,
    };
    table.register(0, desc).unwrap();
    assert_eq!(table.registered_count(), 1);
    assert_eq!(table.register(0, desc), Err(P2pError::SlotOccupied));
    assert_eq!(
        table.register(
            1,
            DmabufDescriptor {
                gpu_bdf: other_domain,
                ..desc
            }
        ),
        Err(P2pError::PeerDomainMismatch)
    );
    assert_eq!(
        table.register(
            1,
            DmabufDescriptor {
                peer_accessible_bar: false,
                ..desc
            }
        ),
        Err(P2pError::BounceBufferForbidden)
    );

    let iova = table
        .submit_zero_copy(P2pTransfer {
            slot: 0,
            offset: P2P_PAGE_SIZE,
            len: 4 * P2P_PAGE_SIZE,
            sync_flags: DMA_BUF_SYNC_READ | DMA_BUF_SYNC_WRITE,
            uses_bounce_buffer: false,
        })
        .unwrap();
    assert_eq!(iova, 0x0010_1000);
    assert_eq!(table.total_zero_copy_bytes(), 4 * P2P_PAGE_SIZE);

    assert_eq!(
        table.submit_zero_copy(P2pTransfer {
            slot: 0,
            offset: 0,
            len: P2P_PAGE_SIZE,
            sync_flags: DMA_BUF_SYNC_WRITE,
            uses_bounce_buffer: true,
        }),
        Err(P2pError::BounceBufferForbidden)
    );
    assert_eq!(
        table.submit_zero_copy(P2pTransfer {
            slot: 0,
            offset: 128,
            len: P2P_PAGE_SIZE,
            sync_flags: DMA_BUF_SYNC_READ,
            uses_bounce_buffer: false,
        }),
        Err(P2pError::Unaligned)
    );
    assert_eq!(
        table.submit_zero_copy(P2pTransfer {
            slot: 0,
            offset: 15 * P2P_PAGE_SIZE,
            len: 2 * P2P_PAGE_SIZE,
            sync_flags: DMA_BUF_SYNC_READ,
            uses_bounce_buffer: false,
        }),
        Err(P2pError::RangeOutOfBounds)
    );
    table.unregister(0).unwrap();
    assert_eq!(table.registered_count(), 0);
}

#[test]
fn diff_oracle_latency_histograms_and_verdicts() {
    let samples = [10u64, 12, 13, 14, 15, 16, 17, 18, 25, 40];
    let summary = summarize_sorted_latencies(&samples).unwrap();
    assert_eq!(summary.count, 10);
    assert_eq!(summary.min, 10);
    assert_eq!(summary.p50, 15);
    assert_eq!(summary.max, 40);
    assert_eq!(summarize_sorted_latencies(&[5, 3, 1]), None);

    let budget = RegressionBudget {
        warn_regression_bps: 500,
        fail_regression_bps: 1_000,
    };
    assert_eq!(
        evaluate_p2p_snapshot(
            P2pDiffSnapshot {
                linux_p99_us: 100,
                elysia_p99_us: 98,
                linux_mib_s: 6_000,
                elysia_mib_s: 6_100,
            },
            budget,
        ),
        OracleVerdict::Pass
    );
    assert_eq!(
        evaluate_p2p_snapshot(
            P2pDiffSnapshot {
                linux_p99_us: 100,
                elysia_p99_us: 107,
                linux_mib_s: 6_000,
                elysia_mib_s: 5_900,
            },
            budget,
        ),
        OracleVerdict::Warn
    );
    assert_eq!(
        evaluate_p2p_snapshot(
            P2pDiffSnapshot {
                linux_p99_us: 100,
                elysia_p99_us: 115,
                linux_mib_s: 6_000,
                elysia_mib_s: 6_000,
            },
            budget,
        ),
        OracleVerdict::Fail
    );
    assert_eq!(
        evaluate_p2p_snapshot(
            P2pDiffSnapshot {
                linux_p99_us: 0,
                elysia_p99_us: 100,
                linux_mib_s: 6_000,
                elysia_mib_s: 6_000,
            },
            budget,
        ),
        OracleVerdict::Incomplete
    );
}

#[test]
fn qwen3_tts_wav_roundtrip_signal_and_corrupt_rejection() {
    const SAMPLES: usize = 256;
    let mut buf = [0u8; WAV_HEADER_BYTES + SAMPLES * 2];
    let n =
        encode_synthetic_tts_cue(DEFAULT_TTS_SAMPLE_RATE_HZ, SAMPLES, 12_000, &mut buf).unwrap();
    assert_eq!(n, buf.len());

    let hdr = parse_and_validate_wav(&buf).unwrap();
    assert_eq!(hdr.sample_rate_hz, 24_000);
    assert_eq!(hdr.byte_rate, 48_000);
    assert_eq!(hdr.data_bytes, (SAMPLES * 2) as u32);

    let stats = analyze_wav_signal(&buf).unwrap();
    assert!(signal_is_healthy_cue(stats));

    // Corrupt magic.
    let mut bad_magic = buf;
    bad_magic[0] = b'X';
    assert_eq!(parse_and_validate_wav(&bad_magic), Err(WavError::BadMagic));

    // Corrupt byte rate.
    let mut bad_rate = buf;
    bad_rate[28] = bad_rate[28].wrapping_add(1);
    assert_eq!(
        parse_and_validate_wav(&bad_rate),
        Err(WavError::HeaderMismatch)
    );

    // Truncated payload.
    assert_eq!(
        parse_and_validate_wav(&buf[..buf.len() - 2]),
        Err(WavError::PayloadSizeMismatch)
    );

    // Silence fails cue sanity.
    let mut silent = buf;
    silent[WAV_HEADER_BYTES..].fill(0);
    let silent_stats = analyze_wav_signal(&silent).unwrap();
    assert!(!signal_is_healthy_cue(silent_stats));
}

#[test]
fn w74j_acs_isolation_poison_iova_and_bar1_bounce_fallback() {
    let isolated = AcsIsolationFlags {
        source_validation: true,
        translation_blocking: true,
        request_redirect: true,
        upstream_forwarding_off: true,
    };
    assert!(validate_acs_p2p_isolation(isolated));
    assert!(!validate_acs_p2p_isolation(AcsIsolationFlags {
        translation_blocking: false,
        ..isolated
    }));
    assert_eq!(
        plan_p2p_or_bounce(8192, 16384, isolated, 65536),
        Ok(P2pTransferPlan::DirectZeroCopy { bytes: 8192 })
    );
    // BAR1 exhaustion or poisoned BAR1 falls back cleanly to bounded bounce buffer.
    assert_eq!(
        plan_p2p_or_bounce(16384, 8192, isolated, 65536),
        Ok(P2pTransferPlan::BounceFallback {
            bounce_bytes: 16384
        })
    );
    assert_eq!(
        plan_p2p_or_bounce(8192, IOVA_POISON_U64, isolated, 65536),
        Ok(P2pTransferPlan::BounceFallback { bounce_bytes: 8192 })
    );
    assert_eq!(
        plan_p2p_or_bounce(16384, 8192, isolated, 4096),
        Err(P2pError::ApertureExceeded)
    );
    assert_eq!(
        plan_p2p_or_bounce(
            8192,
            16384,
            AcsIsolationFlags {
                request_redirect: false,
                ..isolated
            },
            65536
        ),
        Err(P2pError::PeerDomainMismatch)
    );

    let mut table = DmabufRsrcTable::new(u64::MAX);
    let bdf = PcieBdf {
        domain: 0,
        bus: 1,
        device: 0,
        function: 0,
    };
    assert_eq!(
        table.register(
            0,
            DmabufDescriptor {
                buf_id: 1,
                total_size: P2P_PAGE_SIZE,
                iova_base: 0,
                nvme_bdf: bdf,
                gpu_bdf: bdf,
                peer_accessible_bar: true,
            }
        ),
        Err(P2pError::ApertureExceeded)
    );
    assert_eq!(
        table.register(
            0,
            DmabufDescriptor {
                buf_id: 2,
                total_size: P2P_PAGE_SIZE,
                iova_base: IOVA_POISON_U64,
                nvme_bdf: bdf,
                gpu_bdf: bdf,
                peer_accessible_bar: true,
            }
        ),
        Err(P2pError::ApertureExceeded)
    );
}
