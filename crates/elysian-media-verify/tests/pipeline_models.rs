use elysian_media_verify::MediaError;
use elysian_media_verify::dmabuf::DmaBufPool;
use elysian_media_verify::graph::{GraphEvent, GraphState, PipeWireGraph};
use elysian_media_verify::ring::{BoundedAvRing, ResampleCursor};
use elysian_media_verify::synth::{
    ClipSource, DEFAULT_CC0_FIXTURE, encode_wav_i16, generate_yuv420p_frame, resolve_cc0_source,
    synthesize_harmonic_pcm_i16,
};

#[test]
fn ring_buffer_wrap_around_and_overrun_accounting() {
    let mut ring: BoundedAvRing<u32, 3> = BoundedAvRing::new();
    assert!(ring.is_empty());
    assert_eq!(ring.pop(), None);
    assert_eq!(ring.underruns, 1);

    assert_eq!(ring.push(10), Ok(()));
    assert_eq!(ring.push(20), Ok(()));
    assert_eq!(ring.push(30), Ok(()));
    assert!(ring.is_full());
    assert_eq!(ring.push(40), Err(MediaError::Full));
    assert_eq!(ring.overruns, 1);
    assert!(ring.invariants_hold());

    assert_eq!(ring.pop(), Some(10));
    assert_eq!(ring.push(40), Ok(()));
    assert!(ring.invariants_hold());
    assert_eq!(ring.pop(), Some(20));
    assert_eq!(ring.pop(), Some(30));
    assert_eq!(ring.pop(), Some(40));
    assert!(ring.is_empty());
    assert!(ring.invariants_hold());
}

#[test]
fn resampler_cursor_bounds_and_validation() {
    assert_eq!(
        ResampleCursor::new(0, 48_000),
        Err(MediaError::InvalidSampleRate)
    );
    assert_eq!(
        ResampleCursor::new(48_000, 999_999),
        Err(MediaError::InvalidSampleRate)
    );
    let mut c = ResampleCursor::new(44_100, 48_000).expect("valid cursor");
    assert_eq!(c.next_src_index(0), Err(MediaError::EmptySource));
    for _ in 0..128 {
        let idx = c.next_src_index(100).expect("bounded");
        assert!(idx < 100);
    }
    c.reset();
    assert_eq!(c.next_src_index(100), Ok(0));
}

#[test]
fn dmabuf_pool_lifecycle_and_leak_witness() {
    let mut pool: DmaBufPool<2> = DmaBufPool::new();
    let h1 = pool.alloc(4096).expect("h1");
    let h1_dup = pool.clone_ref(h1).expect("dup");
    assert_eq!(pool.live_handles(), 1);
    assert_eq!(pool.total_refs(), 2);
    assert_eq!(pool.live_bytes(), 4096);

    // Witness: partial release leaves a leak caught by audit_clean_teardown.
    assert_eq!(pool.release_ref(h1), Ok(false));
    let report = pool.audit_clean_teardown().expect_err("must detect leak");
    assert_eq!(report.live_handles, 1);
    assert_eq!(report.total_refs, 1);
    assert_eq!(report.live_bytes, 4096);

    // Reclaim remaining ref and confirm stale double-free fails closed.
    assert_eq!(pool.release_ref(h1_dup), Ok(true));
    assert_eq!(
        pool.release_ref(h1_dup),
        Err(MediaError::StaleOrInvalidHandle)
    );
    assert_eq!(pool.audit_clean_teardown(), Ok(()));
}

#[test]
fn pipewire_graph_lifecycle_full_ring_and_fault_rollback() {
    let mut g: PipeWireGraph<2> = PipeWireGraph::new();
    assert_eq!(g.state(), GraphState::Stopped);
    assert_eq!(
        g.apply(GraphEvent::Start),
        Err(MediaError::InvalidTransition)
    );

    assert_eq!(g.apply(GraphEvent::Link), Ok(GraphState::Linking));
    assert_eq!(g.apply(GraphEvent::Negotiate), Ok(GraphState::Negotiated));
    assert_eq!(g.apply(GraphEvent::Start), Ok(GraphState::Playing));

    assert!(g.enqueue_frame(1024).is_ok());
    assert!(g.enqueue_frame(2048).is_ok());
    // Full ring must auto-release allocated handle (zero leak).
    assert_eq!(g.enqueue_frame(4096), Err(MediaError::Full));
    assert_eq!(g.live_handles(), 2);
    assert_eq!(g.queued_frames(), 2);

    assert_eq!(
        g.apply(GraphEvent::Seek { target_pts_ms: 500 }),
        Ok(GraphState::Seeking)
    );
    assert_eq!(g.live_handles(), 0);
    assert_eq!(g.queued_frames(), 0);
    assert_eq!(g.pts_ms(), 500);
    assert_eq!(g.apply(GraphEvent::Start), Ok(GraphState::Playing));

    assert_eq!(
        g.apply(GraphEvent::Reconfigure {
            sample_rate_hz: 44_100,
            channels: 6,
        }),
        Ok(GraphState::Reconfiguring)
    );
    assert_eq!(g.sample_rate_hz(), 44_100);
    assert_eq!(g.channels(), 6);
    assert_eq!(g.apply(GraphEvent::Negotiate), Ok(GraphState::Negotiated));
    assert_eq!(g.apply(GraphEvent::Start), Ok(GraphState::Playing));
    assert!(g.enqueue_frame(512).is_ok());
    assert_eq!(g.apply(GraphEvent::Fault), Ok(GraphState::Stopped));
    assert_eq!(g.live_handles(), 0);
    assert_eq!(g.audit_clean_teardown(), Ok(()));
    assert_eq!(g.fault_count, 1);
}

#[test]
fn cc0_synth_offline_fallback_and_wav_yuv_sanity() {
    assert_eq!(
        resolve_cc0_source(DEFAULT_CC0_FIXTURE, None),
        ClipSource::OfflineSynthesized
    );
    assert_eq!(
        resolve_cc0_source(DEFAULT_CC0_FIXTURE, Some(DEFAULT_CC0_FIXTURE.sha256_hex)),
        ClipSource::OfflineSynthesized
    );

    let pcm = synthesize_harmonic_pcm_i16(48_000, 6, 100).expect("5.1 synth");
    assert_eq!(pcm.len(), 4_800 * 6);
    let max_abs = pcm.iter().map(|s| i32::from(*s).abs()).max().unwrap_or(0);
    assert!(max_abs > 1_000, "audio must be non-silent");
    assert!(max_abs < 32_767, "audio must not clip");

    let wav = encode_wav_i16(48_000, 6, &pcm).expect("wav");
    assert_eq!(&wav[0..4], b"RIFF");
    assert_eq!(&wav[8..12], b"WAVE");
    assert_eq!(wav.len(), 44 + pcm.len() * 2);

    // Distinct timecode strips produce distinct frame hashes/bytes.
    let f0 = generate_yuv420p_frame(64, 48, 0);
    let f1 = generate_yuv420p_frame(64, 48, 1);
    assert_eq!(f0.len(), 64 * 48 * 3 / 2);
    assert_ne!(f0, f1);
}
