//! Non-vacuous zero-`kani::assume` formal proofs for leak-freedom and bounds safety.

use crate::dmabuf::DmaBufPool;
use crate::graph::{GraphEvent, PipeWireGraph};
use crate::ring::{BoundedAvRing, ResampleCursor};

#[kani::proof]
fn kani_dmabuf_pool_bounded_and_clean_teardown() {
    let mut pool: DmaBufPool<4> = DmaBufPool::new();
    let mut active = [None; 4];

    for _ in 0..4 {
        let op: u8 = kani::any();
        match op % 3 {
            0 => {
                let bytes: u16 = kani::any();
                if let Ok(h) = pool.alloc(u64::from(bytes)) {
                    let slot = usize::from(h.slot);
                    assert!(slot < 4);
                    active[slot] = Some(h);
                }
            }
            1 => {
                let idx: u8 = kani::any();
                let i = usize::from(idx % 4);
                if let Some(h) = active[i] {
                    let _ = pool.clone_ref(h);
                }
            }
            _ => {
                let idx: u8 = kani::any();
                let i = usize::from(idx % 4);
                if let Some(h) = active[i] {
                    if let Ok(true) = pool.release_ref(h) {
                        active[i] = None;
                    }
                }
            }
        }
        assert!(pool.live_handles() <= 4);
    }

    pool.drain_all();
    assert!(pool.audit_clean_teardown().is_ok());
    assert_eq!(pool.live_handles(), 0);
    assert_eq!(pool.total_refs(), 0);
    assert_eq!(pool.live_bytes(), 0);
}

#[kani::proof]
fn kani_ring_buffer_and_resampler_bounds() {
    let mut ring: BoundedAvRing<u16, 4> = BoundedAvRing::new();
    for _ in 0..5 {
        let op: bool = kani::any();
        if op {
            let val: u16 = kani::any();
            let _ = ring.push(val);
        } else {
            let _ = ring.pop();
        }
        assert!(ring.len() <= 4);
        assert!(ring.invariants_hold());
    }
    ring.clear();
    assert!(ring.is_empty());
    assert!(ring.invariants_hold());

    let src_rate_sel: bool = kani::any();
    let dst_rate_sel: bool = kani::any();
    let src_rate = if src_rate_sel { 44_100 } else { 48_000 };
    let dst_rate = if dst_rate_sel { 48_000 } else { 44_100 };
    let mut cursor = ResampleCursor::new(src_rate, dst_rate).expect("valid rates");
    let src_len = usize::from(kani::any::<u8>()).wrapping_add(1);
    let idx = cursor.next_src_index(src_len).expect("non-empty source");
    assert!(idx < src_len);
}

#[kani::proof]
fn kani_pipewire_graph_leak_freedom_on_interleavings() {
    let mut graph: PipeWireGraph<4> = PipeWireGraph::new();
    let _ = graph.apply(GraphEvent::Link);
    let _ = graph.apply(GraphEvent::Negotiate);
    let _ = graph.apply(GraphEvent::Start);

    for _ in 0..4 {
        let ev: u8 = kani::any();
        match ev % 6 {
            0 => {
                let bytes: u16 = kani::any();
                let _ = graph.enqueue_frame(u64::from(bytes));
            }
            1 => {
                let _ = graph.dequeue_frame();
            }
            2 => {
                let pts: u16 = kani::any();
                let _ = graph.apply(GraphEvent::Seek {
                    target_pts_ms: u64::from(pts),
                });
            }
            3 => {
                let _ = graph.apply(GraphEvent::Reconfigure {
                    sample_rate_hz: 44_100,
                    channels: 6,
                });
            }
            4 => {
                let _ = graph.apply(GraphEvent::Drain);
            }
            _ => {
                let _ = graph.apply(GraphEvent::Fault);
            }
        }
        assert!(graph.live_handles() <= 4);
        assert!(graph.queued_frames() <= 4);
    }

    let _ = graph.apply(GraphEvent::Teardown);
    assert!(graph.audit_clean_teardown().is_ok());
    assert_eq!(graph.live_handles(), 0);
    assert_eq!(graph.queued_frames(), 0);
}

#[kani::proof]
fn kani_leak_witness_is_caught() {
    let mut pool: DmaBufPool<4> = DmaBufPool::new();
    let bytes: u16 = kani::any();
    let h = pool.alloc(u64::from(bytes)).expect("first slot available");
    let _ = pool.clone_ref(h).expect("clone succeeds");
    // Drop only one reference; the remaining ref MUST be caught by audit_clean_teardown.
    let freed = pool.release_ref(h).expect("release succeeds");
    assert!(!freed);
    let report = pool
        .audit_clean_teardown()
        .expect_err("leak must be detected");
    assert_eq!(report.live_handles, 1);
    assert_eq!(report.total_refs, 1);
}
