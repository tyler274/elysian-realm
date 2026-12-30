//! Integration tests for `elysian-pipewire-graph`.

use elysian_pipewire_graph::{
    AtomicNodeActivation, DllClockState, DoubleBufferGraphSwap, EdgeDesc, GraphError, NodeDesc,
    NodeKind, RATIO_MAX_Q16, RATIO_MIN_Q16, RATIO_ONE_Q16, ResamplerSpec, SAMPLE_RATE_44K1,
    SampleFormat, compile_dag, convert_f32_to_s24, convert_s24_to_f32, mix_f32_in_place,
    mix_s32_saturating_in_place, validate_resampler_spec,
};
use elysian_rt_audio::{SAMPLE_RATE_48K, SAMPLE_RATE_96K};

fn node(id: u32, kind: NodeKind, rate: u32) -> NodeDesc {
    NodeDesc {
        id,
        kind,
        sample_rate_hz: rate,
        channels: 2,
        latency_frames: 64,
    }
}

#[test]
fn dag_topological_sort_and_cycle_rejection() {
    let nodes = [
        node(3, NodeKind::HdaSink, SAMPLE_RATE_48K),
        node(1, NodeKind::Uac2Source, SAMPLE_RATE_48K),
        node(2, NodeKind::FpgaDsp, SAMPLE_RATE_48K),
    ];
    let edges = [EdgeDesc { src: 1, dst: 2 }, EdgeDesc { src: 2, dst: 3 }];
    let compiled = compile_dag(&nodes, &edges).expect("valid DAG");
    let ids: Vec<u32> = compiled.topo_order.iter().map(|n| n.id).collect();
    assert_eq!(ids, vec![1, 2, 3]);
    assert_eq!(compiled.edge_count, 2);

    // Cycle must fail closed.
    let cyclic = [
        EdgeDesc { src: 1, dst: 2 },
        EdgeDesc { src: 2, dst: 3 },
        EdgeDesc { src: 3, dst: 1 },
    ];
    assert_eq!(compile_dag(&nodes, &cyclic), Err(GraphError::CycleDetected));

    // Self-loop must fail closed.
    assert_eq!(
        compile_dag(&nodes, &[EdgeDesc { src: 1, dst: 1 }]),
        Err(GraphError::CycleDetected)
    );

    // Unknown endpoint must fail closed.
    assert_eq!(
        compile_dag(&nodes, &[EdgeDesc { src: 1, dst: 99 }]),
        Err(GraphError::InvalidEdge)
    );

    // Duplicate ID must fail closed.
    assert_eq!(
        compile_dag(
            &[
                node(1, NodeKind::HdaSource, SAMPLE_RATE_48K),
                node(1, NodeKind::HdaSink, SAMPLE_RATE_48K),
            ],
            &[]
        ),
        Err(GraphError::DuplicateNodeId)
    );
}

#[test]
fn double_buffer_swap_and_node_activation_latch() {
    let swap = DoubleBufferGraphSwap::new();
    assert_eq!(swap.active_slot(), 0);
    assert_eq!(swap.staging_slot(), 1);
    assert_eq!(swap.publish_staging(), 1);
    assert_eq!(swap.active_slot(), 1);
    assert_eq!(swap.publish_staging(), 0);

    let act = AtomicNodeActivation::new();
    assert_eq!(act.snapshot(), (false, false, 0));
    act.set_active(true);
    assert_eq!(act.snapshot(), (false, true, 1));
    act.latch_fault();
    act.set_active(true);
    assert_eq!(act.snapshot(), (true, false, 3));
}

#[test]
fn dll_drift_clamped_and_dsp_mix_resampler_contracts() {
    let mut dll = DllClockState::new(65_536);
    assert_eq!(dll.ratio_q16, RATIO_ONE_Q16);
    assert_eq!(dll.update(100_000), RATIO_MAX_Q16);
    assert_eq!(dll.update(-200_000), RATIO_MIN_Q16);

    let mut dst_f = [0.25f32, -0.5f32];
    mix_f32_in_place(&mut dst_f, &[0.5, 1.0], 0.5).unwrap();
    assert!((dst_f[0] - 0.5).abs() < 1e-6);
    assert!((dst_f[1] - 0.0).abs() < 1e-6);
    assert_eq!(
        mix_f32_in_place(&mut dst_f, &[1.0], 1.0),
        Err(GraphError::InvalidBuffer)
    );
    assert_eq!(
        mix_f32_in_place(&mut dst_f, &[1.0, 2.0], f32::NAN),
        Err(GraphError::InvalidBuffer)
    );

    let mut dst_i = [i32::MAX - 5, i32::MIN + 5];
    mix_s32_saturating_in_place(&mut dst_i, &[100, -100]).unwrap();
    assert_eq!(dst_i, [i32::MAX, i32::MIN]);

    let s = convert_f32_to_s24(0.5);
    assert!((convert_s24_to_f32(s) - 0.5).abs() < 1e-4);
    assert_eq!(convert_f32_to_s24(f32::NAN), 0);

    let step = validate_resampler_spec(&ResamplerSpec {
        in_rate_hz: SAMPLE_RATE_48K,
        out_rate_hz: SAMPLE_RATE_96K,
        taps: 16,
        format: SampleFormat::F32,
    })
    .unwrap();
    assert_eq!(step, 32_768);
    assert!(
        validate_resampler_spec(&ResamplerSpec {
            in_rate_hz: SAMPLE_RATE_44K1,
            out_rate_hz: SAMPLE_RATE_48K,
            taps: 15, // odd rejected
            format: SampleFormat::S24,
        })
        .is_err()
    );
}
