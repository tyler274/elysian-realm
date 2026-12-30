//! Host and Miri unit/adversarial tests for `elysian-synth`.

use elysian_synth::aig::{Aig, AigLit, AtomicSynthStats, verify_equiv_truth_table};
use elysian_synth::ir_bridge::{
    BramPattern, MacPattern, NetSignal, SynthDesign, SynthError, SynthInputIr,
};
use elysian_synth::techmap::{
    BramKind, classify_bram, dsp48_tile_count, emit_netlist, map_aig_to_netlist,
    verify_netlist_equiv_truth_table,
};

fn full_adder_design() -> SynthDesign {
    // Inputs: 0=a, 1=b, 2=cin
    // Nodes:
    //  0: a, 1: b, 2: cin
    //  3: a ^ b
    //  4: sum = (a ^ b) ^ cin
    //  5: cout = maj3(a, b, cin)
    //  6: dead unused logic a & b
    SynthDesign {
        input_count: 3,
        nodes: vec![
            NetSignal::Input(0),
            NetSignal::Input(1),
            NetSignal::Input(2),
            NetSignal::Xor(0, 1),
            NetSignal::Xor(3, 2),
            NetSignal::Maj3(0, 1, 2),
            NetSignal::And(0, 1),
        ],
        outputs: vec![4, 5],
        mac_patterns: vec![
            MacPattern {
                id: 1,
                a_width: 27,
                b_width: 18,
                acc_width: 48,
                has_add: true,
                has_pipeline_reg: true,
            },
            MacPattern {
                id: 2,
                a_width: 32,
                b_width: 32,
                acc_width: 64,
                has_add: false,
                has_pipeline_reg: false,
            },
        ],
        bram_patterns: vec![
            BramPattern {
                id: 10,
                addr_width: 6,
                data_width: 16,
                dual_port: false,
                sync_read: true,
            },
            BramPattern {
                id: 11,
                addr_width: 10,
                data_width: 16,
                dual_port: true,
                sync_read: true,
            },
            BramPattern {
                id: 12,
                addr_width: 12,
                data_width: 16,
                dual_port: true,
                sync_read: true,
            },
        ],
    }
}

#[test]
fn full_adder_strash_dce_and_lut_mapping_equiv_for_all_k() {
    let design = full_adder_design().lower_to_synth_design().expect("valid");
    let raw_aig = Aig::from_design(&design).expect("lower");
    verify_equiv_truth_table(&design, &raw_aig).expect("raw equiv");

    let opt_aig = raw_aig.balance().expect("balance+dce");
    verify_equiv_truth_table(&design, &opt_aig).expect("opt equiv");

    for k in 2..=6 {
        let netlist = map_aig_to_netlist(&opt_aig, k, &design.mac_patterns, &design.bram_patterns)
            .expect("map");
        verify_netlist_equiv_truth_table(&opt_aig, &netlist).expect("mapped equiv");
        assert!(netlist.luts.iter().all(|l| l.k <= k));
        assert_eq!(netlist.dsps.len(), 2);
        assert_eq!(netlist.dsps[0].slice_count, 1);
        assert_eq!(netlist.dsps[1].slice_count, 4);
        assert_eq!(netlist.brams.len(), 3);
        assert_eq!(netlist.brams[0].kind, BramKind::LutRam);
        assert_eq!(netlist.brams[1].kind, BramKind::Bram18k);
        assert_eq!(netlist.brams[2].kind, BramKind::Bram36k);
        assert_eq!(netlist.brams[2].tile_count, 2);

        // Deterministic netlist emission.
        let txt1 = emit_netlist(&netlist);
        let txt2 = emit_netlist(&netlist);
        assert_eq!(txt1, txt2);
        assert!(txt1.starts_with("ELYSIAN_NETLIST v1\n"));
        assert!(txt1.contains("DSP48E2 id=1 slices=1 add=1 reg=1"));
        assert!(txt1.contains("BRAM36K id=12 tiles=2 dp=1 sync=1"));

        // Mutating one LUT INIT bit must be caught by equivalence verifier.
        let mut bad = netlist;
        bad.luts[0].init_mask ^= 1;
        assert_eq!(
            verify_netlist_equiv_truth_table(&opt_aig, &bad),
            Err(SynthError::EquivalenceMismatch)
        );
    }
}

#[test]
fn balance_reduces_depth_on_and_chain_and_dce_drops_dead_logic() {
    // 8-input linear AND chain (depth 7) + dead branch.
    let mut nodes = Vec::new();
    for i in 0..8u32 {
        nodes.push(NetSignal::Input(i));
    }
    let mut prev = 0u32;
    for i in 1..8u32 {
        let idx = nodes.len() as u32;
        nodes.push(NetSignal::And(prev, i));
        prev = idx;
    }
    // Dead chain.
    nodes.push(NetSignal::Xor(0, 1));
    nodes.push(NetSignal::Or(nodes.len() as u32 - 1, 2));

    let design = SynthDesign {
        input_count: 8,
        nodes,
        outputs: vec![prev],
        mac_patterns: vec![],
        bram_patterns: vec![],
    };
    let aig = Aig::from_design(&design).expect("lower");
    assert_eq!(aig.max_depth(), 7);
    let balanced = aig.balance().expect("balance");
    assert_eq!(balanced.max_depth(), 3);
    assert_eq!(balanced.and_count(), 7);
    verify_equiv_truth_table(&design, &balanced).expect("balanced equiv");

    let nl = map_aig_to_netlist(&balanced, 4, &[], &[]).expect("map 4-lut");
    verify_netlist_equiv_truth_table(&balanced, &nl).expect("4-lut equiv");
}

#[test]
fn constant_prop_mig_reduction_and_mux_folding() {
    let mut aig = Aig::new(3).expect("aig");
    let a = aig.input_lit(0).unwrap();
    let b = aig.input_lit(1).unwrap();
    let c = aig.input_lit(2).unwrap();

    assert_eq!(aig.and(AigLit::CONST0, a).unwrap(), AigLit::CONST0);
    assert_eq!(aig.and(AigLit::CONST1, a).unwrap(), a);
    assert_eq!(aig.and(a, a.not()).unwrap(), AigLit::CONST0);
    assert_eq!(aig.xor(a, a).unwrap(), AigLit::CONST0);
    assert_eq!(aig.xor(a, a.not()).unwrap(), AigLit::CONST1);
    assert_eq!(aig.mux(AigLit::CONST1, a, b).unwrap(), a);
    assert_eq!(aig.mux(AigLit::CONST0, a, b).unwrap(), b);
    assert_eq!(aig.mux(c, a, a).unwrap(), a);
    assert_eq!(aig.maj3(a, a, b).unwrap(), a);
    assert_eq!(aig.maj3(a, a.not(), c).unwrap(), c);
    assert_eq!(aig.and_count(), 0);
}

#[test]
fn rejects_cycles_bad_patterns_and_invalid_lut_k() {
    let cyclic = SynthDesign {
        input_count: 1,
        nodes: vec![NetSignal::Not(0)],
        outputs: vec![0],
        mac_patterns: vec![],
        bram_patterns: vec![],
    };
    assert_eq!(cyclic.validate(), Err(SynthError::InvalidNodeRef));

    let bad_input = SynthDesign {
        input_count: 1,
        nodes: vec![NetSignal::Input(1)],
        outputs: vec![0],
        mac_patterns: vec![],
        bram_patterns: vec![],
    };
    assert_eq!(bad_input.validate(), Err(SynthError::InvalidInputIndex));

    let aig = Aig::new(2).unwrap();
    assert_eq!(
        map_aig_to_netlist(&aig, 1, &[], &[]),
        Err(SynthError::InvalidLutK)
    );
    assert_eq!(
        map_aig_to_netlist(&aig, 7, &[], &[]),
        Err(SynthError::InvalidLutK)
    );
    assert_eq!(dsp48_tile_count(0, 18, 48), Err(SynthError::InvalidPattern));
    assert_eq!(classify_bram(0, 8), Err(SynthError::InvalidPattern));
    assert_eq!(classify_bram(17, 8), Err(SynthError::InvalidPattern));
    assert_eq!(classify_bram(8, 73), Err(SynthError::InvalidPattern));

    let stats = AtomicSynthStats::new();
    stats.record_job_ok();
    stats.latch_equiv_failure();
    stats.record_job_ok();
    assert_eq!(stats.snapshot(), (true, 2));
}
