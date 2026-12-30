//! Bounded, non-vacuous Kani formal verification harnesses (zero `kani::assume`).

use crate::compare::CanonLevel;
use crate::ndjson::SUPPORTED_FORMAT_VERSION;
use crate::verify::{ALLOWED_AXIOMS, has_cycle_bitmask, is_allowed_axiom};

/// Zero-assume proof: only exact members of `ALLOWED_AXIOMS` pass the gate;
/// `sorryAx`, `Lean.ofReduceBool`, `Lean.trustCompiler`, and custom names fail closed.
#[kani::proof]
fn kani_axiom_allowlist_fail_closed() {
    assert_eq!(SUPPORTED_FORMAT_VERSION, "3.1.0");
    assert_eq!(ALLOWED_AXIOMS.len(), 3);
    assert!(is_allowed_axiom("propext"));
    assert!(is_allowed_axiom("Classical.choice"));
    assert!(is_allowed_axiom("Quot.sound"));

    assert!(!is_allowed_axiom("sorryAx"));
    assert!(!is_allowed_axiom("Lean.ofReduceBool"));
    assert!(!is_allowed_axiom("Lean.trustCompiler"));
    assert!(!is_allowed_axiom("MyCustomAxiom"));
    assert!(!is_allowed_axiom("propext "));
    assert!(!is_allowed_axiom(""));
}

/// Zero-assume proof: bitmask cycle detector catches direct self-loops, 2-cycles,
/// and 3-cycles while accepting all strictly upper-triangular 3-node DAGs.
#[kani::proof]
#[kani::unwind(5)]
fn kani_dag_cycle_detector_sound_and_non_vacuous() {
    // Exhaustive over every strictly upper-triangular 3-node DAG.
    let e01: bool = kani::any();
    let e02: bool = kani::any();
    let e12: bool = kani::any();

    let mut dag = [0u8; 3];
    if e01 {
        dag[0] |= 1 << 1;
    }
    if e02 {
        dag[0] |= 1 << 2;
    }
    if e12 {
        dag[1] |= 1 << 2;
    }
    assert!(!has_cycle_bitmask(&dag));

    // Non-vacuity: injecting a self-loop, 2-cycle, or 3-cycle must be rejected.
    let kind: u8 = kani::any();
    let mut cyclic = [0u8; 3];
    match kind % 3 {
        0 => {
            cyclic[0] = 1 << 0;
        }
        1 => {
            cyclic[0] = 1 << 1;
            cyclic[1] = 1 << 0;
        }
        _ => {
            cyclic[0] = 1 << 1;
            cyclic[1] = 1 << 2;
            cyclic[2] = 1 << 0;
        }
    }
    assert!(has_cycle_bitmask(&cyclic));
}

/// Zero-assume proof: positional universe level normalization distinguishes
/// distinct arity/index positions (`Param(a) == Param(b) <=> a == b`).
#[kani::proof]
#[kani::unwind(3)]
fn kani_canon_level_param_injectivity() {
    let a: usize = kani::any();
    let b: usize = kani::any();
    let la = CanonLevel::Param(a);
    let lb = CanonLevel::Param(b);
    assert_eq!(la == lb, a == b);
    assert!(!matches!(CanonLevel::Zero, CanonLevel::Param(_)));
}
