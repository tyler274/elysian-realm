//! Bounded, zero-`kani::assume` CBMC proofs for `elynix-lang`.

use crate::ParserDepth;
use crate::ast::{Associativity, BinOp};
use crate::lexer::{is_ident_continue_byte, is_ident_start_byte};

#[kani::proof]
#[kani::unwind(10)]
fn kani_parser_depth_rejects_overflow_and_accepts_within_bound() {
    let raw_max: u8 = kani::any();
    let max = usize::from(raw_max & 0x07);
    let mut depth = ParserDepth::new(max);

    let mut entered = 0usize;
    for i in 0..8usize {
        if i < max {
            assert!(depth.try_enter());
            entered += 1;
            assert_eq!(depth.current(), entered);
        }
    }

    // One past max MUST be rejected without mutating state.
    assert!(!depth.try_enter());
    assert_eq!(depth.current(), max);

    // Non-vacuous witness: when max >= 1, exiting allows entering again.
    if max >= 1 {
        depth.exit();
        assert_eq!(depth.current(), max - 1);
        assert!(depth.try_enter());
        assert_eq!(depth.current(), max);
    }
}

#[kani::proof]
fn kani_parser_depth_exit_never_underflows() {
    let mut depth = ParserDepth::new(4);
    depth.exit();
    assert_eq!(depth.current(), 0);
    assert!(depth.try_enter());
    depth.exit();
    depth.exit();
    assert_eq!(depth.current(), 0);
}

#[kani::proof]
fn kani_binop_precedence_and_assoc_sound() {
    let mul = BinOp::Mul;
    let add = BinOp::Add;
    let update = BinOp::Update;
    let eq = BinOp::Eq;
    let and = BinOp::And;
    let or = BinOp::Or;
    let imp = BinOp::Impl;

    assert!(BinOp::Concat.precedence() > mul.precedence());
    assert!(mul.precedence() > add.precedence());
    assert!(add.precedence() > update.precedence());
    assert!(update.precedence() > BinOp::Lt.precedence());
    assert!(BinOp::Lt.precedence() > eq.precedence());
    assert!(eq.precedence() > and.precedence());
    assert!(and.precedence() > or.precedence());
    assert!(or.precedence() > imp.precedence());

    assert_eq!(eq.associativity(), Associativity::None);
    assert_eq!(BinOp::Lt.associativity(), Associativity::None);
    assert_eq!(update.associativity(), Associativity::Right);
    assert_eq!(BinOp::Concat.associativity(), Associativity::Right);
    assert_eq!(add.associativity(), Associativity::Left);
}

#[kani::proof]
fn kani_ident_byte_classifier_sound() {
    let b: u8 = kani::any();
    if is_ident_start_byte(b) {
        assert!(is_ident_continue_byte(b));
        assert!(b.is_ascii());
    }
    if b.is_ascii_digit() {
        assert!(!is_ident_start_byte(b));
        assert!(is_ident_continue_byte(b));
    }
    assert!(!is_ident_start_byte(b' '));
    assert!(!is_ident_continue_byte(b' '));
}
