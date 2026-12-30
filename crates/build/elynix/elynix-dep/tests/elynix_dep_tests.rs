//! Integration tests for `elynix-dep`: layout parser, QTT multiplicities,
//! `Pi`/`Sigma`, extensible row-polymorphic records, strict positivity,
//! bounded NbE, deterministic lowering to `elynix-typed-ir`/`elynix-drv`,
//! and the pure-Rust incremental LSP server.

use std::collections::BTreeMap;
use std::io::Cursor;

use elynix_dep::{
    IncrementalWorkspace, Multiplicity, NbeError, StepBudget, Term, Val, analyze_source, conv,
    eval, format_lsp_frame, lookup_field, lower_checked_to_drvs, pack_dep_epoch, parse_module,
    read_lsp_frame, unpack_dep_epoch,
};
use elynix_drv::{parse_drv, to_aterm};
use elynix_typed_ir::{LoweringError, PolicyConstraint};

#[test]
fn qtt_erasure_linearity_and_omega() {
    // 0-multiplicity binding allowed in erased/type position, rejected in computational use.
    let ok_erased = r#"
module QttOk where
id : (0 a : Type) -> (1 x : a) -> a
id = \a x -> x
"#;
    assert!(analyze_source(ok_erased).is_ok());

    let bad_zero_use = r#"
module QttBadZero where
leak : (0 x : Nat) -> Nat
leak = \x -> x
"#;
    let diags = analyze_source(bad_zero_use).expect_err("expected QTT erasure error");
    assert!(diags.iter().any(|d| d.code == "E_QTT"));

    let bad_linear_twice = r#"
module QttBadLin where
dup : (1 x : Nat) -> Nat * Nat
dup = \x -> (x, x)
"#;
    let diags2 = analyze_source(bad_linear_twice).expect_err("expected linear dup error");
    assert!(diags2.iter().any(|d| d.code == "E_QTT"));

    let bad_linear_unused = r#"
module QttUnused where
dropLin : (1 x : Nat) -> Nat
dropLin = \x -> 42
"#;
    let diags3 = analyze_source(bad_linear_unused).expect_err("expected linear drop error");
    assert!(diags3.iter().any(|d| d.code == "E_QTT"));
}

#[test]
fn pi_sigma_and_nbe_conversion_and_step_budget() {
    let src = r#"
module DepTypes where
pairTy : Type
pairTy = (x : Nat) ** Nat
val : pairTy
val = (7, 9)
firstVal : Nat
firstVal = fst val
secondVal : Nat
secondVal = snd val
"#;
    let checked = analyze_source(src).expect("should type-check");
    assert_eq!(checked.values.get("firstVal"), Some(&Val::NatLit(7)));
    assert_eq!(checked.values.get("secondVal"), Some(&Val::NatLit(9)));

    // Eta conversion for lambdas.
    let globals = BTreeMap::new();
    let mut budget = StepBudget::default();
    let lam_id = Term::Lam {
        param: "x".to_owned(),
        mult: Multiplicity::Omega,
        body: Box::new(Term::Var(0)),
    };
    let v_id = eval(&lam_id, &[], &globals, &mut budget, 0).expect("eval id");
    let lam_eta = Term::Lam {
        param: "y".to_owned(),
        mult: Multiplicity::Omega,
        body: Box::new(Term::App(
            Box::new(Term::Global("f".to_owned())),
            Box::new(Term::Var(0)),
        )),
    };
    let v_eta = eval(&lam_eta, &[], &globals, &mut budget, 0).expect("eval eta");
    assert!(conv(&v_id, &v_id, 0, &globals, &mut budget, 0).expect("conv"));
    assert!(!conv(&v_id, &v_eta, 0, &globals, &mut budget, 0).expect("conv ne"));

    // Hard step-budget failure.
    let mut tiny = StepBudget::new(1);
    let deep = Term::App(Box::new(lam_id), Box::new(Term::NatLit(1)));
    assert_eq!(
        eval(&deep, &[], &globals, &mut tiny, 0),
        Err(NbeError::StepBudgetExceeded)
    );
}

#[test]
fn extensible_rows_and_layout_where_blocks() {
    let src = r#"
module Rows where
base = { name = "/nix/store/aaaa-base.drv", builder = "/nix/store/sh" }
extended = { args = ["-c", "echo ok"] | base }
pickedName : String
pickedName = extended.name
withWhere = picked
  where
    picked = extended.builder
"#;
    let checked = analyze_source(src).expect("extensible rows should type-check");
    assert_eq!(
        lookup_field(&checked, "extended", "name"),
        Some(Val::StrLit("/nix/store/aaaa-base.drv".to_owned()))
    );
    assert_eq!(
        checked.values.get("pickedName"),
        Some(&Val::StrLit("/nix/store/aaaa-base.drv".to_owned()))
    );
    assert_eq!(
        checked.values.get("withWhere"),
        Some(&Val::StrLit("/nix/store/sh".to_owned()))
    );

    // Closed record rejects missing field.
    let bad = r#"
module BadRow where
r : { a : Nat, b : String }
r = { a = 1 }
"#;
    let diags = analyze_source(bad).expect_err("expected missing row field");
    assert!(diags.iter().any(|d| d.code == "E_ROW"));

    // Tab indentation rejected cleanly.
    let tabbed = "x = 1\n\ty = 2\n";
    let err = parse_module(tabbed).expect_err("tabs must be rejected");
    assert!(err.iter().any(|d| d.code == "E_LEX"));
}

#[test]
fn strict_positivity_accepts_list_and_rejects_negative_recursion() {
    let ok = r#"
module PosOk where
data MyList = Nil | Cons Nat MyList
"#;
    assert!(analyze_source(ok).is_ok());

    let bad = r#"
module PosBad where
data Bad = MkBad (Bad -> Nat)
"#;
    let diags = analyze_source(bad).expect_err("expected non-strictly-positive error");
    assert!(diags.iter().any(|d| d.code == "E_POS"));
}

#[test]
fn deterministic_lowering_to_typed_ir_and_drv_aterm_roundtrip() {
    let src = r#"
module Config where
appDrv = {
  name = "/nix/store/aaaa-hello.drv",
  builder = "/nix/store/bbbb-sh",
  target = "x86_64-elysia",
  license = "MIT OR Apache-2.0",
  args = ["-c", "echo hi"],
  out = "/nix/store/cccc-hello",
  env = { Z = "last", A = "first" }
}
"#;
    let checked = analyze_source(src).expect("config should check");
    let drvs = lower_checked_to_drvs(&checked, PolicyConstraint::default()).expect("lower");
    let drv = drvs.get("/nix/store/aaaa-hello.drv").expect("app drv");
    assert_eq!(drv.platform, "x86_64-elysia");
    assert_eq!(drv.env[0].key, "A");
    assert_eq!(drv.env[1].key, "Z");
    let aterm = to_aterm(drv);
    let parsed = parse_drv(&aterm).expect("aterm roundtrip");
    assert_eq!(&parsed, drv);

    // M28.6 PCI denylist fails closed.
    let denied = r#"
module Denied where
badDrv = {
  name = "/nix/store/aaaa-bad.drv",
  builder = "/nix/store/bbbb-sh",
  pci = ["144d:a80a"]
}
"#;
    let checked_bad = analyze_source(denied).expect("syntax/types OK");
    let err = lower_checked_to_drvs(&checked_bad, PolicyConstraint::default())
        .expect_err("PCI denylist must reject");
    assert!(matches!(
        err,
        elynix_dep::DepLowerError::Ir(LoweringError::DeniedPciDevice(0x144d, 0xa80a))
    ));
}

#[test]
fn incremental_lsp_cache_hover_definition_completion_and_framing() {
    let mut ws = IncrementalWorkspace::new();
    let uri = "file:///config.edep";
    let doc =
        "cfg = { name = \"/nix/store/a.drv\", builder = \"/nix/store/sh\" }\nout = cfg.name\n";

    // Initialize via JSON-RPC.
    let init = ws.handle_message(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#);
    assert_eq!(init.len(), 1);
    assert!(init[0].contains("hoverProvider"));
    assert!(init[0].contains("definitionProvider"));
    assert!(init[0].contains("completionProvider"));

    // First upsert computes (cache miss).
    let hit1 = ws.upsert_document(uri, doc).expect("open");
    assert!(!hit1);
    assert_eq!(ws.epoch.snapshot(), (1, 0, false));

    // Identical content hits the incremental fingerprint cache.
    let hit2 = ws.upsert_document(uri, doc).expect("re-open");
    assert!(hit2);
    assert_eq!(ws.epoch.snapshot(), (1, 1, false));

    // Hover returns inferred dependent type and QTT multiplicity.
    let hover = ws.hover(uri, 1, 6).expect("hover cfg");
    assert!(hover.contents.contains("cfg :"));
    assert!(hover.contents.contains("qtt:"));

    // Go-to-definition jumps from `cfg` on line 1 to line 0.
    let def = ws.definition(uri, 1, 6).expect("definition cfg");
    assert_eq!(def.span.line, 0);
    assert_eq!(def.span.col, 0);

    // Row-field completion after `cfg.`.
    let comps = ws.completion(uri, 1, 10);
    let labels: Vec<&str> = comps.iter().map(|c| c.label.as_str()).collect();
    assert!(labels.contains(&"name"));
    assert!(labels.contains(&"builder"));

    // Framing round-trip for stdio Zed transport.
    let msg = r#"{"jsonrpc":"2.0","id":2,"method":"shutdown","params":null}"#;
    let framed = format_lsp_frame(msg);
    let mut cur = Cursor::new(framed.into_bytes());
    let decoded = read_lsp_frame(&mut cur).expect("read").expect("some");
    assert_eq!(decoded, msg);
    let out = ws.handle_message(&decoded);
    assert_eq!(out, vec![r#"{"jsonrpc":"2.0","id":2,"result":null}"#]);

    // Check epoch pack/unpack sanity.
    let raw = pack_dep_epoch(42, 7, true);
    assert_eq!(unpack_dep_epoch(raw), (42, 7, true));
}
