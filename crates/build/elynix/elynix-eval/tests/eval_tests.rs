//! Integration tests for `elynix-eval` bytecode compiler, lazy VM, contexts, and builtins.

use elynix_eval::{
    ContextKind, ContextMask, EvalConfig, EvalErrorKind, NixString, StringContext, Value, Vm,
    eval_to_json, eval_to_json_with_config,
};

#[test]
fn lazy_evaluation_skips_unused_throwing_branches_and_elements() {
    assert_eq!(
        eval_to_json("if true then 42 else throw \"boom\"").unwrap(),
        "42"
    );
    assert_eq!(
        eval_to_json("let xs = [ 7 (throw \"never\") ]; in builtins.head xs").unwrap(),
        "7"
    );
    assert_eq!(
        eval_to_json("let a = { ok = 1; bad = throw \"nope\"; }; in a.ok").unwrap(),
        "1"
    );
    assert_eq!(eval_to_json("false && (throw \"short\")").unwrap(), "false");
    assert_eq!(eval_to_json("true || (throw \"short\")").unwrap(), "true");
    assert_eq!(eval_to_json("false -> (throw \"short\")").unwrap(), "true");
}

#[test]
fn detects_infinite_recursion_via_blackholing() {
    let err = eval_to_json("let x = x; in x").expect_err("self cycle must fail");
    assert_eq!(err.kind, EvalErrorKind::InfiniteRecursion);

    let err2 = eval_to_json("let a = b; b = a; in a").expect_err("mutual cycle must fail");
    assert_eq!(err2.kind, EvalErrorKind::InfiniteRecursion);

    // tryEval must NOT swallow InfiniteRecursion (matches Nix semantics).
    let err3 = eval_to_json("builtins.tryEval (let x = x; in x)")
        .expect_err("tryEval must propagate infinite recursion");
    assert_eq!(err3.kind, EvalErrorKind::InfiniteRecursion);
}

#[test]
fn try_eval_catches_throw_and_assert_but_not_abort() {
    assert_eq!(
        eval_to_json("builtins.tryEval (throw \"oops\")").unwrap(),
        r#"{"success":false,"value":false}"#
    );
    assert_eq!(
        eval_to_json("builtins.tryEval (assert false; 1)").unwrap(),
        r#"{"success":false,"value":false}"#
    );
    assert_eq!(
        eval_to_json("builtins.tryEval (1 + 2)").unwrap(),
        r#"{"success":true,"value":3}"#
    );
    let abort_err =
        eval_to_json("builtins.tryEval (abort \"fatal\")").expect_err("abort is uncatchable");
    assert_eq!(abort_err.kind, EvalErrorKind::Aborted);
}

#[test]
fn propagates_string_contexts_across_concat_and_interpolation() {
    let drv_ctx = StringContext::single(ContextKind::Derivation(
        "/nix/store/00000000000000000000000000000000-foo.drv".to_string(),
    ));
    let out_ctx = StringContext::single(ContextKind::Output {
        drv_path: "/nix/store/11111111111111111111111111111111-bar.drv".to_string(),
        output: "out".to_string(),
    });
    let s1 = NixString::with_context("/nix/store/foo", drv_ctx);
    let s2 = NixString::with_context("/nix/store/bar", out_ctx);
    let joined = s1.concat(&s2);
    assert_eq!(joined.text, "/nix/store/foo/nix/store/bar");
    assert!(joined.context.mask().contains(ContextMask::DERIVATION));
    assert!(joined.context.mask().contains(ContextMask::OUTPUT));

    // Also verify concatStringsSep preserves element context without leaking unused separator context.
    let mut vm = Vm::new(EvalConfig::default());
    let sep_ctx = StringContext::single(ContextKind::Path("/nix/store/sep".to_string()));
    let sep = vm.alloc_value(Value::String(NixString::with_context(",", sep_ctx)));
    let elem = vm.alloc_value(Value::String(s1));
    let single_list = vm.alloc_value(Value::List(vec![elem]));
    let func = vm.alloc_value(Value::Builtin(
        elynix_eval::builtins::BuiltinId::ConcatStringsSep,
    ));
    let p = vm.apply_thunk(func, sep).unwrap();
    let res = vm.apply_thunk(p, single_list).unwrap();
    let Value::String(out) = vm.force(res).unwrap() else {
        panic!("expected string");
    };
    assert!(out.context.mask().contains(ContextMask::DERIVATION));
    assert!(!out.context.mask().contains(ContextMask::PATH));
}

#[test]
fn supports_all_required_builtins_including_merge() {
    assert_eq!(
        eval_to_json("builtins.merge { a = 1; b = 2; } { b = 3; c = 4; }").unwrap(),
        r#"{"a":1,"b":3,"c":4}"#
    );
    assert_eq!(
        eval_to_json("builtins.sort (a: b: a < b) [ 5 1 4 2 3 ]").unwrap(),
        "[1,2,3,4,5]"
    );
    assert_eq!(
        eval_to_json("builtins.foldl' (a: b: a + b) 0 [ 1 2 3 4 5 ]").unwrap(),
        "15"
    );
    assert_eq!(
        eval_to_json("builtins.fromJSON (builtins.toJSON { k = [ 1 true null \"hi\" ]; })")
            .unwrap(),
        r#"{"k":[1,true,null,"hi"]}"#
    );
    assert_eq!(
        eval_to_json("builtins.genList (x: x * x) 5").unwrap(),
        "[0,1,4,9,16]"
    );
    assert_eq!(
        eval_to_json("builtins.substring 2 3 \"abcdef\"").unwrap(),
        r#""cde""#
    );
    assert_eq!(
        eval_to_json("builtins.stringLength \"hello\"").unwrap(),
        "5"
    );
}

#[test]
fn enforces_step_limit_and_structured_errors() {
    let cfg = EvalConfig {
        max_steps: 200,
        ..EvalConfig::default()
    };
    let err = eval_to_json_with_config("let loop = n: loop (n + 1); in loop 0", cfg)
        .expect_err("unbounded recursion must trip step or depth limit");
    assert!(matches!(
        err.kind,
        EvalErrorKind::StepLimitExceeded | EvalErrorKind::CallDepthExceeded
    ));

    let missing = eval_to_json("{ a = 1; }.b").expect_err("missing attr");
    assert_eq!(missing.kind, EvalErrorKind::MissingAttr);
    assert!(missing.span.is_some());

    let undef = eval_to_json("nope").expect_err("undefined var");
    assert_eq!(undef.kind, EvalErrorKind::UndefinedVar);
    assert!(undef.span.is_some());
}
