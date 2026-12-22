//! Integration tests for `elynix-lang` lexer, parser, and flake helpers.

use elynix_lang::flake::{parse_flake_lock, parse_flake_metadata};
use elynix_lang::{
    AttrKey, BinOp, Binding, ExprKind, LangErrorKind, Lit, ParamPattern, StringPart, UnaryOp,
    parse_expr, parse_expr_with_depth,
};

#[test]
fn parses_literals_paths_uris_and_comments() {
    let expr = parse_expr(
        r#"
        # line comment
        /* block
           comment */
        [ 42 2.5 ./rel ../up /abs/path <nixpkgs> https://example.com/a.tar.gz ]
        "#,
    )
    .expect("parse should succeed");

    let ExprKind::List(items) = expr.kind else {
        panic!("expected list");
    };
    assert_eq!(items.len(), 7);
    assert!(matches!(items[0].kind, ExprKind::Lit(Lit::Int(42))));
    assert!(matches!(items[1].kind, ExprKind::Lit(Lit::Float(f)) if (f - 2.5).abs() < 1e-12));
    assert!(matches!(&items[2].kind, ExprKind::Lit(Lit::Path(p)) if p == "./rel"));
    assert!(matches!(&items[3].kind, ExprKind::Lit(Lit::Path(p)) if p == "../up"));
    assert!(matches!(&items[4].kind, ExprKind::Lit(Lit::Path(p)) if p == "/abs/path"));
    assert!(matches!(&items[5].kind, ExprKind::Lit(Lit::SearchPath(s)) if s == "nixpkgs"));
    assert!(
        matches!(&items[6].kind, ExprKind::Lit(Lit::Uri(u)) if u == "https://example.com/a.tar.gz")
    );
}

#[test]
fn parses_let_with_inherit_rec_dotted_and_dynamic_keys() {
    let expr = parse_expr(
        r#"
        let
          k = "dyn";
          base = { x = 1; y = 2; };
        in
        with base;
        rec {
          inherit x;
          inherit (base) y;
          a.b.c = x + y;
          "${k}" = a.b.c or 0;
        }
        "#,
    )
    .expect("parse should succeed");

    let ExprKind::LetIn { bindings, body } = expr.kind else {
        panic!("expected let..in");
    };
    assert_eq!(bindings.len(), 2);
    let ExprKind::With {
        body: with_body, ..
    } = body.kind
    else {
        panic!("expected with");
    };
    let ExprKind::Attrs(set) = with_body.kind else {
        panic!("expected attrs");
    };
    assert!(set.recursive);
    assert_eq!(set.bindings.len(), 4);
    assert!(matches!(
        set.bindings[0],
        Binding::Inherit { from: None, .. }
    ));
    assert!(matches!(
        set.bindings[1],
        Binding::Inherit { from: Some(_), .. }
    ));
    if let Binding::Attr { path, .. } = &set.bindings[2] {
        assert_eq!(path.len(), 3);
        assert!(matches!(&path[0], AttrKey::Static(s) if s == "a"));
    } else {
        panic!("expected attr binding");
    }
    if let Binding::Attr { path, .. } = &set.bindings[3] {
        assert!(matches!(&path[0], AttrKey::Dynamic(_)));
    } else {
        panic!("expected dynamic attr binding");
    }
}

#[test]
fn parses_lambdas_and_attr_patterns() {
    let e1 = parse_expr("x: y: x + y").expect("simple lambda");
    let ExprKind::Lambda(l1) = e1.kind else {
        panic!("expected lambda");
    };
    assert!(matches!(l1.param, ParamPattern::Ident(ref s) if s == "x"));

    let e2 = parse_expr("{ a, b ? 2, ... }@args: args.a + b").expect("pattern lambda");
    let ExprKind::Lambda(l2) = e2.kind else {
        panic!("expected lambda");
    };
    match l2.param {
        ParamPattern::Attrs {
            bind,
            formals,
            ellipsis,
        } => {
            assert_eq!(bind.as_deref(), Some("args"));
            assert!(ellipsis);
            assert_eq!(formals.len(), 2);
            assert_eq!(formals[0].name, "a");
            assert!(formals[0].default.is_none());
            assert_eq!(formals[1].name, "b");
            assert!(formals[1].default.is_some());
        }
        ParamPattern::Ident(_) => panic!("expected attr pattern"),
    }

    let e3 = parse_expr("args@{ a }: a + args.a").expect("prefix @ lambda");
    let ExprKind::Lambda(l3) = e3.kind else {
        panic!("expected lambda");
    };
    assert!(matches!(l3.param, ParamPattern::Attrs { bind: Some(ref b), .. } if b == "args"));
}

#[test]
fn parses_indented_strings_and_nested_interpolation() {
    let expr = parse_expr(
        "''\n    hello ${\"world ${let n = \"!\"; in n}\"}\n      '''escaped''' ''$var\n  ''",
    )
    .expect("indented string");
    let ExprKind::Str(parts) = expr.kind else {
        panic!("expected string");
    };
    assert_eq!(parts.len(), 3);
    assert!(matches!(&parts[0], StringPart::Text(s) if s == "hello "));
    assert!(matches!(parts[1], StringPart::Interp(_)));
    assert!(matches!(&parts[2], StringPart::Text(s) if s == "\n  ''escaped'' $var\n"));
}

#[test]
fn respects_operator_precedence_and_associativity() {
    // 1 + 2 * 3 == 7 && !false -> ((1 + (2 * 3)) == 7) && (!false)
    let expr = parse_expr("1 + 2 * 3 == 7 && !false").expect("precedence expr");
    let ExprKind::Binary {
        op: BinOp::And,
        lhs,
        rhs,
    } = expr.kind
    else {
        panic!("expected && at root");
    };
    assert!(matches!(
        rhs.kind,
        ExprKind::Unary {
            op: UnaryOp::Not,
            ..
        }
    ));
    let ExprKind::Binary {
        op: BinOp::Eq,
        lhs: eq_l,
        ..
    } = lhs.kind
    else {
        panic!("expected == under &&");
    };
    let ExprKind::Binary {
        op: BinOp::Add,
        rhs: add_r,
        ..
    } = eq_l.kind
    else {
        panic!("expected + under ==");
    };
    assert!(matches!(
        add_r.kind,
        ExprKind::Binary { op: BinOp::Mul, .. }
    ));

    // Non-associative chaining must be rejected.
    let err = parse_expr("1 == 2 == 3").expect_err("chained == should fail");
    assert_eq!(err.kind, LangErrorKind::Parse);
}

#[test]
fn enforces_max_nesting_depth() {
    let deep = format!("{}1{}", "(".repeat(20), ")".repeat(20));
    let err = parse_expr_with_depth(&deep, 10).expect_err("should exceed depth");
    assert_eq!(err.kind, LangErrorKind::MaxDepthExceeded);

    let ok = format!("{}1{}", "(".repeat(4), ")".repeat(4));
    assert!(parse_expr_with_depth(&ok, 10).is_ok());
}

#[test]
fn parses_flake_metadata_and_lock() {
    let flake_src = r#"
    {
      description = "Demo flake";
      inputs = {
        nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
        src = {
          url = "github:example/src";
          flake = false;
        };
      };
      outputs = { self, nixpkgs, src }: { };
    }
    "#;
    let meta = parse_flake_metadata(flake_src).expect("flake metadata");
    assert_eq!(meta.description.as_deref(), Some("Demo flake"));
    assert_eq!(
        meta.inputs["nixpkgs"].url.as_deref(),
        Some("github:NixOS/nixpkgs/nixos-unstable")
    );
    assert_eq!(meta.inputs["src"].flake, Some(false));
    assert_eq!(meta.output_inputs, vec!["self", "nixpkgs", "src"]);

    let lock_src = r#"
    {
      "version": 7,
      "root": "root",
      "nodes": {
        "root": {
          "inputs": {
            "nixpkgs": "nixpkgs"
          }
        },
        "nixpkgs": {
          "locked": {
            "type": "github",
            "owner": "NixOS",
            "repo": "nixpkgs",
            "rev": "deadbeef",
            "narHash": "sha256-AAAA=",
            "lastModified": 1700000000
          }
        }
      }
    }
    "#;
    let lock = parse_flake_lock(lock_src).expect("flake lock");
    assert_eq!(lock.version, 7);
    assert_eq!(lock.root, "root");
    assert_eq!(lock.nodes["root"].inputs["nixpkgs"], "nixpkgs");
    let locked = lock.nodes["nixpkgs"].locked.as_ref().expect("locked ref");
    assert_eq!(locked.owner.as_deref(), Some("NixOS"));
    assert_eq!(locked.rev.as_deref(), Some("deadbeef"));
    assert_eq!(locked.last_modified, Some(1700000000));
}
