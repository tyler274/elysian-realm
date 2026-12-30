//! Integration tests for `elynix-drv`.

use std::collections::BTreeMap;

use elynix_drv::{DrvError, parse_drv, to_aterm, validate_dag};

#[test]
fn drv_roundtrip_escapes_fod_and_structured_attrs() {
    let raw = concat!(
        r#"Derive([("out","/nix/store/00000000000000000000000000000000-src","sha256","deadbeef")],"#,
        r#"[],"#,
        r#"["/nix/store/11111111111111111111111111111111-in"],"#,
        r#""x86_64-linux","/bin/sh",["-c","echo \"a\nb\\c\""],"#,
        r#"[("__structuredAttrs","1"),("name","src")])"#
    );
    let drv = parse_drv(raw).unwrap();
    assert_eq!(to_aterm(&drv), raw);
    assert!(drv.is_fixed_output());
    assert!(drv.is_structured_attrs());
}

#[test]
fn drv_dag_validation_positive_and_negative() {
    let leaf = parse_drv(
        r#"Derive([("out","/nix/store/00000000000000000000000000000000-leaf","","")],[],[],"x86_64-linux","/bin/sh",[],[("name","leaf")])"#,
    )
    .unwrap();
    let root = parse_drv(
        r#"Derive([("out","/nix/store/11111111111111111111111111111111-root","","")],[("leaf.drv",["out"])],[],"x86_64-linux","/bin/sh",[],[("name","root")])"#,
    )
    .unwrap();

    let mut ok_dag = BTreeMap::new();
    ok_dag.insert("leaf.drv".to_owned(), leaf);
    ok_dag.insert("root.drv".to_owned(), root.clone());
    assert_eq!(validate_dag(&ok_dag), Ok(()));

    let mut missing = BTreeMap::new();
    missing.insert("root.drv".to_owned(), root);
    assert!(matches!(
        validate_dag(&missing),
        Err(DrvError::MissingInputDrv(_))
    ));

    let cyclic = parse_drv(
        r#"Derive([("out","/nix/store/22222222222222222222222222222222-c","","")],[("c.drv",["out"])],[],"x86_64-linux","/bin/sh",[],[])"#,
    )
    .unwrap();
    let mut cyc = BTreeMap::new();
    cyc.insert("c.drv".to_owned(), cyclic);
    assert!(matches!(
        validate_dag(&cyc),
        Err(DrvError::CycleDetected(_))
    ));
}
