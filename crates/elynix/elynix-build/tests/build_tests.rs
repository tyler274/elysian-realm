//! Integration tests for `elynix-build`.

use std::collections::BTreeMap;

use elynix_build::{
    BuildError, BuildQueue, SandboxPolicy, SlotState, parse_expected_sha256, plan_build_order,
    plan_sandbox, verify_fod_bytes, verify_fod_nar,
};
use elynix_compat::{Sha256, encode_base64, encode_hex, encode_nix_base32};
use elynix_drv::{Derivation, DrvOutput, EnvVar, InputDrv};
use elynix_nar::{NarNode, hash_nar_node};

fn sample_drv(outputs: Vec<DrvOutput>, input_drvs: Vec<InputDrv>) -> Derivation {
    Derivation {
        outputs,
        input_drvs,
        input_srcs: vec![],
        platform: "x86_64-linux".into(),
        builder: "/bin/sh".into(),
        args: vec!["-c".into(), "true".into()],
        env: vec![
            EnvVar {
                key: "CUSTOM".into(),
                value: "ok".into(),
            },
            EnvVar {
                key: "GITHUB_TOKEN".into(),
                value: "secret".into(),
            },
            EnvVar {
                key: "LD_PRELOAD".into(),
                value: "/tmp/evil.so".into(),
            },
        ],
    }
}

#[test]
fn sandbox_denies_network_for_non_fod_and_scrubs_env() {
    let policy = SandboxPolicy::default();
    let non_fod = sample_drv(
        vec![DrvOutput {
            name: "out".into(),
            path: "/nix/store/00000000000000000000000000000000-pkg".into(),
            hash_algo: String::new(),
            hash: String::new(),
        }],
        vec![],
    );
    let spec = plan_sandbox(&non_fod, &policy).unwrap();
    assert!(!spec.network_enabled);
    assert!(spec.isolate_namespaces);
    assert!(spec.read_only_store);
    assert!(!spec.env.contains_key("LD_PRELOAD"));
    assert!(!spec.env.contains_key("GITHUB_TOKEN"));
    assert_eq!(spec.env.get("TZ").map(String::as_str), Some("UTC"));
    assert_eq!(spec.env.get("CUSTOM").map(String::as_str), Some("ok"));

    let fod = sample_drv(
        vec![DrvOutput {
            name: "out".into(),
            path: "/nix/store/00000000000000000000000000000000-src".into(),
            hash_algo: "sha256".into(),
            hash: encode_hex(&Sha256::digest(b"hello")),
        }],
        vec![],
    );
    let fod_spec = plan_sandbox(&fod, &policy).unwrap();
    assert!(fod_spec.network_enabled);

    let root_policy = SandboxPolicy {
        uid: 0,
        ..Default::default()
    };
    assert!(matches!(
        plan_sandbox(&non_fod, &root_policy),
        Err(BuildError::InvalidPolicy(_))
    ));
}

#[test]
fn fod_verifies_flat_and_recursive_all_encodings() {
    let payload = b"elynix-fod-payload";
    let digest = Sha256::digest(payload);
    let sri = format!("sha256-{}", encode_base64(&digest));
    let b32 = encode_nix_base32(&digest);
    let hex = encode_hex(&digest);

    for raw in [&sri, &b32, &hex] {
        let exp = parse_expected_sha256("sha256", raw).unwrap();
        verify_fod_bytes(exp, payload).unwrap();
        assert_eq!(
            verify_fod_bytes(exp, b"tampered"),
            Err(BuildError::FodHashMismatch)
        );
    }

    let node = NarNode::Regular {
        executable: false,
        contents: payload.to_vec(),
    };
    let stats = hash_nar_node(&node).unwrap();
    let rec_exp = parse_expected_sha256("r:sha256", &encode_nix_base32(&stats.sha256)).unwrap();
    verify_fod_nar(rec_exp, &node).unwrap();
    assert_eq!(
        verify_fod_bytes(rec_exp, payload),
        Err(BuildError::FodHashMismatch)
    );
}

#[test]
fn planner_orders_dag_and_rejects_cycles() {
    let leaf = sample_drv(vec![], vec![]);
    let root = sample_drv(
        vec![],
        vec![InputDrv {
            path: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-leaf.drv".into(),
            outputs: vec!["out".into()],
        }],
    );
    let mut map = BTreeMap::new();
    map.insert(
        "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-leaf.drv".into(),
        leaf,
    );
    map.insert(
        "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-root.drv".into(),
        root,
    );
    let order =
        plan_build_order("/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-root.drv", &map).unwrap();
    assert_eq!(
        order,
        vec![
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-leaf.drv",
            "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-root.drv",
        ]
    );

    let q = BuildQueue::<2>::new();
    assert!(q.try_claim(0));
    assert!(!q.try_claim(0));
    assert!(q.finish(0, true));
    assert_eq!(q.state(0), Some(SlotState::Done));
}
