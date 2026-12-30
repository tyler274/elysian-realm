//! Host and Miri integration tests for `elysian-pw-cli`.

use elysian_pw_cli::{
    AtomicCliLatch, CliError, NodeRow, collect_safe_args, dispatch_cli, is_safe_cli_arg,
};

fn sample_nodes() -> Vec<NodeRow> {
    vec![
        NodeRow {
            id: 10,
            name: String::from("alsa_output.main"),
            rate_hz: 48_000,
            quantum: 256,
            running: true,
        },
        NodeRow {
            id: 11,
            name: String::from("app\"quoted"),
            rate_hz: 48_000,
            quantum: 256,
            running: false,
        },
    ]
}

#[test]
fn all_six_pw_cli_subcommands_and_escaping() {
    let nodes = sample_nodes();
    let top = dispatch_cli("pw-top", &[], &nodes).expect("top");
    assert!(top.contains("alsa_output.main"));
    let dump = dispatch_cli("pw-dump", &[], &nodes).expect("dump");
    assert!(dump.contains("app\\\"quoted"));
    assert!(dispatch_cli("pw-cli", &["list-objects"], &nodes).is_ok());
    assert_eq!(
        dispatch_cli("pw-link", &["src:out", "dst:in"], &nodes).expect("link"),
        "pw-link src:out -> dst:in"
    );
    assert_eq!(
        dispatch_cli("pw-link", &["only_one"], &nodes),
        Err(CliError::InvalidArg)
    );
    assert!(dispatch_cli("pw-cat", &["--playback"], &nodes).is_ok());
    assert!(dispatch_cli("pw-metadata", &["clock.force-quantum"], &nodes).is_ok());
    assert_eq!(
        dispatch_cli("pw-unknown", &[], &nodes),
        Err(CliError::UnknownCommand)
    );
}

#[test]
fn cli_rejects_traversal_metacharacters_and_latch_is_absorbing() {
    assert!(!is_safe_cli_arg("../escape"));
    assert!(!is_safe_cli_arg("a;rm"));
    assert!(!is_safe_cli_arg("bad\x00arg"));
    assert!(is_safe_cli_arg("alsa_output.main:playback_FL"));
    assert!(collect_safe_args(&["ok", "node:1"]).is_ok());

    let latch = AtomicCliLatch::new();
    latch.latch_fault();
    let ep = latch.bump_epoch();
    assert!(latch.snapshot().0);
    assert!(ep >= 2);
}
