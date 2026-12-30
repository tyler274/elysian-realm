//! Integration tests for `elysian-journald`.

use elysian_journald::{JournalError, JournalRing, MAX_ENTRY_FIELDS, Priority};

#[test]
fn append_sanitizes_filters_and_assigns_monotonic_seq() {
    let mut ring = JournalRing::new(16, 4_096, 4).unwrap();
    let s1 = ring
        .append(
            100,
            Priority::Info,
            "sshd.service",
            "ready\x07\nnow",
            &[("CODE_LINE", "42")],
        )
        .unwrap();
    let s2 = ring
        .append(200, Priority::Error, "kernel", "boom", &[])
        .unwrap();
    assert_eq!((s1, s2), (1, 2));
    assert_eq!(ring.query(Priority::Warning, None).len(), 1);
    let sshd = ring.query(Priority::Debug, Some("sshd.service"));
    assert_eq!(sshd.len(), 1);
    assert_eq!(sshd[0].message, "readynow");
}

#[test]
fn rotation_and_retention_caps_hold() {
    let mut ring = JournalRing::new(2, 128, 2).unwrap();
    for i in 0..10 {
        ring.append(i, Priority::Info, "u", "0123456789abcdef", &[])
            .unwrap();
        assert!(ring.active_len() <= 2);
        assert!(ring.rotated_segments() <= 2);
        assert!(ring.total_bytes() <= 128);
    }
}

#[test]
fn rejects_bad_field_keys_and_excess_fields() {
    let mut ring = JournalRing::new(8, 1_024, 2).unwrap();
    assert_eq!(
        ring.append(0, Priority::Info, "u", "m", &[("lower", "v")]),
        Err(JournalError::InvalidFieldKey)
    );
    let many: Vec<(&str, &str)> = (0..=MAX_ENTRY_FIELDS).map(|_| ("KEY", "V")).collect();
    assert_eq!(
        ring.append(0, Priority::Info, "u", "m", &many),
        Err(JournalError::TooManyFields)
    );
}
