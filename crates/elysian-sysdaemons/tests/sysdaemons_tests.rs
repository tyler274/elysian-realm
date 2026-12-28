//! Integration tests for `elysian-sysdaemons`.

use elysian_sysdaemons::{
    ChassisKind, DnsCache, HostnameState, SYS_ID_MIN, SysDaemonError, SysusersAllocator,
    TimedateState, TmpfileKind, is_safe_abs_path, is_valid_timezone, matches_domain_suffix,
    parse_tmpfiles,
};

#[test]
fn tmpfiles_parses_and_rejects_traversal() {
    let rules = parse_tmpfiles(
        "# comment\nd /run/elysian 0750 root root -\nL /run/link - - - - /run/target\n",
    )
    .unwrap();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].kind, TmpfileKind::Dir);
    assert_eq!(rules[1].kind, TmpfileKind::Symlink);

    assert_eq!(
        parse_tmpfiles("d /run/../etc 0755 root root -"),
        Err(SysDaemonError::UnsafePath)
    );
    assert_eq!(
        parse_tmpfiles("L /run/link - - - - /etc/../shadow"),
        Err(SysDaemonError::UnsafePath)
    );
    assert!(!is_safe_abs_path("relative/path"));
}

#[test]
fn sysusers_allocates_deterministically() {
    let mut alloc = SysusersAllocator::new();
    let u1 = alloc.ensure_user("journald").unwrap();
    let u2 = alloc.ensure_user("logind").unwrap();
    assert_eq!(u1, SYS_ID_MIN);
    assert_eq!(u2, SYS_ID_MIN + 1);
    assert_eq!(alloc.ensure_user("journald").unwrap(), u1);
    alloc.add_member("journald", "adm").unwrap();
    assert_eq!(alloc.uid("journald"), Some(u1));
    assert!(alloc.ensure_user("BadUser").is_err());
}

#[test]
fn hostnamed_timedated_and_resolved_checks() {
    let h = HostnameState::new("elysian-subhost-l1", "Elysian L1", ChassisKind::Vm).unwrap();
    assert_eq!(h.static_name, "elysian-subhost-l1");
    assert!(HostnameState::new("-bad", "Bad", ChassisKind::Desktop).is_err());

    let t = TimedateState::new("America/Denver", true, false).unwrap();
    assert_eq!(t.timezone, "America/Denver");
    assert!(!is_valid_timezone("../UTC"));
    assert!(!is_valid_timezone("/UTC"));

    assert!(matches_domain_suffix("api.elyos.local", "elyos.local"));
    assert!(!matches_domain_suffix("evil-elyos.local", "elyos.local"));

    let mut cache = DnsCache::new();
    cache
        .insert("api.elyos.local", "10.0.0.1", 100, 500)
        .unwrap();
    assert_eq!(cache.get("API.elyos.local", 599), Some("10.0.0.1"));
    assert_eq!(cache.get("api.elyos.local", 600), None);
    cache.evict_expired(600);
    assert!(cache.is_empty());
}
