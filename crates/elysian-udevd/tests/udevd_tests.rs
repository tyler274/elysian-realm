//! Integration tests for `elysian-udevd`.

use std::collections::BTreeMap;

use elysian_udevd::{
    AtomicUdevLatch, ColdplugEnumerator, DeviceNodeSpec, DevnodePlan, HwdbStore,
    MAX_SUBSCRIBER_QUEUE, MonitorFilter, RuleSet, SysfsDevice, UdevError, UdevMonitorHub, Uevent,
    UeventAction, escape_disk_token, glob_match_bounded, major, makedev, minor,
    validate_devnode_path, validate_syspath,
};

#[test]
fn uevent_kernel_and_monitor_round_trip() {
    let mut ev = Uevent::new(UeventAction::Add, "/devices/pci0000:00/nvme0", "block", 42).unwrap();
    ev.set_property("DEVTYPE", "disk").unwrap();
    ev.set_property("ID_FS_LABEL", "elysia-root").unwrap();
    ev.add_tag("systemd").unwrap();

    let raw = ev.encode_kernel().unwrap();
    let decoded = Uevent::decode_kernel(&raw).unwrap();
    assert_eq!(decoded.action, UeventAction::Add);
    assert_eq!(decoded.devpath, ev.devpath);
    assert_eq!(decoded.seqnum, 42);
    assert_eq!(decoded.subsystem, "block");
    assert_eq!(decoded.devtype.as_deref(), Some("disk"));
    assert_eq!(decoded.tags, vec!["systemd".to_string()]);

    let mon = ev.encode_monitor().unwrap();
    let (hdr, dec_mon) = Uevent::decode_monitor(&mon).unwrap();
    assert_eq!(hdr.magic, 0xfeed_cafe);
    assert_eq!(dec_mon, decoded);

    // Tampered subsystem hash fails closed.
    let mut bad = mon.clone();
    bad[24] ^= 0xff;
    assert!(matches!(
        Uevent::decode_monitor(&bad),
        Err(UdevError::MalformedFrame(_))
    ));
}

#[test]
fn path_confinement_and_coldplug_ordering() {
    assert!(validate_syspath("/sys/devices/pci0000:00").is_ok());
    assert!(validate_syspath("/sys").is_ok());
    assert!(validate_syspath("/sys/../etc/passwd").is_err());
    assert!(validate_syspath("/etc/passwd").is_err());
    assert!(validate_syspath("/sys/foo//bar").is_err());
    assert!(validate_devnode_path("disk/by-label/root").is_ok());
    assert!(validate_devnode_path("/dev/sda").is_err());
    assert!(validate_devnode_path("../sda").is_err());
    assert!(validate_devnode_path("a\\b").is_err());

    let mut cp = ColdplugEnumerator::new();
    let mut child = SysfsDevice::new("/devices/pci0000:00/0000:00:01.0/nvme0n1", "block").unwrap();
    child.devtype = Some("disk".to_string());
    let parent = SysfsDevice::new("/devices/pci0000:00", "pci").unwrap();
    cp.insert(child).unwrap();
    cp.insert(parent).unwrap();

    let events = cp.synthesize_coldplug(100).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].devpath, "/devices/pci0000:00");
    assert_eq!(events[0].seqnum, 100);
    assert_eq!(
        events[1].devpath,
        "/devices/pci0000:00/0000:00:01.0/nvme0n1"
    );
    assert_eq!(events[1].seqnum, 101);
}

#[test]
fn rules_parse_eval_and_disallowed_directives() {
    assert!(matches!(
        RuleSet::parse(r#"SUBSYSTEM=="block", RUN+="/bin/sh -c id""#),
        Err(UdevError::DisallowedDirective(_))
    ));
    assert!(matches!(
        RuleSet::parse(r#"PROGRAM="/usr/bin/env""#),
        Err(UdevError::DisallowedDirective(_))
    ));
    assert!(matches!(
        RuleSet::parse(r#"IMPORT{program}="/bin/true""#),
        Err(UdevError::DisallowedDirective(_))
    ));
    assert!(matches!(
        RuleSet::parse(r#"MODE="4755""#),
        Err(UdevError::InvalidMode(_))
    ));

    let rules = RuleSet::parse(
        r#"
        # Block device defaults
        ACTION=="add", SUBSYSTEM=="block", KERNEL=="nvme*", MODE:="0660", GROUP="disk", TAG+="systemd", SYMLINK+="disk/by-label/root", ENV{ID_BUS}="nvme"
        SUBSYSTEM=="block", MODE="0644"
        "#,
    )
    .unwrap();

    let mut dev = SysfsDevice::new("/devices/pci0000:00/nvme0n1", "block").unwrap();
    dev.devtype = Some("disk".to_string());
    let ev = dev.to_add_uevent(1).unwrap();
    let out = rules.evaluate(&dev, &ev).unwrap();
    // MODE was locked by `:=` so the second rule did not overwrite it.
    assert_eq!(out.mode, Some(0o660));
    assert_eq!(out.group.as_deref(), Some("disk"));
    assert_eq!(out.tags, vec!["systemd".to_string()]);
    assert_eq!(out.symlinks, vec!["disk/by-label/root".to_string()]);
    assert_eq!(out.env.get("ID_BUS").map(String::as_str), Some("nvme"));
    assert!(glob_match_bounded("nvme*n?", "nvme0n1", 64).unwrap());
    assert!(!glob_match_bounded("nvme*n?", "sda1", 64).unwrap());
}

#[test]
fn devnode_plan_escaping_conflicts_and_cycles() {
    assert_eq!(escape_disk_token("my/label 1").unwrap(), "my%2flabel%201");
    assert!(escape_disk_token("..").is_err());

    let devt = makedev(259, 3);
    assert_eq!(major(devt), 259);
    assert_eq!(minor(devt), 3);

    let mut plan = DevnodePlan::new();
    plan.add_node(DeviceNodeSpec {
        rel_path: "nvme0n1p1".to_string(),
        devnum: devt,
        is_block: true,
        mode: 0o660,
        owner: Some("root".to_string()),
        group: Some("disk".to_string()),
    })
    .unwrap();
    let by_label = plan.add_disk_by_label("elysia/root", "nvme0n1p1").unwrap();
    assert_eq!(by_label, "disk/by-label/elysia%2froot");
    let by_uuid = plan.add_disk_by_uuid("1234-5678", "nvme0n1p1").unwrap();
    assert_eq!(by_uuid, "disk/by-uuid/1234-5678");

    // Node/symlink collision and cycles fail closed.
    assert!(matches!(
        plan.add_symlink("nvme0n1p1", "other"),
        Err(UdevError::Conflict(_))
    ));
    plan.add_symlink("a", "b").unwrap();
    assert!(matches!(
        plan.add_symlink("b", "a"),
        Err(UdevError::SymlinkCycle)
    ));
    assert!(matches!(
        plan.add_symlink("self", "self"),
        Err(UdevError::SymlinkCycle)
    ));
    // Chain exceeding MAX_SYMLINK_DEPTH fails closed with SymlinkCycle.
    for i in 0..elysian_udevd::MAX_SYMLINK_DEPTH {
        plan.add_symlink(format!("chain{i}"), format!("chain{}", i + 1))
            .unwrap();
    }
    assert!(matches!(
        plan.add_symlink("chain_head", "chain0"),
        Err(UdevError::SymlinkCycle)
    ));
}

#[test]
fn monitor_fanout_filtering_backpressure_and_hwdb() {
    let mut hub = UdevMonitorHub::new();
    let sub_block = hub
        .subscribe(MonitorFilter {
            subsystem_devtype: vec![("block".to_string(), Some("disk".to_string()))],
            tags: vec!["systemd".to_string()],
        })
        .unwrap();
    let sub_net = hub
        .subscribe(MonitorFilter {
            subsystem_devtype: vec![("net".to_string(), None)],
            tags: Vec::new(),
        })
        .unwrap();

    let mut ev = Uevent::new(UeventAction::Add, "/devices/nvme0n1", "block", 1).unwrap();
    ev.set_property("DEVTYPE", "disk").unwrap();
    ev.add_tag("systemd").unwrap();

    for _ in 0..(MAX_SUBSCRIBER_QUEUE + 5) {
        let _ = hub.publish(&ev);
    }
    assert_eq!(hub.dropped_events(sub_block).unwrap(), 5);
    assert_eq!(hub.dropped_events(sub_net).unwrap(), 0);
    assert!(hub.recv(sub_net).unwrap().is_none());
    assert!(hub.recv(sub_block).unwrap().is_some());

    let mut hwdb = HwdbStore::new();
    let mut props = BTreeMap::new();
    props.insert("ID_VENDOR_FROM_DATABASE".to_string(), "Example".to_string());
    hwdb.insert("pci:v000010DE*", props).unwrap();
    let hit = hwdb.lookup("pci:v000010DEd00002684").unwrap();
    assert_eq!(
        hit.get("ID_VENDOR_FROM_DATABASE").map(String::as_str),
        Some("Example")
    );

    let latch = AtomicUdevLatch::new();
    assert_eq!(latch.start().unwrap(), 1);
    assert_eq!(latch.advance_seq().unwrap(), 2);
    assert_eq!(latch.fault(), 2);
    assert!(latch.is_faulted());
    assert!(latch.start().is_err());
}
