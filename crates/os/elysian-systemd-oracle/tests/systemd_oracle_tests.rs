//! Integration tests for `elysian-systemd-oracle`.

use elysian_systemd_oracle::{
    AtomicOracleLatch, CliOracleCase, ErrnoExpectation, OracleError, StructAbiExpectation,
    compare_cli_outputs, compare_errno, compare_struct_layout, diff_symbols, parse_readelf_dynsyms,
    parse_version_script,
};

#[test]
fn version_script_and_readelf_differential_report() {
    let map_text = r#"
/* comment */
LIBSYSTEMD_209 {
    global:
        sd_notify;
        sd_pid_notify;
        sd_journal_print_str;
    local:
        *;
};
LIBSYSTEMD_236 {
    global:
        sd_notify_barrier;
} LIBSYSTEMD_209;
"#;
    let ours = parse_version_script(map_text).unwrap();
    assert_eq!(ours.len(), 4);

    let readelf_text = r#"
     1: 0000000000001000    32 FUNC    GLOBAL DEFAULT   14 sd_notify@@LIBSYSTEMD_209
     2: 0000000000001020    32 FUNC    GLOBAL DEFAULT   14 sd_pid_notify@@LIBSYSTEMD_214
     3: 0000000000001040    32 FUNC    GLOBAL DEFAULT   14 sd_notify_barrier@@LIBSYSTEMD_246
     4: 0000000000001060    32 FUNC    GLOBAL DEFAULT   14 sd_booted@@LIBSYSTEMD_209
     5: 0000000000000000     0 OBJECT  GLOBAL DEFAULT  ABS LIBSYSTEMD_209
     6: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND strlen@GLIBC_2.2.5
"#;
    let stock = parse_readelf_dynsyms(readelf_text).unwrap();
    assert_eq!(stock.len(), 4);

    let report = diff_symbols(&stock, &ours);
    assert_eq!(report.stock_count, 4);
    assert_eq!(report.ours_count, 4);
    assert_eq!(report.ver_exact, vec!["sd_notify"]);
    assert_eq!(report.missing, vec!["sd_booted"]);
    assert_eq!(report.extra, vec!["sd_journal_print_str"]);
    assert_eq!(report.ver_mismatches.len(), 2);
    assert_eq!(report.ver_mismatches[0].symbol, "sd_notify_barrier");
    assert_eq!(report.ver_mismatches[0].ours, "LIBSYSTEMD_236");
    assert_eq!(report.ver_mismatches[0].stock, "LIBSYSTEMD_246");
    assert_eq!(report.ver_mismatches[1].symbol, "sd_pid_notify");
    assert_eq!(report.ver_mismatches[1].ours, "LIBSYSTEMD_209");
    assert_eq!(report.ver_mismatches[1].stock, "LIBSYSTEMD_214");
}

#[test]
fn real_repo_version_scripts_parse_cleanly() {
    let sd_map = include_str!("../../elysian-libsystemd-abi/libsystemd.map");
    let udev_ver = include_str!("../../elysian-libudev-abi/abi/libudev.ver");
    assert_eq!(parse_version_script(sd_map).unwrap().len(), 110);
    let parsed_udev = parse_version_script(udev_ver).unwrap();
    assert_eq!(parsed_udev.len(), 92);
    assert_eq!(
        parsed_udev
            .get("udev_device_new_from_device_id")
            .map(String::as_str),
        Some("LIBUDEV_189")
    );
    assert_eq!(
        parsed_udev
            .get("udev_device_set_sysattr_value")
            .map(String::as_str),
        Some("LIBUDEV_199")
    );
    assert_eq!(
        parsed_udev
            .get("udev_device_get_current_tags_list_entry")
            .map(String::as_str),
        Some("LIBUDEV_247")
    );
}

#[test]
fn struct_layout_errno_cli_and_latch_contracts() {
    let ok_layout = StructAbiExpectation {
        name: "sd_journal",
        expected_size: 16,
        expected_align: 8,
    };
    assert_eq!(compare_struct_layout(ok_layout, 16, 8), Ok(()));
    assert!(matches!(
        compare_struct_layout(ok_layout, 24, 8),
        Err(OracleError::StructAbiMismatch { .. })
    ));

    let err_exp = ErrnoExpectation {
        symbol: "sd_notify",
        expected: -22,
    };
    assert_eq!(compare_errno(err_exp, -22), Ok(()));
    assert!(matches!(
        compare_errno(err_exp, -1),
        Err(OracleError::ErrnoMismatch { .. })
    ));

    let cli_case = CliOracleCase {
        tool: "systemctl",
        expected_rc: 0,
        required_substring: "ActiveState=active",
    };
    assert!(compare_cli_outputs(&cli_case, 0, "Id=sshd.service\nActiveState=active\n").passed);
    assert!(!compare_cli_outputs(&cli_case, 3, "Id=sshd.service\nActiveState=inactive\n").passed);

    let latch = AtomicOracleLatch::new(2, 1);
    assert!(!latch.is_faulted());
    assert_eq!(latch.record_checked(), (2, 2, false));
    assert_eq!(latch.latch_fault(), (2, 2, true));
    assert_eq!(latch.record_checked(), (2, 3, true));
    assert!(latch.is_faulted());
}
