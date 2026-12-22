//! Offline LiveUSB AI assistant: pure-Rust MCP option indexer, fail-closed
//! serial/WWN installer FSM (`DAB-526`), and WCAG AAA / speech / BRLTTY hooks.

pub mod accessibility;
pub mod install_fsm;
pub mod mcp_offline;

#[cfg(kani)]
mod kani_proofs;

pub use accessibility::{
    AccessibilityConfig, AccessibilityEvent, ContrastTheme, Rgb, ThemePalette,
    approx_luminance_x10000, contrast_ratio_x100, format_brltty_line, format_speech_cue,
    meets_wcag_aaa,
};
pub use install_fsm::{
    DiskIdentity, InstallFsm, InstallFsmError, InstallerPhase, MIN_INSTALL_DISK_BYTES,
    PinnedInstallPlan, compute_plan_hash,
};
pub use mcp_offline::{
    MCP_PROTOCOL_VERSION, MCP_SERVER_NAME, OptionEntry, OptionIndex, handle_mcp_request,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_offline_initialize_list_and_query_without_network() {
        let idx = OptionIndex::builtin_elysian();
        assert!(idx.len() >= 10);

        let init = handle_mcp_request(&idx, r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#);
        let init_s = init.to_compact_string();
        assert!(init_s.contains(MCP_SERVER_NAME));
        assert!(init_s.contains(MCP_PROTOCOL_VERSION));

        let tools = handle_mcp_request(&idx, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
        assert!(tools.to_compact_string().contains("search_options"));

        let search_primary = handle_mcp_request(
            &idx,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_options","arguments":{"query":"usePhiLia093"}}}"#,
        );
        assert!(
            search_primary
                .to_compact_string()
                .contains("elysian.boot.usePhiLia093")
        );
        assert!(search_primary.to_compact_string().contains("false"));

        let search = handle_mcp_request(
            &idx,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"search_options","arguments":{"query":"useSprout"}}}"#,
        );
        assert!(search.to_compact_string().contains("cyrene.boot.useSprout"));
        assert!(search.to_compact_string().contains("false"));

        let missing = handle_mcp_request(
            &idx,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_option","arguments":{"name":"does.not.exist"}}}"#,
        );
        assert!(missing.to_compact_string().contains("-32004"));

        let bad_json = handle_mcp_request(&idx, "{not-json");
        assert!(bad_json.to_compact_string().contains("-32700"));
    }

    #[test]
    fn install_fsm_enforces_exact_serial_wwn_and_encryption() {
        let bad_disk = DiskIdentity {
            dev_path: "/dev/nvme0n1".into(),
            serial: "UNKNOWN".into(),
            wwn: "eui.0011223344556677".into(),
            size_bytes: 64 * 1024 * 1024 * 1024,
        };
        let mut fsm = InstallFsm::new();
        assert_eq!(
            fsm.plan(bad_disk, "rpool", true),
            Err(InstallFsmError::MissingSerial)
        );

        let disk = DiskIdentity {
            dev_path: "/dev/nvme0n1".into(),
            serial: "S79VNX0T123456A".into(),
            wwn: "eui.002538b911b2c3d4".into(),
            size_bytes: 1_000_000_000_000,
        };
        assert_eq!(
            fsm.plan(disk.clone(), "rpool", false),
            Err(InstallFsmError::EncryptionRequired)
        );
        let hash = fsm.plan(disk.clone(), "rpool", true).unwrap();
        assert_eq!(
            fsm.confirm("WRONG", &disk.wwn, hash),
            Err(InstallFsmError::SerialMismatch)
        );
        assert_eq!(
            fsm.confirm(&disk.serial, "WRONG", hash),
            Err(InstallFsmError::WwnMismatch)
        );
        assert_eq!(
            fsm.confirm(&disk.serial, &disk.wwn, hash ^ 1),
            Err(InstallFsmError::PlanHashMismatch)
        );
        fsm.confirm(&disk.serial, &disk.wwn, hash).unwrap();
        assert_eq!(fsm.phase, InstallerPhase::Confirmed);

        let mut swapped = disk.clone();
        swapped.serial = "DIFFERENT_DRIVE".into();
        assert_eq!(
            fsm.begin_execute(&swapped),
            Err(InstallFsmError::SerialMismatch)
        );
        fsm.begin_execute(&disk).unwrap();
        assert_eq!(fsm.phase, InstallerPhase::Executing);
        fsm.mark_complete().unwrap();
        assert_eq!(fsm.phase, InstallerPhase::Complete);
    }

    #[test]
    fn wcag_aaa_contrast_speech_and_brltty_formatting() {
        let dark = ContrastTheme::HighContrastDark.palette();
        let light = ContrastTheme::HighContrastLight.palette();
        assert!(meets_wcag_aaa(dark.fg, dark.bg));
        assert!(meets_wcag_aaa(dark.accent, dark.bg));
        assert!(meets_wcag_aaa(light.fg, light.bg));
        assert!(meets_wcag_aaa(light.accent, light.bg));

        let ev = AccessibilityEvent {
            step: 3,
            heading: "Confirm\nDisk".into(),
            summary: "Type exact serial and WWN for rpool".into(),
            is_alert: true,
        };
        let speech = format_speech_cue(&ev);
        assert!(speech.starts_with("Alert. Step 4:"));
        assert!(!speech.chars().any(char::is_control));

        let brltty = format_brltty_line(&ev, 40);
        assert!(brltty.starts_with("! S4 "));
        assert!(brltty.chars().count() <= 40);
        assert!(!brltty.chars().any(char::is_control));
    }
}
