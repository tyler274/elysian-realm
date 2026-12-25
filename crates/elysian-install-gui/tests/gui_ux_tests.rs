//! Integration tests for `elysian-install-gui` (`DAB-683`).

use elysian_install_gui::layout::{ControlId, Layout, Viewport};
use elysian_install_gui::render::{
    render_frame_metadata_json, render_ppm_framebuffer, render_svg, render_tui_frame,
};
use elysian_install_gui::state::{
    EncryptionMode, FocusAction, InputEvent, InstallStep, InstallerState, SelectionOutcome,
};
use elysian_install_gui::theme::{Palette, ThemeKind, contrast_ratio_x100};

#[test]
fn palettes_meet_wcag_targets() {
    let elysia = Palette::elysia();
    assert!(
        elysia.meets_contrast(450),
        "Elysia palette must meet WCAG AA >= 4.5:1 across all semantic pairs"
    );
    let aaa = Palette::high_contrast_aaa();
    for (name, fg, bg) in [
        ("fg_primary/bg", aaa.fg_primary, aaa.bg),
        ("fg_primary/surface", aaa.fg_primary, aaa.surface),
        ("fg_primary/sidebar", aaa.fg_primary, aaa.sidebar),
        ("fg_primary/drawer", aaa.fg_primary, aaa.drawer_bg),
        ("fg_muted/surface", aaa.fg_muted, aaa.surface),
        ("header", aaa.header_fg, aaa.header_bg),
        ("accent", aaa.accent_fg, aaa.accent),
        ("ok", aaa.ok_fg, aaa.ok_bg),
        ("locked", aaa.locked_fg, aaa.locked_bg),
    ] {
        let ratio = contrast_ratio_x100(fg, bg);
        assert!(
            ratio >= 700,
            "WCAG AAA pair {name} contrast too low: {ratio}/100 (< 7.00:1)"
        );
    }
    assert!(aaa.meets_contrast(700));
}

#[test]
fn layouts_valid_across_all_steps_viewports_and_drawer_states() {
    for vp in [
        Viewport::WXGA_1X,
        Viewport::FHD_2X,
        Viewport::WQXGA_2X,
        Viewport::WQXGA_3X,
    ] {
        for step in InstallStep::ALL {
            for drawer in [false, true] {
                let layout = Layout::compute(vp, step, drawer);
                assert!(
                    layout.is_valid(),
                    "invalid layout for vp={vp:?} step={step:?} drawer={drawer}"
                );
            }
        }
    }
}

#[test]
fn locked_zpools_cannot_be_selected_by_pointer_or_keyboard() {
    let mut state = InstallerState::default();
    assert_eq!(state.disks[0].existing_zpool.unwrap().name, "agents");
    assert_eq!(
        state.disks[0].existing_zpool.unwrap().features.active_count,
        18
    );
    assert_eq!(state.disks[1].existing_zpool.unwrap().name, "rpool");
    assert_eq!(
        state.disks[1].existing_zpool.unwrap().features.active_count,
        19
    );
    assert!(
        state.disks[1].existing_zpool.unwrap().features.large_dnode,
        "rpool must advertise large_dnode"
    );

    state.handle_event(InputEvent::StepNext, Viewport::WXGA_1X);
    assert_eq!(state.step, InstallStep::DiskSafety);

    let layout = Layout::compute(Viewport::WXGA_1X, InstallStep::DiskSafety, false);
    for slot in [0usize, 1usize] {
        let ctrl = layout
            .active_controls()
            .find(|c| c.id == ControlId::DiskSlot(slot))
            .expect("disk slot control present");
        let cx = ctrl.rect.x + ctrl.rect.w / 2;
        let cy = ctrl.rect.y + ctrl.rect.h / 2;
        state.handle_event(InputEvent::PointerClick { x: cx, y: cy }, Viewport::WXGA_1X);
        assert_eq!(state.selected_disk, None);
        assert_eq!(
            state.try_select_disk(slot),
            SelectionOutcome::RefusedLocked(slot)
        );
    }
    assert!(state.locked_refusal_count >= 4);
    assert!(!state.can_confirm_install());
    assert!(!state.try_confirm_install());
}

#[test]
fn full_keyboard_only_flow_reaches_dry_run_confirmation() {
    let mut state = InstallerState::default();

    // Welcome: toggle contrast & TTS via keyboard.
    state.handle_event(InputEvent::ToggleContrast, Viewport::WXGA_1X);
    assert_eq!(state.theme, ThemeKind::HighContrastAaa);
    state.handle_event(InputEvent::ToggleTts, Viewport::WXGA_1X);
    assert!(state.tts_enabled);

    // Advance to DiskSafety; Next must remain blocked before selecting scratch disk.
    state.handle_event(InputEvent::StepNext, Viewport::WXGA_1X);
    assert_eq!(state.step, InstallStep::DiskSafety);
    state.handle_event(InputEvent::StepNext, Viewport::WXGA_1X);
    assert_eq!(state.step, InstallStep::DiskSafety);

    // Focus through controls to DiskSlot(2) (scratch disk) and activate via keyboard.
    let mut found_scratch = false;
    for _ in 0..8 {
        let layout = Layout::compute(Viewport::WXGA_1X, state.step, false);
        let cur = layout.controls[state.focus_index].unwrap().id;
        if cur == ControlId::DiskSlot(2) {
            state.handle_event(InputEvent::Focus(FocusAction::Activate), Viewport::WXGA_1X);
            found_scratch = true;
            break;
        }
        state.handle_event(InputEvent::Focus(FocusAction::Next), Viewport::WXGA_1X);
    }
    assert!(found_scratch);
    assert_eq!(state.selected_disk, Some(2));

    // Advance to Encryption; mismatched/short passphrase must block progress.
    state.handle_event(InputEvent::StepNext, Viewport::WXGA_1X);
    assert_eq!(state.step, InstallStep::Encryption);
    state.set_passphrase_pair(b"short", b"short");
    state.handle_event(InputEvent::StepNext, Viewport::WXGA_1X);
    assert_eq!(state.step, InstallStep::Encryption);

    state.set_passphrase_pair(b"strong-elysia-pass", b"strong-elysia-pass");
    assert!(state.passphrase_matches);
    state.handle_event(InputEvent::StepNext, Viewport::WXGA_1X);
    assert_eq!(state.step, InstallStep::LayoutPlan);

    // Cycle encryption test (non-passphrase mode allows advancing immediately).
    state.encryption = EncryptionMode::Aes256GcmTpm2Sealed;
    assert!(state.encryption_ready());

    // Advance through Assistant to ConfirmSummary.
    state.handle_event(InputEvent::StepNext, Viewport::WXGA_1X);
    assert_eq!(state.step, InstallStep::Assistant);
    state.handle_event(InputEvent::StepNext, Viewport::WXGA_1X);
    assert_eq!(state.step, InstallStep::ConfirmSummary);

    // Serial mismatch blocks confirmation.
    assert!(!state.acknowledge_selected_serial("WRONG-SERIAL"));
    assert!(!state.try_confirm_install());

    // Exact scratch serial unlocks non-destructive dry-run confirmation.
    assert!(state.acknowledge_selected_serial("ELYSIA-SCRATCH-01"));
    assert!(state.try_confirm_install());
    assert!(state.committed_dry_run);
}

#[test]
fn svg_ppm_tui_and_json_renders_are_deterministic_and_complete() {
    let mut state = InstallerState::default();
    state.step = InstallStep::DiskSafety;
    let svg = render_svg(&state, Viewport::FHD_2X);
    assert!(svg.contains("RED LOCKED"));
    assert!(svg.contains("agents"));
    assert!(svg.contains("rpool"));
    assert!(svg.contains("18 features"));
    assert!(svg.contains("19 features"));
    assert!(svg.contains("data-locked=\"true\""));
    assert!(svg.contains("data-badge=\"RED LOCKED\""));

    let ppm_vp = if cfg!(miri) {
        Viewport::new(64, 40, 1)
    } else {
        Viewport::WXGA_1X
    };
    let expected_header = format!("P6\n{} {}\n255\n", ppm_vp.width, ppm_vp.height);
    let ppm = render_ppm_framebuffer(&state, ppm_vp).to_ppm_bytes();
    assert!(ppm.starts_with(expected_header.as_bytes()));
    assert_eq!(
        ppm.len(),
        expected_header.len() + (ppm_vp.width as usize) * (ppm_vp.height as usize) * 3
    );

    for (cols, rows) in [(80usize, 24usize), (120usize, 40usize)] {
        let tui = render_tui_frame(&state, cols, rows);
        let lines: Vec<&str> = tui.lines().collect();
        assert_eq!(lines.len(), rows);
        for line in lines {
            assert_eq!(line.chars().count(), cols);
        }
        assert!(tui.contains("[RED LOCKED]"));
    }

    let meta = render_frame_metadata_json(&state, Viewport::WQXGA_2X, "a.svg", "a.ppm");
    assert!(meta.contains("\"layout_valid\":true"));
    assert!(meta.contains("\"locked_zpool_count\":2"));
    assert!(meta.contains("\"scale\":2"));
}

#[test]
fn headless_liveusb_state_machine_and_hw_safeguards() {
    use elysian_install_gui::headless::{
        CAPACITY_POISON_32, CAPACITY_POISON_64, DeviceProbe, HeadlessError, HeadlessInstaller,
        LiveUsbStage, MIN_INSTALL_DISK_BYTES, PartitionKind, PartitionSpec, SecureBootConfig,
        VoiceCommand, VoiceDispatchOutcome, VoiceRejectReason, ZfsPoolPlan,
    };

    let good_probe = DeviceProbe {
        capacity_bytes: MIN_INSTALL_DISK_BYTES * 4,
        sector_size: 4096,
        has_existing_zpool: false,
        read_only: false,
    };
    let good_parts = [
        PartitionSpec {
            start_byte: 4096,
            len_byte: 512 * 1024 * 1024,
            kind: PartitionKind::Esp,
        },
        PartitionSpec {
            start_byte: 512 * 1024 * 1024 + 4096,
            len_byte: 32 * 1024 * 1024 * 1024,
            kind: PartitionKind::ZfsRoot,
        },
    ];

    let mut inst = HeadlessInstaller::new();
    // Out-of-order stage call fails closed.
    assert_eq!(
        inst.run_install(true),
        Err(HeadlessError::InvalidStageTransition)
    );

    // Poisoned capacities (0xFFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF) rejected (DAB-1213).
    for cap in [CAPACITY_POISON_32, CAPACITY_POISON_64] {
        let poison = DeviceProbe {
            capacity_bytes: cap,
            ..good_probe
        };
        assert_eq!(
            inst.apply_disk_layout(&poison, &good_parts),
            Err(HeadlessError::PoisonedCapacity)
        );
    }

    // Existing ZPool and read-only target rejected.
    assert_eq!(
        inst.apply_disk_layout(
            &DeviceProbe {
                has_existing_zpool: true,
                ..good_probe
            },
            &good_parts
        ),
        Err(HeadlessError::ProtectedTarget)
    );

    // Overlapping partitions rejected.
    let overlap_parts = [
        PartitionSpec {
            start_byte: 4096,
            len_byte: 8192,
            kind: PartitionKind::Esp,
        },
        PartitionSpec {
            start_byte: 8192,
            len_byte: 8192,
            kind: PartitionKind::ZfsRoot,
        },
    ];
    assert_eq!(
        inst.apply_disk_layout(&good_probe, &overlap_parts),
        Err(HeadlessError::OverlappingPartitions)
    );

    // Full valid linear progression: DiskLayout -> ZfsPool -> SecureBootKeys -> NetworkMirror -> Install -> Verify.
    assert_eq!(
        inst.apply_disk_layout(&good_probe, &good_parts),
        Ok(LiveUsbStage::ZfsPool)
    );
    assert_eq!(
        inst.apply_zfs_pool(&ZfsPoolPlan {
            pool_name: "rpool",
            ashift: 12,
            encrypted: true,
        }),
        Err(HeadlessError::InvalidZfsPoolPlan)
    );
    assert_eq!(
        inst.apply_zfs_pool(&ZfsPoolPlan {
            pool_name: "elysia-scratch",
            ashift: 12,
            encrypted: true,
        }),
        Ok(LiveUsbStage::SecureBootKeys)
    );
    assert_eq!(
        inst.apply_secure_boot(&SecureBootConfig {
            pk_enrolled: true,
            kek_enrolled: true,
            db_enrolled: true,
            require_signed_uki: true,
        }),
        Ok(LiveUsbStage::NetworkMirror)
    );
    assert_eq!(
        inst.apply_network_mirror("http://mirror.example/elysia"),
        Err(HeadlessError::InvalidMirrorUrl)
    );
    assert_eq!(
        inst.apply_network_mirror("https://user:pass@mirror.example/elysia"),
        Err(HeadlessError::InvalidMirrorUrl)
    );
    assert_eq!(
        inst.apply_network_mirror("https://cache.elysia.example/nix"),
        Ok(LiveUsbStage::Install)
    );
    assert_eq!(
        inst.run_install(false),
        Err(HeadlessError::MissingInstallAck)
    );
    assert_eq!(inst.run_install(true), Ok(LiveUsbStage::Verify));
    assert_eq!(
        inst.run_verify(false, true),
        Err(HeadlessError::VerificationFailed)
    );
    assert_eq!(inst.run_verify(true, true), Ok(LiveUsbStage::Verify));
    assert!(inst.verified);

    // Skydive voice-dictation hooks: gated, non-destructive, cannot bypass confirmations.
    assert_eq!(
        inst.dispatch_voice_command("status", 7, 7, false),
        VoiceDispatchOutcome::Rejected(VoiceRejectReason::HookDisabled)
    );
    inst.voice_hook_enabled = true;
    assert_eq!(
        inst.dispatch_voice_command("status", 7, 7, true),
        VoiceDispatchOutcome::Rejected(VoiceRejectReason::KillSwitchTripped)
    );
    assert_eq!(
        inst.dispatch_voice_command("status", 6, 7, false),
        VoiceDispatchOutcome::Rejected(VoiceRejectReason::StaleEpoch)
    );
    assert_eq!(
        inst.dispatch_voice_command("format disk now", 7, 7, false),
        VoiceDispatchOutcome::Rejected(VoiceRejectReason::DestructiveVoiceCommandBlocked)
    );
    assert_eq!(
        inst.dispatch_voice_command("confirm install", 7, 7, false),
        VoiceDispatchOutcome::Rejected(VoiceRejectReason::DestructiveVoiceCommandBlocked)
    );
    assert_eq!(
        inst.dispatch_voice_command("narrate", 7, 7, false),
        VoiceDispatchOutcome::Executed(VoiceCommand::ToggleNarration)
    );
    assert!(inst.narration_active);
    assert_eq!(
        inst.dispatch_voice_command("abort", 7, 7, false),
        VoiceDispatchOutcome::Executed(VoiceCommand::AbortToSafeHold)
    );
    assert_eq!(inst.last_error, Some(HeadlessError::AbortedByOperator));
}
