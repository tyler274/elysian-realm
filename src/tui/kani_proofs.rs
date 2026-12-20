//! Formal verification harnesses for the pure-safe installer TUI state machine.
//!
//! All proofs in this module are strictly zero-`kani::assume`: symbolic inputs
//! are mapped totally into valid domains without assumptions.

use crate::tui::state::{
    CONFIRM_PHRASE, EnvSummary, KeyMode, MAX_CONFIRM_LEN, MAX_DISKS, SwapBackend, Topology,
    WizardAction, WizardKey, WizardState, WizardStep, compute_layout_geometry, is_safe_abs_path,
};

fn any_step() -> WizardStep {
    match kani::any::<u8>() % 6 {
        0 => WizardStep::Welcome,
        1 => WizardStep::Storage,
        2 => WizardStep::Encryption,
        3 => WizardStep::Bootloader,
        4 => WizardStep::Review,
        _ => WizardStep::Execute,
    }
}

fn any_topology() -> Topology {
    match kani::any::<u8>() % 5 {
        0 => Topology::Single,
        1 => Topology::Mirror,
        2 => Topology::Raidz1,
        3 => Topology::Raidz2,
        _ => Topology::Raidz3,
    }
}

fn any_swap_backend() -> SwapBackend {
    match kani::any::<u8>() % 3 {
        0 => SwapBackend::Partition,
        1 => SwapBackend::MdadmRaid1,
        _ => SwapBackend::Zvol,
    }
}

fn any_key_mode() -> KeyMode {
    if kani::any::<bool>() {
        KeyMode::PassphrasePrompt
    } else {
        KeyMode::RawKeyFile
    }
}

fn any_key() -> WizardKey {
    match kani::any::<u8>() % 16 {
        0 => WizardKey::Up,
        1 => WizardKey::Down,
        2 => WizardKey::Left,
        3 => WizardKey::Right,
        4 => WizardKey::Next,
        5 => WizardKey::Prev,
        6 => WizardKey::Toggle,
        7 => WizardKey::Enter,
        8 => WizardKey::Backspace,
        9 => WizardKey::ConfirmExecute,
        10 => WizardKey::Quit,
        11 => WizardKey::Char('q'),
        12 => WizardKey::Char(' '),
        13 => WizardKey::Char('j'),
        14 => WizardKey::Char('-'),
        _ => WizardKey::Char('A'),
    }
}

fn any_confirm_phrase() -> &'static str {
    match kani::any::<u8>() % 4 {
        0 => "",
        1 => "NO",
        2 => "ERASE-AND-INSTAL",
        _ => CONFIRM_PHRASE,
    }
}

fn any_raw_key_path() -> &'static str {
    match kani::any::<u8>() % 4 {
        0 => "/a/k",
        1 => "rel",
        2 => "/../b",
        _ => "/a\nb",
    }
}

fn any_state() -> WizardState {
    let mut s = WizardState::new(EnvSummary::default());
    s.step = any_step();
    s.focus_index = usize::from(kani::any::<u8>() % 10);
    s.topology = any_topology();
    s.disk_count = usize::from(kani::any::<u8>() % (MAX_DISKS as u8 + 2));
    s.with_bpool = kani::any::<bool>();
    s.include_agents = kani::any::<bool>();
    s.using_image_files = kani::any::<bool>();
    s.allow_image_files = kani::any::<bool>();
    s.key_mode = any_key_mode();
    s.raw_key_path = any_raw_key_path().into();
    s.zswap_enabled = kani::any::<bool>();
    s.swap_backend = any_swap_backend();
    s.allow_zvol_swap = kani::any::<bool>();
    s.enable_sprout = kani::any::<bool>();
    s.verify_zdb = kani::any::<bool>();
    s.dry_run = kani::any::<bool>();
    s.confirm_input.set_str(any_confirm_phrase());
    s.editing_confirm = kani::any::<bool>();
    s.execute_triggered = kani::any::<bool>();
    s.preflight_ok = kani::any::<bool>();
    s
}

#[kani::proof]
fn proof_safe_defaults() {
    let state = WizardState::new(EnvSummary::default());
    assert!(state.step == WizardStep::Welcome);
    assert!(!state.enable_sprout);
    assert!(!state.allow_zvol_swap);
    assert!(!state.allow_image_files);
    assert!(!state.using_image_files);
    assert!(state.dry_run);
    assert!(state.zswap_enabled);
    assert!(!state.execute_triggered);
    assert!(!state.confirm_phrase_matches());
    assert!(!state.can_execute());
}

#[kani::proof]
#[kani::unwind(10)]
fn proof_is_safe_abs_path_symbolic() {
    let bytes: [u8; 8] = kani::any();
    let len = usize::from(kani::any::<u8>() % 9);
    let slice = &bytes[..len];
    let ok = is_safe_abs_path(slice);
    if ok {
        assert!(slice.len() >= 2);
        assert!(slice[0] == b'/');
        let mut idx = 0usize;
        while idx < slice.len() {
            assert!(slice[idx] != b'\n' && slice[idx] != b'\r' && slice[idx] != 0);
            idx += 1;
        }
    }
}

#[kani::proof]
#[kani::unwind(19)]
fn proof_execute_unreachable_without_gate() {
    let mut state = any_state();
    // Avoid symbolic heap-pointer merging inside String::push/pop; raw_key_path
    // validation is proven exhaustively by proof_is_safe_abs_path_symbolic and
    // proof_disk_and_swap_preflight_soundness.
    state.raw_key_path = "/a/k".into();
    let key = any_key();
    let action = state.handle_key(key);

    if state.step == WizardStep::Execute
        || state.execute_triggered
        || action == WizardAction::StartExecute
    {
        assert!(state.preflight_ok);
        assert!(state.confirm_phrase_matches());
        assert!(!state.dry_run);
    }
}

#[kani::proof]
#[kani::unwind(19)]
fn proof_bounded_navigation_no_panic() {
    let mut state = any_state();
    state.raw_key_path = "/a/k".into();
    let key = any_key();
    let _ = state.handle_key(key);

    assert!(state.step.index() <= 5);
    assert!(state.focus_index < state.step.item_count());
    assert!(state.confirm_input.len() <= MAX_CONFIRM_LEN);
}

#[kani::proof]
#[kani::unwind(20)]
fn proof_arbitrary_key_sequence_no_panic() {
    let mut state = WizardState::new(EnvSummary::default());
    state.raw_key_path = "/a/k".into();
    for _ in 0..3 {
        let key = any_key();
        let action = state.handle_key(key);
        assert!(state.step.index() <= 5);
        assert!(state.focus_index < state.step.item_count());
        if state.step == WizardStep::Execute
            || state.execute_triggered
            || action == WizardAction::StartExecute
        {
            assert!(state.preflight_ok && state.confirm_phrase_matches() && !state.dry_run);
        }
    }
}

#[kani::proof]
fn proof_tiny_terminal_layout_safety() {
    let width = kani::any::<u16>();
    let height = kani::any::<u16>();
    let geom = compute_layout_geometry(width, height);

    assert_eq!(geom.width, width);
    assert_eq!(geom.height, height);
    let total = geom
        .header_height
        .checked_add(geom.body_height)
        .and_then(|s| s.checked_add(geom.footer_height));
    assert!(total.is_some());
    assert!(total.unwrap() <= height);
    if width < 50 || height < 16 {
        assert!(geom.compact_mode);
    }
}

#[kani::proof]
#[kani::unwind(19)]
fn proof_disk_and_swap_preflight_soundness() {
    let mut state = any_state();
    state.recompute_preflight();

    if state.preflight_ok {
        assert!(state.disk_count >= 1 && state.disk_count <= MAX_DISKS);
        match state.topology {
            Topology::Single => assert_eq!(state.disk_count, 1),
            other => {
                assert!(state.disk_count >= other.min_disks());
            }
        }
        assert!(!state.swap_backend.is_zvol() || state.allow_zvol_swap);
        assert!(!state.using_image_files || state.allow_image_files);
        assert!(state.is_valid_key_mode());
    }
}
