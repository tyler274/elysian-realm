//! Pure-safe, zero-I/O state machine for `elysian-ctr tui` (`elysian-ctr-ui-core`).
//!
//! No `crossterm`, `ratatui`, or filesystem imports live in this module so both
//! Miri (`-Zmiri-tree-borrows -Zmiri-strict-provenance`) and Kani verify it cleanly.

use crate::oci::{ContainerSnapshot, ContainerState, LifecycleEvent};

/// Active tab inside the `elysian-ctr` TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtrTab {
    Containers,
    Leases,
    Gpus,
    Spec,
}

impl CtrTab {
    pub const ALL: [Self; 4] = [Self::Containers, Self::Leases, Self::Gpus, Self::Spec];

    pub const fn index(self) -> usize {
        match self {
            Self::Containers => 0,
            Self::Leases => 1,
            Self::Gpus => 2,
            Self::Spec => 3,
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            Self::Containers => "1:Containers",
            Self::Leases => "2:ZFS Leases",
            Self::Gpus => "3:GPU/P2P",
            Self::Spec => "4:OCI Spec",
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Containers => Self::Leases,
            Self::Leases => Self::Gpus,
            Self::Gpus => Self::Spec,
            Self::Spec => Self::Containers,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::Containers => Self::Spec,
            Self::Leases => Self::Containers,
            Self::Gpus => Self::Leases,
            Self::Spec => Self::Gpus,
        }
    }
}

/// Platform-independent key events consumed by [`CtrState::handle_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtrKey {
    Tab,
    BackTab,
    Up,
    Down,
    Char(char),
    Enter,
    Esc,
    Delete,
}

/// Computed layout regions for any terminal size (including tiny `24x10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtrLayout {
    pub header_height: u16,
    pub body_height: u16,
    pub footer_height: u16,
    pub compact: bool,
}

/// Pure, overflow-free layout solver for `elysian-ctr tui`.
pub const fn compute_layout(width: u16, height: u16) -> CtrLayout {
    if height == 0 {
        return CtrLayout {
            header_height: 0,
            body_height: 0,
            footer_height: 0,
            compact: true,
        };
    }
    let compact = width < 56 || height < 14;
    if height < 4 {
        return CtrLayout {
            header_height: 1,
            body_height: height.saturating_sub(1),
            footer_height: 0,
            compact: true,
        };
    }
    let header_height = if compact { 1 } else { 3 };
    let footer_height = if compact { 1 } else { 2 };
    let body_height = height
        .saturating_sub(header_height)
        .saturating_sub(footer_height);
    CtrLayout {
        header_height,
        body_height,
        footer_height,
        compact,
    }
}

/// Pure bounded index stepping helper reused by [`CtrState::handle_key`] and Kani proofs.
pub const fn step_index(current: usize, len: usize, down: bool) -> usize {
    if len == 0 {
        0
    } else if down {
        let next = current.saturating_add(1);
        let max = len - 1;
        if next > max { max } else { next }
    } else {
        let max = len - 1;
        let clamped = if current > max { max } else { current };
        clamped.saturating_sub(1)
    }
}

/// Pure zero-allocation deletion guard shared by [`CtrState::can_delete_selected`] and Kani proofs.
pub const fn can_delete_guard(
    state: ContainerState,
    held_leases: usize,
    held_gpus: usize,
) -> Result<(), &'static str> {
    if !matches!(state, ContainerState::Stopped) {
        return Err("cannot delete container before it is stopped");
    }
    if held_leases > 0 {
        return Err("cannot delete container while active ZFS DatasetLease is held");
    }
    if held_gpus > 0 {
        return Err("cannot delete container while active GPU/DMA-BUF attachment is held");
    }
    Ok(())
}

/// Deterministic state machine driving `elysian-ctr tui`.
#[derive(Debug, Clone)]
pub struct CtrState {
    pub tab: CtrTab,
    pub selected_container: usize,
    pub selected_lease: usize,
    pub selected_gpu: usize,
    pub snapshot: ContainerSnapshot,
    pub preview_mode: bool,
    pub confirm_delete: bool,
    pub should_quit: bool,
    pub status_line: String,
    pub event_log: Vec<String>,
}

/// Maximum number of retained event log lines.
pub const MAX_EVENT_LOG: usize = 32;

impl CtrState {
    pub fn new(snapshot: ContainerSnapshot, preview_mode: bool) -> Self {
        let status_line = if preview_mode {
            "read-only preview (no live pod.sock attached); press q to quit".into()
        } else {
            "connected to Elysia container runtime; press q to quit".into()
        };
        Self {
            tab: CtrTab::Containers,
            selected_container: 0,
            selected_lease: 0,
            selected_gpu: 0,
            snapshot,
            preview_mode,
            confirm_delete: false,
            should_quit: false,
            status_line,
            event_log: vec!["initialized elysian-ctr view (values redacted)".into()],
        }
    }

    pub fn preview_default() -> Self {
        Self::new(ContainerSnapshot::preview_sample(), true)
    }

    fn push_event(&mut self, msg: String) {
        if self.event_log.len() >= MAX_EVENT_LOG {
            self.event_log.remove(0);
        }
        self.event_log.push(msg);
    }

    fn current_len(&self) -> usize {
        match self.tab {
            CtrTab::Containers | CtrTab::Spec => self.snapshot.containers.len(),
            CtrTab::Leases => self.snapshot.leases.len(),
            CtrTab::Gpus => self.snapshot.gpus.len(),
        }
    }

    pub fn selected_index(&self) -> usize {
        let len = self.current_len();
        if len == 0 {
            return 0;
        }
        let raw = match self.tab {
            CtrTab::Containers | CtrTab::Spec => self.selected_container,
            CtrTab::Leases => self.selected_lease,
            CtrTab::Gpus => self.selected_gpu,
        };
        raw.min(len - 1)
    }

    fn set_selected(&mut self, idx: usize) {
        let len = self.current_len();
        let clamped = if len == 0 { 0 } else { idx.min(len - 1) };
        match self.tab {
            CtrTab::Containers | CtrTab::Spec => self.selected_container = clamped,
            CtrTab::Leases => self.selected_lease = clamped,
            CtrTab::Gpus => self.selected_gpu = clamped,
        }
    }

    pub fn can_delete_selected(&self) -> Result<(), &'static str> {
        let Some(rec) = self.snapshot.containers.get(self.selected_container) else {
            return Err("no container selected");
        };
        can_delete_guard(rec.state, rec.held_leases.len(), rec.held_gpus.len())
    }

    fn attempt_delete(&mut self) {
        match self.can_delete_selected() {
            Ok(()) => {
                if !self.confirm_delete {
                    self.confirm_delete = true;
                    self.status_line =
                        "confirm delete? press Enter/y to confirm, Esc/n to cancel".into();
                    return;
                }
                let idx = self.selected_container;
                if let Some(rec) = self.snapshot.containers.get_mut(idx) {
                    let id = rec.spec.id.clone();
                    match rec.apply_event(LifecycleEvent::Delete) {
                        Ok(_) => {
                            self.confirm_delete = false;
                            let msg = format!("deleted container `{id}` (preview FSM)");
                            self.status_line = msg.clone();
                            self.push_event(msg);
                        }
                        Err(e) => {
                            self.confirm_delete = false;
                            self.status_line = e;
                        }
                    }
                }
            }
            Err(reason) => {
                self.confirm_delete = false;
                self.status_line = reason.into();
                self.push_event(format!("delete refused: {reason}"));
            }
        }
    }

    /// Process a single key event deterministically without panicking or performing I/O.
    pub fn handle_key(&mut self, key: CtrKey) {
        if self.confirm_delete {
            match key {
                CtrKey::Enter | CtrKey::Char('y') | CtrKey::Char('Y') => {
                    self.attempt_delete();
                    return;
                }
                CtrKey::Esc | CtrKey::Char('n') | CtrKey::Char('N') => {
                    self.confirm_delete = false;
                    self.status_line = "delete cancelled".into();
                    return;
                }
                _ => {
                    // Any other key cancels pending destructive confirmation fail-closed.
                    self.confirm_delete = false;
                    self.status_line = "delete confirmation cleared".into();
                }
            }
        }

        match key {
            CtrKey::Char('q') | CtrKey::Char('Q') => self.should_quit = true,
            CtrKey::Tab | CtrKey::Char('l') => {
                self.tab = self.tab.next();
            }
            CtrKey::BackTab | CtrKey::Char('h') => {
                self.tab = self.tab.prev();
            }
            CtrKey::Char('1') => self.tab = CtrTab::Containers,
            CtrKey::Char('2') => self.tab = CtrTab::Leases,
            CtrKey::Char('3') => self.tab = CtrTab::Gpus,
            CtrKey::Char('4') => self.tab = CtrTab::Spec,
            CtrKey::Down | CtrKey::Char('j') => {
                let len = self.current_len();
                let next = step_index(self.selected_index(), len, true);
                self.set_selected(next);
            }
            CtrKey::Up | CtrKey::Char('k') => {
                let len = self.current_len();
                let prev = step_index(self.selected_index(), len, false);
                self.set_selected(prev);
            }
            CtrKey::Delete | CtrKey::Char('d') if self.tab == CtrTab::Containers => {
                self.attempt_delete();
            }
            CtrKey::Char('s') if self.tab == CtrTab::Containers => {
                if let Some(rec) = self.snapshot.containers.get_mut(self.selected_container) {
                    let ev = if rec.state == ContainerState::Running {
                        LifecycleEvent::Stop
                    } else {
                        LifecycleEvent::Start
                    };
                    let id = rec.spec.id.clone();
                    match rec.apply_event(ev) {
                        Ok(st) => {
                            let msg = format!("container `{id}` -> {}", st.as_str());
                            self.status_line = msg.clone();
                            self.push_event(msg);
                        }
                        Err(e) => {
                            self.status_line = e;
                        }
                    }
                }
            }
            CtrKey::Enter => {
                self.status_line = format!("inspecting tab {}", self.tab.title());
            }
            _ => {}
        }
    }
}
