//! KWin-parity `Workspace` state machine: layer stacking, focus policies,
//! virtual desktops, activities, tiling/snapping, window rules, and scanout.

use std::collections::BTreeMap;

use crate::effects::{EffectKind, EffectScheduler};
use crate::geometry::{
    OutputInfo, Point, QuickTileZone, Rect, SnapEdges, apply_magnetic_snap, clamp_to_bounds,
    compute_quick_tile,
};
use crate::rules::RuleSet;
use crate::xwayland::XWaylandBridge;
use crate::{KwinError, MAX_VIRTUAL_DESKTOPS, MAX_WORKSPACE_WINDOWS};

/// Maximum configured activities per workspace.
pub const MAX_ACTIVITIES: usize = 16;
/// Maximum byte length accepted for window `app_id`, `title`, or `window_role`.
pub const MAX_WINDOW_TEXT_BYTES: usize = 256;
/// Default magnetic edge snapping distance in logical pixels.
pub const DEFAULT_SNAP_DISTANCE: u32 = 16;

/// Unique opaque identifier for a managed window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowId(pub u64);

/// Unique identifier for a virtual desktop (`1..=MAX_VIRTUAL_DESKTOPS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DesktopId(pub u32);

/// Unique identifier for a desktop activity (`1..=MAX_ACTIVITIES`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActivityId(pub u32);

/// KWin-ordered stacking layer from bottom (`Desktop`) to top (`CriticalNotification`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StackLayer {
    /// Desktop background surfaces.
    Desktop = 0,
    /// Windows pinned below normal windows.
    Below = 1,
    /// Standard application windows.
    #[default]
    Normal = 2,
    /// Windows pinned above normal windows.
    Above = 3,
    /// Panels and docks.
    Dock = 4,
    /// Transient desktop notifications.
    Notification = 5,
    /// Full-screen overlays and popups.
    Overlay = 6,
    /// Active fullscreen window eligible for direct scanout.
    ActiveFullscreen = 7,
    /// Security-critical lock/notification surfaces.
    CriticalNotification = 8,
}

impl StackLayer {
    /// Parses a lowercase layer token from rules or IPC.
    pub fn parse(raw: &str) -> Result<Self, KwinError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "desktop" => Ok(Self::Desktop),
            "below" => Ok(Self::Below),
            "normal" => Ok(Self::Normal),
            "above" => Ok(Self::Above),
            "dock" => Ok(Self::Dock),
            "notification" => Ok(Self::Notification),
            "overlay" => Ok(Self::Overlay),
            "active-fullscreen" | "fullscreen" => Ok(Self::ActiveFullscreen),
            "critical" | "critical-notification" => Ok(Self::CriticalNotification),
            _ => Err(KwinError::InvalidRule("unknown stacking layer")),
        }
    }

    /// Returns the canonical lowercase layer name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Below => "below",
            Self::Normal => "normal",
            Self::Above => "above",
            Self::Dock => "dock",
            Self::Notification => "notification",
            Self::Overlay => "overlay",
            Self::ActiveFullscreen => "active-fullscreen",
            Self::CriticalNotification => "critical-notification",
        }
    }
}

/// KWin-style window focus policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FocusPolicy {
    /// Window receives focus only when clicked or explicitly activated.
    #[default]
    ClickToFocus,
    /// Pointer entering a window transfers focus; leaving retains focus.
    FocusFollowsMouse,
    /// Window directly under the pointer receives focus; empty space keeps prior focus.
    FocusUnderMouse,
    /// Only the window strictly under the pointer holds focus (empty space clears focus).
    FocusStrictlyUnderMouse,
}

/// Per-window behavioral and visual state flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowState {
    /// Maximized to the output work area.
    pub maximized: bool,
    /// Minimized (hidden from stacking and focus unless restored).
    pub minimized: bool,
    /// Fullscreen covering the entire output.
    pub fullscreen: bool,
    /// Server-side decoration border suppressed.
    pub no_border: bool,
    /// Keep window above normal windows.
    pub keep_above: bool,
    /// Keep window below normal windows.
    pub keep_below: bool,
    /// Omit from taskbar/window switcher listings.
    pub skip_taskbar: bool,
    /// Demands-attention urgency flag.
    pub urgent: bool,
    /// Active Quick Tile zone.
    pub tile_zone: QuickTileZone,
    /// Opacity in permille (`0..=1000`).
    pub opacity_permille: u16,
    /// Optional rule override for direct scanout eligibility.
    pub direct_scanout_override: Option<bool>,
}

impl Default for WindowState {
    fn default() -> Self {
        Self {
            maximized: false,
            minimized: false,
            fullscreen: false,
            no_border: false,
            keep_above: false,
            keep_below: false,
            skip_taskbar: false,
            urgent: false,
            tile_zone: QuickTileZone::None,
            opacity_permille: 1000,
            direct_scanout_override: None,
        }
    }
}

/// Managed Wayland or XWayland window tracked inside [`Workspace`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Window {
    /// Unique window ID.
    pub id: WindowId,
    /// Wayland `app_id` or X11 `WM_CLASS`.
    pub app_id: String,
    /// Display title (sanitized, bounded).
    pub title: String,
    /// Optional Wayland/X11 window role.
    pub window_role: Option<String>,
    /// Assigned virtual desktop ID.
    pub desktop: DesktopId,
    /// Assigned activity ID.
    pub activity: ActivityId,
    /// Current stacking layer.
    pub layer: StackLayer,
    /// Logical window rectangle in global coordinates.
    pub geometry: Rect,
    /// Saved floating rectangle prior to Quick Tile or maximize.
    pub restore_geometry: Option<Rect>,
    /// Whether the window originates from rootless XWayland.
    pub is_xwayland: bool,
    /// Whether the client committed an opaque, modifier-compatible DMA-BUF surface.
    pub dmabuf_opaque: bool,
    /// Behavioral and presentation state flags.
    pub state: WindowState,
    /// Monotonic stacking tie-breaker within the same layer (higher = closer to front).
    pub z_order: u64,
}

/// Named virtual desktop entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualDesktop {
    /// Unique desktop ID.
    pub id: DesktopId,
    /// Human-readable desktop label.
    pub name: String,
}

/// Named workspace activity entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Activity {
    /// Unique activity ID.
    pub id: ActivityId,
    /// Human-readable activity label.
    pub name: String,
}

/// Snapshot of workspace direct-scanout eligibility evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectScanoutStatus {
    /// Window currently eligible for zero-copy primary-plane direct scanout, if any.
    pub candidate: Option<WindowId>,
    /// Short deterministic reason explaining eligibility or fallback.
    pub reason: &'static str,
}

/// Point-in-time compositor statistics returned over IPC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceStats {
    /// Total managed windows across all desktops/activities.
    pub total_windows: usize,
    /// Visible windows on the current desktop and activity.
    pub visible_windows: usize,
    /// Currently focused window ID, if any.
    pub focused: Option<WindowId>,
    /// Active virtual desktop ID.
    pub active_desktop: DesktopId,
    /// Active activity ID.
    pub active_activity: ActivityId,
    /// Total configured window rules.
    pub rule_count: usize,
    /// Active animations in the effects scheduler.
    pub active_effects: usize,
    /// Total scheduler frames rendered/ticked.
    pub frames_rendered: u64,
    /// Whether the workspace is currently using direct scanout.
    pub direct_scanout_candidate: Option<WindowId>,
}

/// KWin-parity compositor workspace coordinating windows, desktops, activities,
/// tiling, snapping, declarative rules, effects, and rootless XWayland.
#[derive(Clone, Debug)]
pub struct Workspace {
    outputs: Vec<OutputInfo>,
    desktops: Vec<VirtualDesktop>,
    activities: Vec<Activity>,
    active_desktop: DesktopId,
    active_activity: ActivityId,
    focus_policy: FocusPolicy,
    snap_distance: u32,
    windows: BTreeMap<WindowId, Window>,
    focus_mru: Vec<WindowId>,
    focused: Option<WindowId>,
    rules: RuleSet,
    effects: EffectScheduler,
    xwayland: XWaylandBridge,
    next_window_id: u64,
    next_z_order: u64,
    frames_rendered: u64,
}

impl Default for Workspace {
    fn default() -> Self {
        Self {
            outputs: vec![OutputInfo {
                name: "HEADLESS-1".to_string(),
                geometry: Rect::new(0, 0, 1920, 1080),
                work_area: Rect::new(0, 0, 1920, 1080),
                scale_permille: 1000,
                refresh_mhz: 60_000,
                vrr_capable: false,
                hdr_capable: false,
            }],
            desktops: vec![
                VirtualDesktop {
                    id: DesktopId(1),
                    name: "Desktop 1".to_string(),
                },
                VirtualDesktop {
                    id: DesktopId(2),
                    name: "Desktop 2".to_string(),
                },
            ],
            activities: vec![Activity {
                id: ActivityId(1),
                name: "Default".to_string(),
            }],
            active_desktop: DesktopId(1),
            active_activity: ActivityId(1),
            focus_policy: FocusPolicy::ClickToFocus,
            snap_distance: DEFAULT_SNAP_DISTANCE,
            windows: BTreeMap::new(),
            focus_mru: Vec::new(),
            focused: None,
            rules: RuleSet::new(),
            effects: EffectScheduler::new(),
            xwayland: XWaylandBridge::new(false),
            next_window_id: 1,
            next_z_order: 1,
            frames_rendered: 0,
        }
    }
}

impl Workspace {
    /// Creates a new workspace initialized with `primary_output` and 2 default desktops.
    pub fn new(primary_output: OutputInfo) -> Self {
        Self {
            outputs: vec![primary_output],
            ..Self::default()
        }
    }

    /// Returns the primary output description.
    pub fn primary_output(&self) -> &OutputInfo {
        &self.outputs[0]
    }

    /// Replaces the active output list (requires at least one output).
    pub fn set_outputs(&mut self, outputs: Vec<OutputInfo>) -> Result<(), KwinError> {
        if outputs.is_empty() {
            return Err(KwinError::InvalidConfig(
                "workspace requires at least one output",
            ));
        }
        self.outputs = outputs;
        Ok(())
    }

    /// Sets the focus policy.
    pub fn set_focus_policy(&mut self, policy: FocusPolicy) {
        self.focus_policy = policy;
    }

    /// Returns the active focus policy.
    pub const fn focus_policy(&self) -> FocusPolicy {
        self.focus_policy
    }

    /// Sets the magnetic snapping distance (clamped to `MAX_SNAP_DISTANCE`).
    pub fn set_snap_distance(&mut self, distance: u32) {
        self.snap_distance = distance.min(crate::geometry::MAX_SNAP_DISTANCE);
    }

    /// Adds a virtual desktop up to `MAX_VIRTUAL_DESKTOPS`.
    pub fn add_desktop(&mut self, name: impl Into<String>) -> Result<DesktopId, KwinError> {
        if self.desktops.len() >= MAX_VIRTUAL_DESKTOPS {
            return Err(KwinError::LimitExceeded(
                "virtual desktop count exceeds MAX_VIRTUAL_DESKTOPS",
            ));
        }
        let next_num = self.desktops.iter().map(|d| d.id.0).max().unwrap_or(0) + 1;
        let id = DesktopId(next_num);
        self.desktops.push(VirtualDesktop {
            id,
            name: sanitize_text(name.into())?,
        });
        Ok(id)
    }

    /// Adds an activity up to `MAX_ACTIVITIES`.
    pub fn add_activity(&mut self, name: impl Into<String>) -> Result<ActivityId, KwinError> {
        if self.activities.len() >= MAX_ACTIVITIES {
            return Err(KwinError::LimitExceeded(
                "activity count exceeds MAX_ACTIVITIES",
            ));
        }
        let next_num = self.activities.iter().map(|a| a.id.0).max().unwrap_or(0) + 1;
        let id = ActivityId(next_num);
        self.activities.push(Activity {
            id,
            name: sanitize_text(name.into())?,
        });
        Ok(id)
    }

    /// Switches to virtual desktop `desktop_id`, schedules a transition effect,
    /// and updates focus to the most recent visible window on that desktop.
    pub fn switch_desktop(&mut self, desktop_id: DesktopId) -> Result<(), KwinError> {
        if !self.desktops.iter().any(|d| d.id == desktop_id) {
            return Err(KwinError::NotFound("unknown virtual desktop"));
        }
        if self.active_desktop != desktop_id {
            self.active_desktop = desktop_id;
            let _ = self.effects.trigger(EffectKind::DesktopSwitch, None, 200);
        }
        self.focused = self
            .focus_mru
            .iter()
            .copied()
            .find(|id| self.is_visible_on_active(*id));
        Ok(())
    }

    /// Switches to activity `activity_id` and updates focus to the MRU visible window.
    pub fn switch_activity(&mut self, activity_id: ActivityId) -> Result<(), KwinError> {
        if !self.activities.iter().any(|a| a.id == activity_id) {
            return Err(KwinError::NotFound("unknown activity"));
        }
        self.active_activity = activity_id;
        self.focused = self
            .focus_mru
            .iter()
            .copied()
            .find(|id| self.is_visible_on_active(*id));
        Ok(())
    }

    /// Returns the active virtual desktop ID.
    pub const fn active_desktop(&self) -> DesktopId {
        self.active_desktop
    }

    /// Returns the active activity ID.
    pub const fn active_activity(&self) -> ActivityId {
        self.active_activity
    }

    /// Replaces the rule set and re-evaluates all currently managed windows.
    pub fn reload_rules(&mut self, rules: RuleSet) -> Result<usize, KwinError> {
        self.rules = rules;
        let mut matched_total = 0usize;
        let work_area = self.primary_output().work_area;
        for window in self.windows.values_mut() {
            matched_total += self.rules.apply_to_window(window)?;
            if window.state.fullscreen {
                window.geometry = self.outputs[0].geometry;
            } else if window.state.maximized {
                window.geometry = work_area;
            }
        }
        Ok(matched_total)
    }

    /// Returns a read-only view of the active rule set.
    pub const fn rules(&self) -> &RuleSet {
        &self.rules
    }

    /// Returns a mutable reference to the effects scheduler.
    pub fn effects_mut(&mut self) -> &mut EffectScheduler {
        &mut self.effects
    }

    /// Returns a read-only reference to the effects scheduler.
    pub const fn effects(&self) -> &EffectScheduler {
        &self.effects
    }

    /// Returns a mutable reference to the rootless XWayland bridge.
    pub fn xwayland_mut(&mut self) -> &mut XWaylandBridge {
        &mut self.xwayland
    }

    /// Returns a read-only reference to the rootless XWayland bridge.
    pub const fn xwayland(&self) -> &XWaylandBridge {
        &self.xwayland
    }

    /// Maps a new window into the workspace, applies declarative rules, and
    /// gives it focus if it belongs to the active desktop and activity.
    pub fn add_window(
        &mut self,
        app_id: impl Into<String>,
        title: impl Into<String>,
        geometry: Rect,
        is_xwayland: bool,
    ) -> Result<WindowId, KwinError> {
        if self.windows.len() >= MAX_WORKSPACE_WINDOWS {
            return Err(KwinError::LimitExceeded(
                "workspace window count exceeds MAX_WORKSPACE_WINDOWS",
            ));
        }
        if !geometry.is_non_empty() {
            return Err(KwinError::InvalidGeometry(
                "window geometry must be non-empty",
            ));
        }
        let app_id = sanitize_text(app_id.into())?;
        let title = sanitize_text(title.into())?;
        let id = WindowId(self.next_window_id);
        self.next_window_id = self.next_window_id.saturating_add(1);
        let z_order = self.alloc_z_order();
        let mut window = Window {
            id,
            app_id,
            title,
            window_role: None,
            desktop: self.active_desktop,
            activity: self.active_activity,
            layer: StackLayer::Normal,
            geometry: clamp_to_bounds(geometry, self.primary_output().work_area),
            restore_geometry: None,
            is_xwayland,
            dmabuf_opaque: false,
            state: WindowState::default(),
            z_order,
        };
        let _ = self.rules.apply_to_window(&mut window)?;
        if window.state.fullscreen {
            window.geometry = self.primary_output().geometry;
        } else if window.state.maximized {
            window.geometry = self.primary_output().work_area;
        }
        let visible = window.desktop == self.active_desktop
            && window.activity == self.active_activity
            && !window.state.minimized;
        self.windows.insert(id, window);
        self.focus_mru.insert(0, id);
        if visible {
            self.focused = Some(id);
        }
        let _ = self.effects.trigger(EffectKind::WindowOpen, Some(id), 150);
        Ok(id)
    }

    /// Removes a window from the workspace and selects the next MRU visible window.
    pub fn remove_window(&mut self, id: WindowId) -> Result<Window, KwinError> {
        let removed = self
            .windows
            .remove(&id)
            .ok_or(KwinError::NotFound("window not found"))?;
        self.focus_mru.retain(|&w| w != id);
        if self.focused == Some(id) {
            self.focused = self
                .focus_mru
                .iter()
                .copied()
                .find(|&w| self.is_visible_on_active(w));
        }
        let _ = self.effects.trigger(EffectKind::WindowClose, Some(id), 120);
        Ok(removed)
    }

    /// Returns a read-only reference to a window by ID.
    pub fn get_window(&self, id: WindowId) -> Option<&Window> {
        self.windows.get(&id)
    }

    /// Returns a mutable reference to a window by ID.
    pub fn get_window_mut(&mut self, id: WindowId) -> Option<&mut Window> {
        self.windows.get_mut(&id)
    }

    /// Returns the currently focused window ID.
    pub const fn focused(&self) -> Option<WindowId> {
        self.focused
    }

    /// Returns the MRU focus list (most recent first).
    pub fn focus_mru(&self) -> &[WindowId] {
        &self.focus_mru
    }

    /// Explicitly focuses and raises `id`, switching desktop/activity if needed.
    pub fn focus_window(&mut self, id: WindowId) -> Result<(), KwinError> {
        if !self.windows.contains_key(&id) {
            return Err(KwinError::NotFound("window not found"));
        }
        let new_z = self.alloc_z_order();
        if let Some(win) = self.windows.get_mut(&id) {
            self.active_desktop = win.desktop;
            self.active_activity = win.activity;
            win.state.minimized = false;
            win.state.urgent = false;
            win.z_order = new_z;
        }
        self.focus_mru.retain(|&w| w != id);
        self.focus_mru.insert(0, id);
        self.focused = Some(id);
        Ok(())
    }

    /// Updates focus in response to a pointer position change according to `focus_policy`.
    pub fn handle_pointer_move(&mut self, point: Point) -> Option<WindowId> {
        if self.focus_policy == FocusPolicy::ClickToFocus {
            return self.focused;
        }
        let under = self.window_at_point(point);
        match (self.focus_policy, under) {
            (
                FocusPolicy::FocusFollowsMouse
                | FocusPolicy::FocusUnderMouse
                | FocusPolicy::FocusStrictlyUnderMouse,
                Some(id),
            ) => {
                let _ = self.focus_without_switch(id);
            }
            (FocusPolicy::FocusStrictlyUnderMouse, None) => {
                self.focused = None;
            }
            _ => {}
        }
        self.focused
    }

    /// Applies a Quick Tile zone to window `id`, preserving restore geometry.
    pub fn quick_tile(&mut self, id: WindowId, zone: QuickTileZone) -> Result<Rect, KwinError> {
        let work_area = self.primary_output().work_area;
        let win = self
            .windows
            .get_mut(&id)
            .ok_or(KwinError::NotFound("window not found"))?;
        match zone {
            QuickTileZone::None => {
                if let Some(prev) = win.restore_geometry.take() {
                    win.geometry = clamp_to_bounds(prev, work_area);
                }
                win.state.maximized = false;
                win.state.tile_zone = QuickTileZone::None;
            }
            target => {
                if win.restore_geometry.is_none() {
                    win.restore_geometry = Some(win.geometry);
                }
                win.geometry = compute_quick_tile(work_area, target);
                win.state.tile_zone = target;
                win.state.maximized = matches!(target, QuickTileZone::Maximize);
                win.state.fullscreen = false;
            }
        }
        Ok(win.geometry)
    }

    /// Moves window `id` to `candidate` with magnetic edge snapping against the
    /// output work area and visible peer windows.
    pub fn move_with_snap(
        &mut self,
        id: WindowId,
        candidate: Rect,
    ) -> Result<(Rect, SnapEdges), KwinError> {
        if !self.windows.contains_key(&id) {
            return Err(KwinError::NotFound("window not found"));
        }
        let work_area = self.primary_output().work_area;
        let peers: Vec<Rect> = self
            .windows
            .values()
            .filter(|w| {
                w.id != id
                    && w.desktop == self.active_desktop
                    && w.activity == self.active_activity
                    && !w.state.minimized
            })
            .map(|w| w.geometry)
            .collect();
        let (snapped, edges) =
            apply_magnetic_snap(candidate, work_area, &peers, self.snap_distance);
        if let Some(win) = self.windows.get_mut(&id) {
            win.geometry = snapped;
            win.state.tile_zone = QuickTileZone::None;
            win.state.maximized = false;
        }
        Ok((snapped, edges))
    }

    /// Returns all visible windows on the active desktop/activity ordered from
    /// bottom-most to top-most by `(layer, z_order)`.
    pub fn stacking_order(&self) -> Vec<&Window> {
        let mut list: Vec<&Window> = self
            .windows
            .values()
            .filter(|w| self.window_visible(w))
            .collect();
        list.sort_by_key(|w| (w.layer, w.z_order));
        list
    }

    /// Returns all windows ordered by `WindowId` ascending.
    pub fn all_windows(&self) -> impl Iterator<Item = &Window> {
        self.windows.values()
    }

    /// Returns the topmost visible window containing `point`, if any.
    pub fn window_at_point(&self, point: Point) -> Option<WindowId> {
        self.stacking_order()
            .into_iter()
            .rev()
            .find(|w| w.geometry.contains_point(point))
            .map(|w| w.id)
    }

    /// Evaluates whether the topmost surface qualifies for zero-copy primary-plane
    /// direct scanout (fullscreen, opaque, 100% opacity, no active picker overlay).
    pub fn evaluate_direct_scanout(&self) -> DirectScanoutStatus {
        if self.effects.is_active(EffectKind::Overview)
            || self.effects.is_active(EffectKind::PresentWindows)
            || self.effects.alt_tab_selected().is_some()
        {
            return DirectScanoutStatus {
                candidate: None,
                reason: "overlay-effect-active",
            };
        }
        let stack = self.stacking_order();
        let Some(top) = stack.last() else {
            return DirectScanoutStatus {
                candidate: None,
                reason: "no-visible-windows",
            };
        };
        if top.state.direct_scanout_override == Some(false) {
            return DirectScanoutStatus {
                candidate: None,
                reason: "blocked-by-window-rule",
            };
        }
        let covers_output = top.geometry == self.primary_output().geometry;
        let eligible = top.state.fullscreen
            && covers_output
            && top.state.opacity_permille == 1000
            && (top.dmabuf_opaque || top.state.direct_scanout_override == Some(true));
        if eligible {
            DirectScanoutStatus {
                candidate: Some(top.id),
                reason: "eligible-fullscreen-opaque",
            }
        } else if !top.state.fullscreen || !covers_output {
            DirectScanoutStatus {
                candidate: None,
                reason: "top-window-not-fullscreen",
            }
        } else if top.state.opacity_permille != 1000 {
            DirectScanoutStatus {
                candidate: None,
                reason: "top-window-translucent",
            }
        } else {
            DirectScanoutStatus {
                candidate: None,
                reason: "buffer-not-dmabuf-opaque",
            }
        }
    }

    /// Advances compositor effects by `delta_ms` and increments frame counter.
    pub fn advance_frame(&mut self, delta_ms: u32) -> usize {
        self.frames_rendered = self.frames_rendered.saturating_add(1);
        self.effects.tick(delta_ms)
    }

    /// Captures a point-in-time [`WorkspaceStats`] snapshot.
    pub fn stats(&self) -> WorkspaceStats {
        let scanout = self.evaluate_direct_scanout();
        WorkspaceStats {
            total_windows: self.windows.len(),
            visible_windows: self
                .windows
                .values()
                .filter(|w| self.window_visible(w))
                .count(),
            focused: self.focused,
            active_desktop: self.active_desktop,
            active_activity: self.active_activity,
            rule_count: self.rules.len(),
            active_effects: self.effects.active_count(),
            frames_rendered: self.frames_rendered,
            direct_scanout_candidate: scanout.candidate,
        }
    }

    fn alloc_z_order(&mut self) -> u64 {
        let z = self.next_z_order;
        self.next_z_order = self.next_z_order.saturating_add(1);
        z
    }

    fn window_visible(&self, w: &Window) -> bool {
        w.desktop == self.active_desktop && w.activity == self.active_activity && !w.state.minimized
    }

    fn is_visible_on_active(&self, id: WindowId) -> bool {
        self.windows
            .get(&id)
            .is_some_and(|w| self.window_visible(w))
    }

    fn focus_without_switch(&mut self, id: WindowId) -> Result<(), KwinError> {
        if !self.windows.contains_key(&id) {
            return Err(KwinError::NotFound("window not found"));
        }
        let new_z = self.alloc_z_order();
        if let Some(win) = self.windows.get_mut(&id) {
            win.z_order = new_z;
        }
        self.focus_mru.retain(|&w| w != id);
        self.focus_mru.insert(0, id);
        self.focused = Some(id);
        Ok(())
    }
}

fn sanitize_text(s: String) -> Result<String, KwinError> {
    if s.len() > MAX_WINDOW_TEXT_BYTES {
        return Err(KwinError::LimitExceeded(
            "window text exceeds MAX_WINDOW_TEXT_BYTES",
        ));
    }
    if s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(KwinError::InvalidConfig(
            "window text contains control byte",
        ));
    }
    Ok(s)
}
