//! Rootless XWayland bridge state machine (lifecycle and X11-to-Wayland surface map).

use std::collections::BTreeMap;

use crate::KwinError;
use crate::workspace::WindowId;

/// Maximum XWayland rootless windows mapped simultaneously.
pub const MAX_XWAYLAND_WINDOWS: usize = 256;
/// Maximum consecutive XWayland restart attempts before entering `Failed`.
pub const MAX_XWAYLAND_RESTARTS: u8 = 5;
/// Maximum X11 display number accepted (`:0..=:63`).
pub const MAX_X11_DISPLAY: u16 = 63;

/// Lifecycle state of the rootless XWayland compatibility server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XWaylandState {
    /// Bridge is stopped (disabled or awaiting demand launch).
    Stopped,
    /// XWayland process launch requested and awaiting readiness handshake.
    Starting {
        /// Assigned X11 display number (for example `0` for `:0`).
        display: u16,
    },
    /// XWayland is ready to serve rootless X11 clients.
    Ready {
        /// Active X11 display number.
        display: u16,
    },
    /// Bridge crashed and is waiting for backoff before restart.
    Degraded {
        /// Consecutive crash count so far.
        restarts: u8,
        /// Backoff delay in milliseconds before the next restart attempt.
        backoff_ms: u32,
    },
    /// Restart limit exhausted; manual reset required.
    Failed {
        /// Total consecutive crashes observed.
        restarts: u8,
    },
}

/// Association between an X11 window ID, its Wayland surface, and workspace window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XWaylandWindow {
    /// X11 window identifier (`XID`).
    pub x11_id: u32,
    /// Associated `wl_surface` object ID on the Wayland side.
    pub wl_surface_id: u32,
    /// Associated workspace window identifier once mapped.
    pub window_id: Option<WindowId>,
    /// Override-redirect popup/menu flag (bypasses stacking/tiling rules).
    pub override_redirect: bool,
}

/// Pure state machine tracking rootless XWayland lifecycle and surface pairings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XWaylandBridge {
    enabled: bool,
    state: XWaylandState,
    restart_count: u8,
    windows: BTreeMap<u32, XWaylandWindow>,
}

impl Default for XWaylandBridge {
    fn default() -> Self {
        Self::new(false)
    }
}

impl XWaylandBridge {
    /// Creates a new XWayland bridge state machine.
    pub const fn new(enabled: bool) -> Self {
        Self {
            enabled,
            state: XWaylandState::Stopped,
            restart_count: 0,
            windows: BTreeMap::new(),
        }
    }

    /// Returns the current lifecycle state.
    pub const fn state(&self) -> XWaylandState {
        self.state
    }

    /// Returns `true` when the bridge is enabled by configuration.
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Enables or disables the bridge; disabling clears mapped X11 windows.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        if !enabled {
            self.stop();
        }
    }

    /// Begins starting XWayland on `display` (`0..=MAX_X11_DISPLAY`).
    pub fn begin_start(&mut self, display: u16) -> Result<(), KwinError> {
        if !self.enabled {
            return Err(KwinError::InvalidState("xwayland bridge is disabled"));
        }
        if display > MAX_X11_DISPLAY {
            return Err(KwinError::InvalidConfig(
                "xwayland display number exceeds MAX_X11_DISPLAY",
            ));
        }
        match self.state {
            XWaylandState::Stopped | XWaylandState::Degraded { .. } => {
                self.state = XWaylandState::Starting { display };
                Ok(())
            }
            _ => Err(KwinError::InvalidState(
                "cannot start xwayland from current state",
            )),
        }
    }

    /// Marks the pending XWayland instance ready after handshake succeeds.
    pub fn mark_ready(&mut self) -> Result<u16, KwinError> {
        match self.state {
            XWaylandState::Starting { display } => {
                self.state = XWaylandState::Ready { display };
                self.restart_count = 0;
                Ok(display)
            }
            _ => Err(KwinError::InvalidState("xwayland is not starting")),
        }
    }

    /// Records an unexpected XWayland exit, clearing mapped windows and applying
    /// bounded exponential backoff until `MAX_XWAYLAND_RESTARTS` is exhausted.
    pub fn record_crash(&mut self) -> XWaylandState {
        self.windows.clear();
        self.restart_count = self.restart_count.saturating_add(1);
        if self.restart_count >= MAX_XWAYLAND_RESTARTS {
            self.state = XWaylandState::Failed {
                restarts: self.restart_count,
            };
        } else {
            let shift = (self.restart_count.saturating_sub(1)).min(6);
            let backoff_ms = 250u32.saturating_mul(1u32 << shift);
            self.state = XWaylandState::Degraded {
                restarts: self.restart_count,
                backoff_ms,
            };
        }
        self.state
    }

    /// Cleanly stops the bridge and clears all mapped X11 windows.
    pub fn stop(&mut self) {
        self.windows.clear();
        self.restart_count = 0;
        self.state = XWaylandState::Stopped;
    }

    /// Resets a `Failed` bridge back to `Stopped` so it can be restarted manually.
    pub fn reset_failure(&mut self) -> Result<(), KwinError> {
        if !matches!(self.state, XWaylandState::Failed { .. }) {
            return Err(KwinError::InvalidState("xwayland bridge is not failed"));
        }
        self.stop();
        Ok(())
    }

    /// Registers a rootless X11 window paired with a Wayland surface ID.
    pub fn register_window(&mut self, entry: XWaylandWindow) -> Result<(), KwinError> {
        if !matches!(self.state, XWaylandState::Ready { .. }) {
            return Err(KwinError::InvalidState("xwayland bridge is not ready"));
        }
        if entry.x11_id == 0 || entry.wl_surface_id == 0 {
            return Err(KwinError::InvalidConfig(
                "x11_id and wl_surface_id must be non-zero",
            ));
        }
        if !self.windows.contains_key(&entry.x11_id) && self.windows.len() >= MAX_XWAYLAND_WINDOWS {
            return Err(KwinError::LimitExceeded(
                "xwayland window table exceeds MAX_XWAYLAND_WINDOWS",
            ));
        }
        self.windows.insert(entry.x11_id, entry);
        Ok(())
    }

    /// Unregisters an X11 window by `x11_id`.
    pub fn unregister_window(&mut self, x11_id: u32) -> Option<XWaylandWindow> {
        self.windows.remove(&x11_id)
    }

    /// Looks up a mapped X11 window by `x11_id`.
    pub fn get_window(&self, x11_id: u32) -> Option<&XWaylandWindow> {
        self.windows.get(&x11_id)
    }

    /// Number of currently mapped X11 windows.
    pub fn window_count(&self) -> usize {
        self.windows.len()
    }
}
