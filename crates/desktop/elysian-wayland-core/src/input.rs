//! Pure-safe libinput-modeled pointer acceleration, scroll, button, and
//! multi-touch gesture state machine.

use std::collections::BTreeSet;

use crate::error::WaylandError;

/// Maximum simultaneous pressed pointer buttons tracked.
pub const MAX_POINTER_BUTTONS: usize = 16;

/// Maximum touch fingers accepted for swipe/pinch/hold gestures.
pub const MAX_GESTURE_FINGERS: u8 = 5;

/// Pointer acceleration curve profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccelProfile {
    /// Constant linear multiplier (`1.0 + speed * 0.5`).
    Flat,
    /// Piecewise velocity-sensitive curve bounded to `[0.2, 4.0]`.
    Adaptive,
}

/// Configuration for [`PointerState`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PointerConfig {
    /// Acceleration profile.
    pub profile: AccelProfile,
    /// User acceleration speed in `[-1.0, 1.0]`.
    pub speed: f64,
    /// Flip scroll delta sign for natural scrolling.
    pub natural_scroll: bool,
    /// Enable tap-to-click policy flag.
    pub tap_to_click: bool,
    /// Hard clamp applied to incoming raw motion deltas.
    pub max_delta: f64,
    /// Active virtual coordinate space width.
    pub bounds_width: f64,
    /// Active virtual coordinate space height.
    pub bounds_height: f64,
}

impl Default for PointerConfig {
    fn default() -> Self {
        Self {
            profile: AccelProfile::Adaptive,
            speed: 0.0,
            natural_scroll: false,
            tap_to_click: true,
            max_delta: 4_096.0,
            bounds_width: 1_920.0,
            bounds_height: 1_080.0,
        }
    }
}

impl PointerConfig {
    /// Validate configuration invariants (finite, within bounds).
    pub fn validate(&self) -> Result<(), WaylandError> {
        if !self.speed.is_finite() || !(-1.0..=1.0).contains(&self.speed) {
            return Err(WaylandError::InvalidPointerValue(
                "speed must be finite and in -1.0..=1.0",
            ));
        }
        if !self.max_delta.is_finite() || self.max_delta <= 0.0 {
            return Err(WaylandError::InvalidPointerValue(
                "max_delta must be finite and positive",
            ));
        }
        if !self.bounds_width.is_finite()
            || !self.bounds_height.is_finite()
            || self.bounds_width <= 0.0
            || self.bounds_height <= 0.0
        {
            return Err(WaylandError::InvalidPointerValue(
                "bounds must be finite and positive",
            ));
        }
        Ok(())
    }
}

/// Scroll axis matching `wl_pointer.axis`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScrollAxis {
    /// Vertical scrolling (`0`).
    Vertical,
    /// Horizontal scrolling (`1`).
    Horizontal,
}

/// Scroll source matching `wl_pointer.axis_source`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScrollSource {
    /// Physical wheel detent click.
    Wheel,
    /// Touchpad finger drag.
    Finger,
    /// Continuous scroll device.
    Continuous,
}

/// Normalized scroll event emitted by [`PointerState::apply_scroll`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ScrollEvent {
    /// Axis of rotation/scroll.
    pub axis: ScrollAxis,
    /// Scroll delta in surface-local logical units (natural scroll applied).
    pub delta: f64,
    /// Discrete wheel steps (120 = one notch in high-res wheel protocol).
    pub discrete_steps: i32,
    /// Input source type.
    pub source: ScrollSource,
}

/// Active touchpad gesture state.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum GestureState {
    /// No gesture in progress.
    Idle,
    /// Active multi-finger swipe.
    Swipe {
        /// Finger count (`2..=5`).
        fingers: u8,
        /// Accumulated X delta.
        dx: f64,
        /// Accumulated Y delta.
        dy: f64,
    },
    /// Active multi-finger pinch/rotate.
    Pinch {
        /// Finger count (`2..=5`).
        fingers: u8,
        /// Current scale multiplier (`> 0.0`).
        scale: f64,
        /// Accumulated rotation in degrees.
        rotation_deg: f64,
    },
    /// Active multi-finger hold.
    Hold {
        /// Finger count (`1..=5`).
        fingers: u8,
    },
}

/// Kind of multi-touch gesture to initiate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GestureKind {
    /// Swipe gesture.
    Swipe,
    /// Pinch/rotate gesture.
    Pinch,
    /// Hold gesture.
    Hold,
}

/// Stateful pointer, button, scroll, and gesture processor.
#[derive(Clone, Debug)]
pub struct PointerState {
    config: PointerConfig,
    x: f64,
    y: f64,
    buttons: BTreeSet<u32>,
    gesture: GestureState,
}

impl PointerState {
    /// Construct a validated [`PointerState`] centered inside the configured bounds.
    pub fn new(config: PointerConfig) -> Result<Self, WaylandError> {
        config.validate()?;
        Ok(Self {
            x: config.bounds_width * 0.5,
            y: config.bounds_height * 0.5,
            config,
            buttons: BTreeSet::new(),
            gesture: GestureState::Idle,
        })
    }

    /// Current clamped cursor position `(x, y)`.
    #[must_use]
    pub const fn position(&self) -> (f64, f64) {
        (self.x, self.y)
    }

    /// Current active gesture state.
    #[must_use]
    pub const fn gesture(&self) -> GestureState {
        self.gesture
    }

    /// Number of currently pressed pointer buttons.
    #[must_use]
    pub fn pressed_button_count(&self) -> usize {
        self.buttons.len()
    }

    /// Apply raw relative pointer motion `(raw_dx, raw_dy)` over interval `dt_ms`
    /// and return accelerated `(dx, dy)`.
    pub fn apply_motion(
        &mut self,
        raw_dx: f64,
        raw_dy: f64,
        dt_ms: f64,
    ) -> Result<(f64, f64), WaylandError> {
        if !raw_dx.is_finite() || !raw_dy.is_finite() || !dt_ms.is_finite() || dt_ms <= 0.0 {
            return Err(WaylandError::InvalidPointerValue(
                "motion deltas and dt_ms must be finite with dt_ms > 0",
            ));
        }
        let cdx = raw_dx.clamp(-self.config.max_delta, self.config.max_delta);
        let cdy = raw_dy.clamp(-self.config.max_delta, self.config.max_delta);
        let factor = match self.config.profile {
            AccelProfile::Flat => (1.0 + self.config.speed * 0.5).clamp(0.2, 4.0),
            AccelProfile::Adaptive => {
                let speed_units_per_ms = (cdx * cdx + cdy * cdy).sqrt() / dt_ms;
                let base_gain = if speed_units_per_ms < 0.08 {
                    0.7
                } else if speed_units_per_ms < 0.4 {
                    1.0 + (speed_units_per_ms - 0.08) * 1.5
                } else {
                    (1.48 + (speed_units_per_ms - 0.4) * 0.9).min(3.5)
                };
                (base_gain * (1.0 + self.config.speed * 0.5)).clamp(0.2, 4.0)
            }
        };
        let dx = cdx * factor;
        let dy = cdy * factor;
        self.x = (self.x + dx).clamp(0.0, self.config.bounds_width);
        self.y = (self.y + dy).clamp(0.0, self.config.bounds_height);
        Ok((dx, dy))
    }

    /// Normalize a scroll event applying natural scrolling when configured.
    pub fn apply_scroll(
        &mut self,
        axis: ScrollAxis,
        delta: f64,
        discrete_steps: i32,
        source: ScrollSource,
    ) -> Result<ScrollEvent, WaylandError> {
        if !delta.is_finite() {
            return Err(WaylandError::InvalidPointerValue(
                "scroll delta must be finite",
            ));
        }
        let sign = if self.config.natural_scroll {
            -1.0
        } else {
            1.0
        };
        let discrete_sign = if self.config.natural_scroll { -1 } else { 1 };
        Ok(ScrollEvent {
            axis,
            delta: delta * sign,
            discrete_steps: discrete_steps.saturating_mul(discrete_sign),
            source,
        })
    }

    /// Track a pointer button press or release.
    pub fn set_button(&mut self, button: u32, pressed: bool) -> Result<(), WaylandError> {
        if pressed {
            if !self.buttons.contains(&button) && self.buttons.len() >= MAX_POINTER_BUTTONS {
                return Err(WaylandError::InvalidPointerValue(
                    "pressed button limit exceeded",
                ));
            }
            self.buttons.insert(button);
        } else {
            self.buttons.remove(&button);
        }
        Ok(())
    }

    /// Begin a multi-touch gesture when currently idle.
    pub fn begin_gesture(&mut self, kind: GestureKind, fingers: u8) -> Result<(), WaylandError> {
        if self.gesture != GestureState::Idle {
            return Err(WaylandError::InvalidGestureState("gesture already active"));
        }
        let min_fingers = match kind {
            GestureKind::Hold => 1,
            GestureKind::Swipe | GestureKind::Pinch => 2,
        };
        if fingers < min_fingers || fingers > MAX_GESTURE_FINGERS {
            return Err(WaylandError::InvalidGestureState("invalid finger count"));
        }
        self.gesture = match kind {
            GestureKind::Swipe => GestureState::Swipe {
                fingers,
                dx: 0.0,
                dy: 0.0,
            },
            GestureKind::Pinch => GestureState::Pinch {
                fingers,
                scale: 1.0,
                rotation_deg: 0.0,
            },
            GestureKind::Hold => GestureState::Hold { fingers },
        };
        Ok(())
    }

    /// Update an active swipe gesture with incremental `(dx, dy)`.
    pub fn update_swipe(&mut self, dx: f64, dy: f64) -> Result<GestureState, WaylandError> {
        if !dx.is_finite() || !dy.is_finite() {
            return Err(WaylandError::InvalidPointerValue(
                "swipe delta must be finite",
            ));
        }
        match self.gesture {
            GestureState::Swipe {
                fingers,
                dx: cur_x,
                dy: cur_y,
            } => {
                self.gesture = GestureState::Swipe {
                    fingers,
                    dx: cur_x + dx,
                    dy: cur_y + dy,
                };
                Ok(self.gesture)
            }
            _ => Err(WaylandError::InvalidGestureState("no active swipe gesture")),
        }
    }

    /// Update an active pinch gesture with `scale` (`> 0.0`) and `rotation_delta_deg`.
    pub fn update_pinch(
        &mut self,
        scale: f64,
        rotation_delta_deg: f64,
    ) -> Result<GestureState, WaylandError> {
        if !scale.is_finite() || scale <= 0.0 || !rotation_delta_deg.is_finite() {
            return Err(WaylandError::InvalidPointerValue(
                "pinch scale must be finite > 0 and rotation finite",
            ));
        }
        match self.gesture {
            GestureState::Pinch {
                fingers,
                rotation_deg,
                ..
            } => {
                self.gesture = GestureState::Pinch {
                    fingers,
                    scale,
                    rotation_deg: rotation_deg + rotation_delta_deg,
                };
                Ok(self.gesture)
            }
            _ => Err(WaylandError::InvalidGestureState("no active pinch gesture")),
        }
    }

    /// End any active gesture and return to [`GestureState::Idle`].
    pub fn end_gesture(&mut self) -> Result<(), WaylandError> {
        if self.gesture == GestureState::Idle {
            return Err(WaylandError::InvalidGestureState("no active gesture"));
        }
        self.gesture = GestureState::Idle;
        Ok(())
    }
}
