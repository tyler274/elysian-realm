//! HiDPI layout solver and focus/keyboard/accessibility state machine.

use std::fmt;

use crate::secret::{SecretBuffer, SecretError};

/// Maximum selectable users retained by the greeter UI state.
pub const MAX_USERS: usize = 64;
/// Maximum selectable desktop sessions retained by the greeter UI state.
pub const MAX_SESSIONS: usize = 32;
/// Maximum consecutive rejected authentication attempts before lockout state.
pub const MAX_AUTH_ATTEMPTS: u32 = 5;

/// Focusable controls ordered in deterministic keyboard Tab traversal order.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum FocusTarget {
    /// User selector control.
    UserSelector,
    /// Password input field.
    #[default]
    PasswordField,
    /// Sign-in submit button.
    SubmitButton,
    /// Session selector control.
    SessionSelector,
    /// Suspend power button.
    PowerSuspend,
    /// Reboot power button.
    PowerReboot,
    /// Poweroff button.
    PowerPoweroff,
}

impl FocusTarget {
    /// Advance focus forward around the control ring.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::UserSelector => Self::PasswordField,
            Self::PasswordField => Self::SubmitButton,
            Self::SubmitButton => Self::SessionSelector,
            Self::SessionSelector => Self::PowerSuspend,
            Self::PowerSuspend => Self::PowerReboot,
            Self::PowerReboot => Self::PowerPoweroff,
            Self::PowerPoweroff => Self::UserSelector,
        }
    }

    /// Move focus backward around the control ring.
    #[must_use]
    pub const fn prev(self) -> Self {
        match self {
            Self::UserSelector => Self::PowerPoweroff,
            Self::PasswordField => Self::UserSelector,
            Self::SubmitButton => Self::PasswordField,
            Self::SessionSelector => Self::SubmitButton,
            Self::PowerSuspend => Self::SessionSelector,
            Self::PowerReboot => Self::PowerSuspend,
            Self::PowerPoweroff => Self::PowerReboot,
        }
    }

    /// Accessibility role label emitted for screen readers.
    #[must_use]
    pub const fn a11y_role(self) -> &'static str {
        match self {
            Self::UserSelector => "combo-box:user",
            Self::PasswordField => "password-input",
            Self::SubmitButton => "button:sign-in",
            Self::SessionSelector => "combo-box:session",
            Self::PowerSuspend => "button:suspend",
            Self::PowerReboot => "button:reboot",
            Self::PowerPoweroff => "button:poweroff",
        }
    }
}

/// Power action requested by the greeter power bar.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PowerAction {
    /// Suspend system to RAM.
    Suspend,
    /// Reboot system.
    Reboot,
    /// Power off system.
    Poweroff,
}

impl PowerAction {
    /// Wire command token sent to `elysian-dm`.
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Suspend => "suspend",
            Self::Reboot => "reboot",
            Self::Poweroff => "poweroff",
        }
    }
}

/// One selectable user account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UserItem {
    /// Login username.
    pub username: String,
    /// Human-readable display name.
    pub display_name: String,
}

/// One selectable desktop session entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionItem {
    /// Canonical session identifier.
    pub id: String,
    /// Human-readable session name.
    pub label: String,
}

/// Logical keyboard event handled by [`GreeterState`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyEvent {
    /// Move focus forward (`Tab`).
    Tab,
    /// Move focus backward (`Shift+Tab`).
    BackTab,
    /// Previous item in focused selector (`Left`/`Up`).
    PrevItem,
    /// Next item in focused selector (`Right`/`Down`).
    NextItem,
    /// Activate focused control (`Enter`/`Space`).
    Activate,
    /// Printable character typed into the password field.
    Char(char),
    /// Delete last UTF-8 character from password field.
    Backspace,
    /// Clear password field and error banner (`Escape`).
    Escape,
    /// Toggle high-contrast palette (`F12`).
    ToggleHighContrast,
    /// Update Caps Lock indicator state.
    SetCapsLock(bool),
}

/// High-level action emitted by [`GreeterState::handle_key`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GreeterAction {
    /// No external IPC required.
    None,
    /// Submit selected username, selected session, and current secret buffer.
    SubmitAuth,
    /// Request a power action via `elysian-dm`.
    Power(PowerAction),
}

/// Current authentication workflow state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AuthStatus {
    /// Waiting for user input.
    #[default]
    Idle,
    /// Authentication request in flight.
    Authenticating,
    /// Credentials accepted and session launch requested.
    Accepted,
    /// Last attempt rejected with total failed attempt count.
    Rejected {
        /// Cumulative rejected attempts in this greeter lifecycle.
        attempts: u32,
    },
    /// Attempt threshold exceeded.
    LockedOut,
}

/// Accessibility state snapshot (never exposes credential bytes).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct A11ySnapshot {
    /// Active focus role string.
    pub focused_role: &'static str,
    /// Currently selected username, if any.
    pub selected_user: Option<String>,
    /// Currently selected session label, if any.
    pub selected_session: Option<String>,
    /// Masked password status text (`"empty"` or `"masked, N characters"`).
    pub password_announcement: String,
    /// High-contrast mode active flag.
    pub high_contrast: bool,
    /// Caps Lock warning active flag.
    pub caps_lock: bool,
}

/// Axis-aligned rectangle in physical pixels.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LayoutRect {
    /// Left X coordinate.
    pub x: u32,
    /// Top Y coordinate.
    pub y: u32,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
}

impl LayoutRect {
    /// Right edge (`x + width`) using saturating arithmetic.
    #[must_use]
    pub const fn right(self) -> u32 {
        self.x.saturating_add(self.width)
    }

    /// Bottom edge (`y + height`) using saturating arithmetic.
    #[must_use]
    pub const fn bottom(self) -> u32 {
        self.y.saturating_add(self.height)
    }

    /// Returns `true` when this rectangle lies strictly inside `viewport`.
    #[must_use]
    pub const fn fits_within(self, vp_w: u32, vp_h: u32) -> bool {
        self.right() <= vp_w && self.bottom() <= vp_h
    }
}

/// HiDPI physical-pixel layout for all greeter UI controls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HiDpiLayout {
    /// Viewport width in physical pixels.
    pub viewport_w: u32,
    /// Viewport height in physical pixels.
    pub viewport_h: u32,
    /// Clamped scale factor in percent (`100..=300`).
    pub scale_percent: u16,
    /// Central login card container.
    pub card: LayoutRect,
    /// Greeting/title header bar inside card.
    pub header: LayoutRect,
    /// User selector row.
    pub user_box: LayoutRect,
    /// Password entry box.
    pub password_box: LayoutRect,
    /// Primary submit button.
    pub submit_btn: LayoutRect,
    /// Session selector row.
    pub session_box: LayoutRect,
    /// Status/error message area.
    pub status_line: LayoutRect,
    /// Suspend button in power bar.
    pub power_suspend: LayoutRect,
    /// Reboot button in power bar.
    pub power_reboot: LayoutRect,
    /// Poweroff button in power bar.
    pub power_poweroff: LayoutRect,
}

const fn scale_px(logical: u32, scale_percent: u16) -> u32 {
    let num = logical.saturating_mul(scale_percent as u32);
    num / 100
}

/// Compute a safe, overflow-free HiDPI greeter layout for any viewport size.
#[must_use]
pub const fn compute_layout(viewport_w: u32, viewport_h: u32, raw_scale: u16) -> HiDpiLayout {
    let scale = if raw_scale < 100 {
        100
    } else if raw_scale > 300 {
        300
    } else {
        raw_scale
    };

    let target_card_w = scale_px(420, scale);
    let target_card_h = scale_px(380, scale);
    let margin = scale_px(16, scale);
    let max_card_w = viewport_w.saturating_sub(margin.saturating_mul(2));
    let max_card_h = viewport_h.saturating_sub(margin.saturating_mul(2));

    let card_w = if max_card_w == 0 {
        viewport_w
    } else if target_card_w < max_card_w {
        target_card_w
    } else {
        max_card_w
    };
    let card_h = if max_card_h == 0 {
        viewport_h
    } else if target_card_h < max_card_h {
        target_card_h
    } else {
        max_card_h
    };

    let card_x = (viewport_w.saturating_sub(card_w)) / 2;
    let card_y = (viewport_h.saturating_sub(card_h)) / 2;
    let pad = if scale_px(24, scale) < card_w / 10 {
        scale_px(24, scale)
    } else {
        card_w / 10
    };
    let inner_x = card_x.saturating_add(pad);
    let inner_w = card_w.saturating_sub(pad.saturating_mul(2));
    let gap = if scale_px(12, scale) < card_h / 24 {
        scale_px(12, scale)
    } else {
        card_h / 24
    };
    let row_h = if scale_px(40, scale) < card_h / 9 {
        scale_px(40, scale)
    } else {
        card_h / 9
    };

    let y0 = card_y.saturating_add(gap);
    let y1 = y0.saturating_add(row_h).saturating_add(gap);
    let y2 = y1.saturating_add(row_h).saturating_add(gap);
    let y3 = y2.saturating_add(row_h).saturating_add(gap);
    let y4 = y3.saturating_add(row_h).saturating_add(gap);
    let y5 = y4.saturating_add(row_h).saturating_add(gap);
    let y_power = card_y
        .saturating_add(card_h)
        .saturating_sub(row_h.saturating_add(gap));

    let btn_gap = gap;
    let pwr_w = inner_w.saturating_sub(btn_gap.saturating_mul(2)) / 3;

    HiDpiLayout {
        viewport_w,
        viewport_h,
        scale_percent: scale,
        card: LayoutRect {
            x: card_x,
            y: card_y,
            width: card_w,
            height: card_h,
        },
        header: LayoutRect {
            x: inner_x,
            y: y0,
            width: inner_w,
            height: row_h,
        },
        user_box: LayoutRect {
            x: inner_x,
            y: y1,
            width: inner_w,
            height: row_h,
        },
        password_box: LayoutRect {
            x: inner_x,
            y: y2,
            width: inner_w,
            height: row_h,
        },
        submit_btn: LayoutRect {
            x: inner_x,
            y: y3,
            width: inner_w,
            height: row_h,
        },
        session_box: LayoutRect {
            x: inner_x,
            y: y4,
            width: inner_w,
            height: row_h,
        },
        status_line: LayoutRect {
            x: inner_x,
            y: y5,
            width: inner_w,
            height: row_h / 2,
        },
        power_suspend: LayoutRect {
            x: inner_x,
            y: y_power,
            width: pwr_w,
            height: row_h,
        },
        power_reboot: LayoutRect {
            x: inner_x.saturating_add(pwr_w).saturating_add(btn_gap),
            y: y_power,
            width: pwr_w,
            height: row_h,
        },
        power_poweroff: LayoutRect {
            x: inner_x
                .saturating_add(pwr_w.saturating_mul(2))
                .saturating_add(btn_gap.saturating_mul(2)),
            y: y_power,
            width: pwr_w,
            height: row_h,
        },
    }
}

/// Interactive greeter UI state machine.
pub struct GreeterState {
    users: Vec<UserItem>,
    selected_user: usize,
    sessions: Vec<SessionItem>,
    selected_session: usize,
    focus: FocusTarget,
    password: SecretBuffer,
    status: AuthStatus,
    status_message: String,
    high_contrast: bool,
    caps_lock: bool,
}

impl fmt::Debug for GreeterState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GreeterState")
            .field("users", &self.users.len())
            .field("selected_user", &self.selected_user)
            .field("sessions", &self.sessions.len())
            .field("selected_session", &self.selected_session)
            .field("focus", &self.focus)
            .field("password", &self.password)
            .field("status", &self.status)
            .field("high_contrast", &self.high_contrast)
            .field("caps_lock", &self.caps_lock)
            .finish()
    }
}

fn sanitize_label(raw: &str) -> String {
    raw.chars()
        .filter(|&c| {
            let code = c as u32;
            code >= 0x20 && code != 0x7f
        })
        .take(64)
        .collect()
}

impl GreeterState {
    /// Construct a new greeter state with sanitized user and session lists.
    #[must_use]
    pub fn new(users: Vec<UserItem>, sessions: Vec<SessionItem>) -> Self {
        let clean_users: Vec<UserItem> = users
            .into_iter()
            .take(MAX_USERS)
            .map(|u| UserItem {
                username: sanitize_label(&u.username),
                display_name: sanitize_label(&u.display_name),
            })
            .collect();
        let clean_sessions: Vec<SessionItem> = sessions
            .into_iter()
            .take(MAX_SESSIONS)
            .map(|s| SessionItem {
                id: sanitize_label(&s.id),
                label: sanitize_label(&s.label),
            })
            .collect();
        Self {
            users: clean_users,
            selected_user: 0,
            sessions: clean_sessions,
            selected_session: 0,
            focus: FocusTarget::PasswordField,
            password: SecretBuffer::new(),
            status: AuthStatus::Idle,
            status_message: String::new(),
            high_contrast: false,
            caps_lock: false,
        }
    }

    /// Current focused control.
    #[must_use]
    pub const fn focus(&self) -> FocusTarget {
        self.focus
    }

    /// Current authentication status.
    #[must_use]
    pub const fn auth_status(&self) -> AuthStatus {
        self.status
    }

    /// Current non-sensitive status message.
    #[must_use]
    pub fn status_message(&self) -> &str {
        &self.status_message
    }

    /// Returns whether high-contrast mode is enabled.
    #[must_use]
    pub const fn high_contrast(&self) -> bool {
        self.high_contrast
    }

    /// Returns whether Caps Lock warning is active.
    #[must_use]
    pub const fn caps_lock(&self) -> bool {
        self.caps_lock
    }

    /// Selected user entry, if available.
    #[must_use]
    pub fn selected_user(&self) -> Option<&UserItem> {
        self.users.get(self.selected_user)
    }

    /// Selected session entry, if available.
    #[must_use]
    pub fn selected_session(&self) -> Option<&SessionItem> {
        self.sessions.get(self.selected_session)
    }

    /// Number of characters currently entered in the credential buffer.
    #[must_use]
    pub fn masked_password_len(&self) -> usize {
        self.password.char_count()
    }

    /// Borrow the raw secret buffer solely for IPC submission.
    #[must_use]
    pub const fn secret_buffer(&self) -> &SecretBuffer {
        &self.password
    }

    /// Clear the secret buffer immediately.
    pub fn clear_password(&mut self) {
        self.password.clear();
    }

    /// Record a rejected authentication attempt and wipe the credential buffer.
    pub fn record_auth_failure(&mut self, msg: &str) {
        self.password.clear();
        let next_attempts = match self.status {
            AuthStatus::Rejected { attempts } => attempts.saturating_add(1),
            _ => 1,
        };
        if next_attempts >= MAX_AUTH_ATTEMPTS {
            self.status = AuthStatus::LockedOut;
            self.status_message = "Too many attempts; please wait".to_string();
        } else {
            self.status = AuthStatus::Rejected {
                attempts: next_attempts,
            };
            self.status_message = sanitize_label(msg);
        }
    }

    /// Record accepted authentication and wipe the credential buffer.
    pub fn record_auth_success(&mut self) {
        self.password.clear();
        self.status = AuthStatus::Accepted;
        self.status_message = "Starting session".to_string();
    }

    /// Enable or disable high-contrast accessibility rendering.
    pub fn set_high_contrast(&mut self, enabled: bool) {
        self.high_contrast = enabled;
    }

    /// Process one keyboard event, returning any external IPC action required.
    pub fn handle_key(&mut self, event: KeyEvent) -> Result<GreeterAction, SecretError> {
        match event {
            KeyEvent::Tab => {
                self.focus = self.focus.next();
                Ok(GreeterAction::None)
            }
            KeyEvent::BackTab => {
                self.focus = self.focus.prev();
                Ok(GreeterAction::None)
            }
            KeyEvent::PrevItem => {
                match self.focus {
                    FocusTarget::UserSelector if !self.users.is_empty() => {
                        self.selected_user = if self.selected_user == 0 {
                            self.users.len() - 1
                        } else {
                            self.selected_user - 1
                        };
                    }
                    FocusTarget::SessionSelector if !self.sessions.is_empty() => {
                        self.selected_session = if self.selected_session == 0 {
                            self.sessions.len() - 1
                        } else {
                            self.selected_session - 1
                        };
                    }
                    _ => {}
                }
                Ok(GreeterAction::None)
            }
            KeyEvent::NextItem => {
                match self.focus {
                    FocusTarget::UserSelector if !self.users.is_empty() => {
                        self.selected_user = (self.selected_user + 1) % self.users.len();
                    }
                    FocusTarget::SessionSelector if !self.sessions.is_empty() => {
                        self.selected_session = (self.selected_session + 1) % self.sessions.len();
                    }
                    _ => {}
                }
                Ok(GreeterAction::None)
            }
            KeyEvent::Char(ch) => {
                if self.focus == FocusTarget::PasswordField && self.status != AuthStatus::LockedOut
                {
                    self.password.push_char(ch)?;
                }
                Ok(GreeterAction::None)
            }
            KeyEvent::Backspace => {
                if self.focus == FocusTarget::PasswordField {
                    self.password.pop_char();
                }
                Ok(GreeterAction::None)
            }
            KeyEvent::Escape => {
                self.password.clear();
                self.status_message.clear();
                Ok(GreeterAction::None)
            }
            KeyEvent::ToggleHighContrast => {
                self.high_contrast = !self.high_contrast;
                Ok(GreeterAction::None)
            }
            KeyEvent::SetCapsLock(on) => {
                self.caps_lock = on;
                Ok(GreeterAction::None)
            }
            KeyEvent::Activate => match self.focus {
                FocusTarget::PasswordField | FocusTarget::SubmitButton => {
                    if self.status == AuthStatus::LockedOut {
                        Ok(GreeterAction::None)
                    } else {
                        self.status = AuthStatus::Authenticating;
                        Ok(GreeterAction::SubmitAuth)
                    }
                }
                FocusTarget::PowerSuspend => Ok(GreeterAction::Power(PowerAction::Suspend)),
                FocusTarget::PowerReboot => Ok(GreeterAction::Power(PowerAction::Reboot)),
                FocusTarget::PowerPoweroff => Ok(GreeterAction::Power(PowerAction::Poweroff)),
                FocusTarget::UserSelector | FocusTarget::SessionSelector => {
                    self.focus = self.focus.next();
                    Ok(GreeterAction::None)
                }
            },
        }
    }

    /// Emit a screen-reader-safe accessibility snapshot of the UI state.
    #[must_use]
    pub fn a11y_snapshot(&self) -> A11ySnapshot {
        let count = self.masked_password_len();
        let password_announcement = if count == 0 {
            "empty".to_string()
        } else {
            format!("masked, {count} characters")
        };
        A11ySnapshot {
            focused_role: self.focus.a11y_role(),
            selected_user: self.selected_user().map(|u| u.username.clone()),
            selected_session: self.selected_session().map(|s| s.label.clone()),
            password_announcement,
            high_contrast: self.high_contrast,
            caps_lock: self.caps_lock,
        }
    }
}
