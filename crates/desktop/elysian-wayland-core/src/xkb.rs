//! Pure-safe XKB-modeled keymap, modifier/lock tracker, and repeat state machine.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::WaylandError;

/// Maximum simultaneous pressed keys tracked by [`XkbState`].
pub const MAX_PRESSED_KEYS: usize = 32;

/// `Shift` modifier bit.
pub const MOD_SHIFT: u32 = 1 << 0;
/// `CapsLock` modifier bit.
pub const MOD_LOCK: u32 = 1 << 1;
/// `Control` modifier bit.
pub const MOD_CTRL: u32 = 1 << 2;
/// `Alt` (`Mod1`) modifier bit.
pub const MOD_ALT: u32 = 1 << 3;
/// `NumLock` (`Mod2`) modifier bit.
pub const MOD_NUM_LOCK: u32 = 1 << 4;
/// `Super` / `Logo` (`Mod4`) modifier bit.
pub const MOD_LOGO: u32 = 1 << 6;

/// Canonical XKB keysym constants.
pub const KEYSYM_NO_SYMBOL: u32 = 0;
/// Backspace keysym.
pub const KEYSYM_BACKSPACE: u32 = 0xff08;
/// Tab keysym.
pub const KEYSYM_TAB: u32 = 0xff09;
/// Return / Enter keysym.
pub const KEYSYM_RETURN: u32 = 0xff0d;
/// Escape keysym.
pub const KEYSYM_ESCAPE: u32 = 0xff1b;
/// Left Arrow keysym.
pub const KEYSYM_LEFT: u32 = 0xff51;
/// Up Arrow keysym.
pub const KEYSYM_UP: u32 = 0xff52;
/// Right Arrow keysym.
pub const KEYSYM_RIGHT: u32 = 0xff53;
/// Down Arrow keysym.
pub const KEYSYM_DOWN: u32 = 0xff54;
/// Left Shift keysym.
pub const KEYSYM_SHIFT_L: u32 = 0xffe1;
/// Right Shift keysym.
pub const KEYSYM_SHIFT_R: u32 = 0xffe2;
/// Left Control keysym.
pub const KEYSYM_CTRL_L: u32 = 0xffe3;
/// Right Control keysym.
pub const KEYSYM_CTRL_R: u32 = 0xffe4;
/// Caps Lock keysym.
pub const KEYSYM_CAPS_LOCK: u32 = 0xffe5;
/// Left Alt keysym.
pub const KEYSYM_ALT_L: u32 = 0xffe9;
/// Right Alt keysym.
pub const KEYSYM_ALT_R: u32 = 0xffea;
/// Left Super / Logo keysym.
pub const KEYSYM_SUPER_L: u32 = 0xffeb;
/// Num Lock keysym.
pub const KEYSYM_NUM_LOCK: u32 = 0xff7f;

/// Key press/release state matching `wl_keyboard.key_state`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyState {
    /// Key was released (`0`).
    Released,
    /// Key was pressed (`1`).
    Pressed,
}

/// Wayland `wl_keyboard.modifiers` state tuple.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ModifierState {
    /// Currently held modifiers.
    pub depressed: u32,
    /// Latched modifiers cleared on next non-modifier key.
    pub latched: u32,
    /// Locked modifiers (CapsLock, NumLock).
    pub locked: u32,
    /// Active layout group index.
    pub group: u32,
}

impl ModifierState {
    /// Combined effective modifier mask (`depressed | latched | locked`).
    #[must_use]
    pub const fn effective(self) -> u32 {
        self.depressed | self.latched | self.locked
    }

    /// Return `true` when Shift is active.
    #[must_use]
    pub const fn is_shift(self) -> bool {
        (self.effective() & MOD_SHIFT) != 0
    }

    /// Return `true` when Caps Lock is active.
    #[must_use]
    pub const fn is_caps_lock(self) -> bool {
        (self.effective() & MOD_LOCK) != 0
    }

    /// Return `true` when Control is active.
    #[must_use]
    pub const fn is_ctrl(self) -> bool {
        (self.effective() & MOD_CTRL) != 0
    }

    /// Return `true` when Alt is active.
    #[must_use]
    pub const fn is_alt(self) -> bool {
        (self.effective() & MOD_ALT) != 0
    }

    /// Return `true` when Super/Logo is active.
    #[must_use]
    pub const fn is_logo(self) -> bool {
        (self.effective() & MOD_LOGO) != 0
    }

    /// Return `true` when Num Lock is active.
    #[must_use]
    pub const fn is_num_lock(self) -> bool {
        (self.effective() & MOD_NUM_LOCK) != 0
    }
}

/// Key repeat parameters matching `wl_keyboard.repeat_info`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RepeatConfig {
    /// Repeat rate in characters per second (`0` disables repeat).
    pub rate_hz: u32,
    /// Delay before repeating begins in milliseconds.
    pub delay_ms: u32,
}

impl Default for RepeatConfig {
    fn default() -> Self {
        Self {
            rate_hz: 25,
            delay_ms: 400,
        }
    }
}

/// Mapping rule for one Linux evdev keycode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyBinding {
    /// Base keysym when unshifted.
    pub base: u32,
    /// Shifted keysym.
    pub shifted: u32,
    /// Modifier bit asserted while held, if any.
    pub modifier_bit: Option<u32>,
    /// Lock bit toggled on key press, if any.
    pub lock_bit: Option<u32>,
    /// True for ASCII alphabetic keys affected by CapsLock XOR Shift.
    pub alphabetic: bool,
}

impl KeyBinding {
    const fn char_key(base: char, shifted: char, alphabetic: bool) -> Self {
        Self {
            base: base as u32,
            shifted: shifted as u32,
            modifier_bit: None,
            lock_bit: None,
            alphabetic,
        }
    }

    const fn special(sym: u32) -> Self {
        Self {
            base: sym,
            shifted: sym,
            modifier_bit: None,
            lock_bit: None,
            alphabetic: false,
        }
    }

    const fn modifier(sym: u32, bit: u32) -> Self {
        Self {
            base: sym,
            shifted: sym,
            modifier_bit: Some(bit),
            lock_bit: None,
            alphabetic: false,
        }
    }

    const fn lock(sym: u32, bit: u32) -> Self {
        Self {
            base: sym,
            shifted: sym,
            modifier_bit: None,
            lock_bit: Some(bit),
            alphabetic: false,
        }
    }
}

/// Pure-safe evdev-to-keysym layout table.
#[derive(Clone, Debug, Default)]
pub struct XkbKeymap {
    bindings: BTreeMap<u32, KeyBinding>,
}

impl XkbKeymap {
    /// Construct an empty keymap.
    #[must_use]
    pub fn new() -> Self {
        Self {
            bindings: BTreeMap::new(),
        }
    }

    /// Build a standard US QWERTY keymap covering common Linux evdev codes.
    #[must_use]
    pub fn us_qwerty() -> Self {
        let mut m = Self::new();
        let rows: &[(u32, KeyBinding)] = &[
            (1, KeyBinding::special(KEYSYM_ESCAPE)),
            (2, KeyBinding::char_key('1', '!', false)),
            (3, KeyBinding::char_key('2', '@', false)),
            (4, KeyBinding::char_key('3', '#', false)),
            (5, KeyBinding::char_key('4', '$', false)),
            (6, KeyBinding::char_key('5', '%', false)),
            (7, KeyBinding::char_key('6', '^', false)),
            (8, KeyBinding::char_key('7', '&', false)),
            (9, KeyBinding::char_key('8', '*', false)),
            (10, KeyBinding::char_key('9', '(', false)),
            (11, KeyBinding::char_key('0', ')', false)),
            (12, KeyBinding::char_key('-', '_', false)),
            (13, KeyBinding::char_key('=', '+', false)),
            (14, KeyBinding::special(KEYSYM_BACKSPACE)),
            (15, KeyBinding::special(KEYSYM_TAB)),
            (16, KeyBinding::char_key('q', 'Q', true)),
            (17, KeyBinding::char_key('w', 'W', true)),
            (18, KeyBinding::char_key('e', 'E', true)),
            (19, KeyBinding::char_key('r', 'R', true)),
            (20, KeyBinding::char_key('t', 'T', true)),
            (21, KeyBinding::char_key('y', 'Y', true)),
            (22, KeyBinding::char_key('u', 'U', true)),
            (23, KeyBinding::char_key('i', 'I', true)),
            (24, KeyBinding::char_key('o', 'O', true)),
            (25, KeyBinding::char_key('p', 'P', true)),
            (26, KeyBinding::char_key('[', '{', false)),
            (27, KeyBinding::char_key(']', '}', false)),
            (28, KeyBinding::special(KEYSYM_RETURN)),
            (29, KeyBinding::modifier(KEYSYM_CTRL_L, MOD_CTRL)),
            (30, KeyBinding::char_key('a', 'A', true)),
            (31, KeyBinding::char_key('s', 'S', true)),
            (32, KeyBinding::char_key('d', 'D', true)),
            (33, KeyBinding::char_key('f', 'F', true)),
            (34, KeyBinding::char_key('g', 'G', true)),
            (35, KeyBinding::char_key('h', 'H', true)),
            (36, KeyBinding::char_key('j', 'J', true)),
            (37, KeyBinding::char_key('k', 'K', true)),
            (38, KeyBinding::char_key('l', 'L', true)),
            (39, KeyBinding::char_key(';', ':', false)),
            (40, KeyBinding::char_key('\'', '"', false)),
            (41, KeyBinding::char_key('`', '~', false)),
            (42, KeyBinding::modifier(KEYSYM_SHIFT_L, MOD_SHIFT)),
            (43, KeyBinding::char_key('\\', '|', false)),
            (44, KeyBinding::char_key('z', 'Z', true)),
            (45, KeyBinding::char_key('x', 'X', true)),
            (46, KeyBinding::char_key('c', 'C', true)),
            (47, KeyBinding::char_key('v', 'V', true)),
            (48, KeyBinding::char_key('b', 'B', true)),
            (49, KeyBinding::char_key('n', 'N', true)),
            (50, KeyBinding::char_key('m', 'M', true)),
            (51, KeyBinding::char_key(',', '<', false)),
            (52, KeyBinding::char_key('.', '>', false)),
            (53, KeyBinding::char_key('/', '?', false)),
            (54, KeyBinding::modifier(KEYSYM_SHIFT_R, MOD_SHIFT)),
            (56, KeyBinding::modifier(KEYSYM_ALT_L, MOD_ALT)),
            (57, KeyBinding::char_key(' ', ' ', false)),
            (58, KeyBinding::lock(KEYSYM_CAPS_LOCK, MOD_LOCK)),
            (69, KeyBinding::lock(KEYSYM_NUM_LOCK, MOD_NUM_LOCK)),
            (97, KeyBinding::modifier(KEYSYM_CTRL_R, MOD_CTRL)),
            (100, KeyBinding::modifier(KEYSYM_ALT_R, MOD_ALT)),
            (103, KeyBinding::special(KEYSYM_UP)),
            (105, KeyBinding::special(KEYSYM_LEFT)),
            (106, KeyBinding::special(KEYSYM_RIGHT)),
            (108, KeyBinding::special(KEYSYM_DOWN)),
            (125, KeyBinding::modifier(KEYSYM_SUPER_L, MOD_LOGO)),
        ];
        for &(code, binding) in rows {
            m.bindings.insert(code, binding);
        }
        m
    }

    /// Insert or replace a binding for `evdev_code`.
    pub fn bind(&mut self, evdev_code: u32, binding: KeyBinding) {
        self.bindings.insert(evdev_code, binding);
    }

    /// Look up the raw [`KeyBinding`] for `evdev_code`.
    #[must_use]
    pub fn binding(&self, evdev_code: u32) -> Option<KeyBinding> {
        self.bindings.get(&evdev_code).copied()
    }

    /// Translate `evdev_code` into a keysym under `mods`.
    #[must_use]
    pub fn lookup(&self, evdev_code: u32, mods: ModifierState) -> u32 {
        let Some(b) = self.bindings.get(&evdev_code) else {
            return KEYSYM_NO_SYMBOL;
        };
        let use_shifted = if b.alphabetic {
            mods.is_shift() ^ mods.is_caps_lock()
        } else {
            mods.is_shift()
        };
        if use_shifted { b.shifted } else { b.base }
    }
}

/// Output emitted by [`XkbState::process_key`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyTransition {
    /// Linux evdev keycode.
    pub evdev_code: u32,
    /// Resulting key state.
    pub state: KeyState,
    /// Resolved keysym (`0` if unmapped).
    pub keysym: u32,
    /// Updated modifier mask tuple.
    pub mods: ModifierState,
    /// True when `mods` changed during this transition.
    pub mods_changed: bool,
    /// True when a press event arrived for an already-pressed key.
    pub repeated: bool,
}

/// Stateful keyboard tracker preventing stuck modifiers and unbounded pressed sets.
#[derive(Clone, Debug)]
pub struct XkbState {
    keymap: XkbKeymap,
    pressed: BTreeSet<u32>,
    mods: ModifierState,
    repeat: RepeatConfig,
}

impl XkbState {
    /// Create a new state machine initialized with `keymap`.
    #[must_use]
    pub fn new(keymap: XkbKeymap, repeat: RepeatConfig) -> Self {
        Self {
            keymap,
            pressed: BTreeSet::new(),
            mods: ModifierState::default(),
            repeat,
        }
    }

    /// Current modifier mask state.
    #[must_use]
    pub const fn modifiers(&self) -> ModifierState {
        self.mods
    }

    /// Configured key repeat parameters.
    #[must_use]
    pub const fn repeat_config(&self) -> RepeatConfig {
        self.repeat
    }

    /// Number of currently held keys.
    #[must_use]
    pub fn pressed_count(&self) -> usize {
        self.pressed.len()
    }

    /// Clear all held keys and depressed/latched modifiers (preserves lock bits).
    pub fn reset_focus(&mut self) {
        self.pressed.clear();
        self.mods.depressed = 0;
        self.mods.latched = 0;
    }

    /// Process one evdev key transition and return resolved keysym and modifiers.
    pub fn process_key(
        &mut self,
        evdev_code: u32,
        state: KeyState,
    ) -> Result<KeyTransition, WaylandError> {
        let prev_mods = self.mods;
        let binding = self.keymap.binding(evdev_code);
        let repeated = match state {
            KeyState::Pressed => {
                if self.pressed.contains(&evdev_code) {
                    true
                } else {
                    if self.pressed.len() >= MAX_PRESSED_KEYS {
                        return Err(WaylandError::TooManyPressedKeys {
                            limit: MAX_PRESSED_KEYS,
                        });
                    }
                    self.pressed.insert(evdev_code);
                    false
                }
            }
            KeyState::Released => {
                self.pressed.remove(&evdev_code);
                false
            }
        };

        if let Some(b) = binding
            && let Some(lock_bit) = b.lock_bit
            && state == KeyState::Pressed
            && !repeated
        {
            self.mods.locked ^= lock_bit;
        }

        // Recompute depressed modifier bits from currently held keys so releasing
        // one of two Shift keys never drops MOD_SHIFT prematurely.
        let mut depressed = 0u32;
        for &code in &self.pressed {
            if let Some(bit) = self.keymap.binding(code).and_then(|b| b.modifier_bit) {
                depressed |= bit;
            }
        }
        self.mods.depressed = depressed;

        let keysym = self.keymap.lookup(evdev_code, self.mods);
        if state == KeyState::Pressed
            && !repeated
            && binding.is_some_and(|b| b.modifier_bit.is_none() && b.lock_bit.is_none())
        {
            self.mods.latched = 0;
        }

        Ok(KeyTransition {
            evdev_code,
            state,
            keysym,
            mods: self.mods,
            mods_changed: self.mods != prev_mods,
            repeated,
        })
    }
}

impl Default for XkbState {
    fn default() -> Self {
        Self::new(XkbKeymap::us_qwerty(), RepeatConfig::default())
    }
}
