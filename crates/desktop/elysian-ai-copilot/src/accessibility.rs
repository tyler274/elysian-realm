//! Accessible Wayland Layer-Shell + AT-SPI2 bridge and keyboard-first command palette UX.

/// Maximum ring capacity for queued AT-SPI2 accessibility announcements.
pub const MAX_ATSPI_EVENTS: usize = 32;
/// Maximum UTF-8 bytes allowed in a command palette filter query.
pub const MAX_QUERY_BYTES: usize = 128;

/// Edge anchor for a Wayland Layer-Shell overlay surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerAnchor {
    /// Anchored to the top output edge.
    Top,
    /// Anchored to the bottom output edge.
    Bottom,
    /// Anchored to the left output edge.
    Left,
    /// Anchored to the right output edge.
    Right,
}

/// Declarative Layer-Shell surface contract for the LiveUSB co-pilot overlay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerShellSurface {
    /// Surface namespace (for example `"elysian-ai-copilot"`).
    pub namespace: String,
    /// Screen edge anchor.
    pub anchor: LayerAnchor,
    /// Integer HiDPI scale factor (`1`, `2`, or `3`).
    pub scale_factor: u8,
    /// Whether the overlay requests on-demand keyboard interactivity.
    pub keyboard_on_demand: bool,
    /// Whether WCAG AAA (`>= 7:1`) high-contrast styling is active.
    pub high_contrast_aaa: bool,
}

impl LayerShellSurface {
    /// Validate overlay metadata bounds.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.namespace.is_empty()
            && self.namespace.len() <= 64
            && (1..=3).contains(&self.scale_factor)
    }
}

/// AT-SPI2 screen-reader event emitted by the co-pilot UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtSpiEvent {
    /// Keyboard focus moved to a named control.
    FocusChanged(String),
    /// Polite spoken/braille announcement.
    Announcement(String),
    /// Live region updated (for example tool confirmation status).
    LiveRegionUpdate(String),
}

/// Bounded pure-safe AT-SPI2 event bridge.
#[derive(Debug, Default)]
pub struct AtSpiBridge {
    events: Vec<AtSpiEvent>,
}

impl AtSpiBridge {
    /// Create an empty bridge.
    #[must_use]
    pub const fn new() -> Self {
        Self { events: Vec::new() }
    }

    /// Record an event, sanitizing control bytes and bounding history length.
    pub fn emit(&mut self, event: AtSpiEvent) {
        let clean = match event {
            AtSpiEvent::FocusChanged(s) => AtSpiEvent::FocusChanged(sanitize_single_line(&s)),
            AtSpiEvent::Announcement(s) => AtSpiEvent::Announcement(sanitize_single_line(&s)),
            AtSpiEvent::LiveRegionUpdate(s) => {
                AtSpiEvent::LiveRegionUpdate(sanitize_single_line(&s))
            }
        };
        if self.events.len() == MAX_ATSPI_EVENTS {
            self.events.remove(0);
        }
        self.events.push(clean);
    }

    /// Slice of recorded events in emission order.
    #[must_use]
    pub fn events(&self) -> &[AtSpiEvent] {
        &self.events
    }
}

fn sanitize_single_line(input: &str) -> String {
    input
        .chars()
        .filter(|&c| {
            let code = c as u32;
            code >= 0x20 && code != 0x7F
        })
        .take(256)
        .collect()
}

/// Entry displayed inside the keyboard-first command palette.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaletteEntry {
    /// Stable command identifier.
    pub id: String,
    /// Human-readable label shown to screen readers and users.
    pub label: String,
    /// Keyboard shortcut hint.
    pub shortcut: String,
}

/// Bounded keyboard navigation helper shared with Kani proofs.
#[must_use]
pub const fn next_selection_index(current: usize, len: usize, down: bool) -> usize {
    if len == 0 {
        return 0;
    }
    let clamped = if current >= len { len - 1 } else { current };
    if down {
        if clamped + 1 >= len { 0 } else { clamped + 1 }
    } else if clamped == 0 {
        len - 1
    } else {
        clamped - 1
    }
}

/// Pure-safe keyboard-first Skydive-grade command palette & voice-toggle state.
#[derive(Debug, Clone)]
pub struct CommandPaletteState {
    /// Whether the palette overlay is currently visible.
    pub open: bool,
    /// Whether local voice input/output is currently active.
    pub voice_enabled: bool,
    /// Whether WCAG AAA high-contrast mode is active.
    pub high_contrast_aaa: bool,
    /// Current case-insensitive filter query.
    pub query: String,
    /// Currently highlighted index inside `filtered_indices()`.
    pub selected: usize,
    /// Registered command entries.
    pub entries: Vec<PaletteEntry>,
}

impl CommandPaletteState {
    /// Construct a closed palette populated with `entries`.
    #[must_use]
    pub fn new(entries: Vec<PaletteEntry>) -> Self {
        Self {
            open: false,
            voice_enabled: false,
            high_contrast_aaa: false,
            query: String::new(),
            selected: 0,
            entries,
        }
    }

    /// Toggle palette visibility and announce via AT-SPI2.
    pub fn toggle_open(&mut self, bridge: &mut AtSpiBridge) {
        self.open = !self.open;
        let msg = if self.open {
            "Command palette opened"
        } else {
            "Command palette closed"
        };
        bridge.emit(AtSpiEvent::Announcement(msg.to_owned()));
    }

    /// Toggle voice mode and announce via AT-SPI2.
    pub fn toggle_voice(&mut self, bridge: &mut AtSpiBridge) {
        self.voice_enabled = !self.voice_enabled;
        let msg = if self.voice_enabled {
            "Voice assistant enabled"
        } else {
            "Voice assistant muted"
        };
        bridge.emit(AtSpiEvent::LiveRegionUpdate(msg.to_owned()));
    }

    /// Toggle WCAG AAA high-contrast palette.
    pub fn toggle_high_contrast(&mut self, bridge: &mut AtSpiBridge) {
        self.high_contrast_aaa = !self.high_contrast_aaa;
        let msg = if self.high_contrast_aaa {
            "High contrast AAA enabled"
        } else {
            "Standard contrast enabled"
        };
        bridge.emit(AtSpiEvent::LiveRegionUpdate(msg.to_owned()));
    }

    /// Update the filter query (clamped to [`MAX_QUERY_BYTES`]) and reset selection safely.
    pub fn set_query(&mut self, query: &str) {
        self.query = sanitize_single_line(query)
            .chars()
            .take(MAX_QUERY_BYTES)
            .collect();
        self.selected = 0;
    }

    /// Indices of entries matching the current query.
    #[must_use]
    pub fn filtered_indices(&self) -> Vec<usize> {
        let needle = self.query.to_ascii_lowercase();
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                needle.is_empty()
                    || e.label.to_ascii_lowercase().contains(&needle)
                    || e.id.to_ascii_lowercase().contains(&needle)
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Move selection up or down with wrap-around.
    pub fn move_selection(&mut self, down: bool) {
        let len = self.filtered_indices().len();
        self.selected = next_selection_index(self.selected, len, down);
    }

    /// Currently highlighted entry, if any.
    #[must_use]
    pub fn selected_entry(&self) -> Option<&PaletteEntry> {
        let indices = self.filtered_indices();
        let idx = indices.get(self.selected).copied()?;
        self.entries.get(idx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palette_navigation_filtering_and_atspi_bridge() {
        let surface = LayerShellSurface {
            namespace: "elysian-ai-copilot".to_owned(),
            anchor: LayerAnchor::Top,
            scale_factor: 2,
            keyboard_on_demand: true,
            high_contrast_aaa: true,
        };
        assert!(surface.is_valid());

        let mut bridge = AtSpiBridge::new();
        let mut palette = CommandPaletteState::new(vec![
            PaletteEntry {
                id: "mcp-nixos".to_owned(),
                label: "Query NixOS options".to_owned(),
                shortcut: "Ctrl+K N".to_owned(),
            },
            PaletteEntry {
                id: "elysian-rebuild".to_owned(),
                label: "Plan system rebuild".to_owned(),
                shortcut: "Ctrl+K R".to_owned(),
            },
            PaletteEntry {
                id: "elysian-zfs-rollback".to_owned(),
                label: "Inspect ZFS rollback".to_owned(),
                shortcut: "Ctrl+K Z".to_owned(),
            },
        ]);

        palette.toggle_open(&mut bridge);
        palette.toggle_voice(&mut bridge);
        palette.toggle_high_contrast(&mut bridge);
        assert!(palette.open && palette.voice_enabled && palette.high_contrast_aaa);
        assert_eq!(bridge.events().len(), 3);

        palette.move_selection(false);
        assert_eq!(
            palette.selected_entry().map(|e| e.id.as_str()),
            Some("elysian-zfs-rollback")
        );
        palette.set_query("rebuild\x1b[31m");
        assert_eq!(palette.filtered_indices().len(), 0);
        palette.set_query("rebuild");
        assert_eq!(
            palette.selected_entry().map(|e| e.id.as_str()),
            Some("elysian-rebuild")
        );
    }
}
