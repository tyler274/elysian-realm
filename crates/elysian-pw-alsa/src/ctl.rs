//! Pure-safe ALSA CTL PipeWire module element table.

use crate::pcm::AlsaPluginError;
use alloc::string::String;
use alloc::vec::Vec;

/// Maximum mixer control elements per CTL plugin instance.
pub const ALSA_MAX_CTL_ELEMS: usize = 64;

/// Minimum linear mixer volume.
pub const ALSA_CTL_MIN_VOLUME: u32 = 0;

/// Maximum linear mixer volume (matches PulseAudio `PA_VOLUME_NORM`).
pub const ALSA_CTL_MAX_VOLUME: u32 = 65_536;

/// Single mixer control element exposed by `libasound_module_ctl_pipewire`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlsaCtlElem {
    /// Element identifier.
    pub id: u32,
    /// Human-readable control name (for example `Master`, `Capture`).
    pub name: String,
    /// Linear volume (`ALSA_CTL_MIN_VOLUME..=ALSA_CTL_MAX_VOLUME`).
    pub volume: u32,
    /// Mute switch state.
    pub muted: bool,
}

/// Bounded mixer control table.
#[derive(Debug, Clone, Default)]
pub struct AlsaCtlTable {
    elems: Vec<AlsaCtlElem>,
    next_id: u32,
}

impl AlsaCtlTable {
    /// Creates an empty control table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            elems: Vec::new(),
            next_id: 1,
        }
    }

    /// Registers a new mixer element subject to [`ALSA_MAX_CTL_ELEMS`].
    pub fn register(&mut self, name: &str) -> Result<u32, AlsaPluginError> {
        if self.elems.len() >= ALSA_MAX_CTL_ELEMS {
            return Err(AlsaPluginError::CapacityExceeded);
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.elems.push(AlsaCtlElem {
            id,
            name: String::from(name),
            volume: ALSA_CTL_MAX_VOLUME,
            muted: false,
        });
        Ok(id)
    }

    /// Sets volume for `id`, rejecting values above [`ALSA_CTL_MAX_VOLUME`].
    pub fn set_volume(&mut self, id: u32, volume: u32) -> Result<(), AlsaPluginError> {
        if volume > ALSA_CTL_MAX_VOLUME {
            return Err(AlsaPluginError::VolumeOutOfRange);
        }
        let elem = self
            .elems
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or(AlsaPluginError::NotFound)?;
        elem.volume = volume;
        Ok(())
    }

    /// Gets volume for `id`.
    pub fn get_volume(&self, id: u32) -> Result<u32, AlsaPluginError> {
        self.elems
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.volume)
            .ok_or(AlsaPluginError::NotFound)
    }

    /// Sets mute switch state for `id`.
    pub fn set_mute(&mut self, id: u32, muted: bool) -> Result<(), AlsaPluginError> {
        let elem = self
            .elems
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or(AlsaPluginError::NotFound)?;
        elem.muted = muted;
        Ok(())
    }

    /// Gets mute switch state for `id`.
    pub fn get_mute(&self, id: u32) -> Result<bool, AlsaPluginError> {
        self.elems
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.muted)
            .ok_or(AlsaPluginError::NotFound)
    }

    /// Returns registered elements.
    #[must_use]
    pub fn elems(&self) -> &[AlsaCtlElem] {
        &self.elems
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn ctl_table_volume_mute_and_bounds() {
        let mut ctl = AlsaCtlTable::new();
        let master = ctl.register("Master").expect("register");
        assert_eq!(ctl.get_volume(master), Ok(ALSA_CTL_MAX_VOLUME));
        assert_eq!(
            ctl.set_volume(master, ALSA_CTL_MAX_VOLUME + 1),
            Err(AlsaPluginError::VolumeOutOfRange)
        );
        assert_eq!(ctl.set_volume(master, 32_768), Ok(()));
        assert_eq!(ctl.get_volume(master), Ok(32_768));
        assert_eq!(ctl.set_mute(master, true), Ok(()));
        assert_eq!(ctl.get_mute(master), Ok(true));
        assert_eq!(ctl.get_volume(999), Err(AlsaPluginError::NotFound));
    }
}
