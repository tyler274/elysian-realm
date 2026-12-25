//! Pure-safe `#![forbid(unsafe_code)]` 6-step Wayland installer GUI core for
//! the Elysian Realm operating system (`DAB-683`, `Refs #40`).
//!
//! Provides:
//! - Pearlescent-white / sakura-pink / champagne-gold Elysia crystalline theme
//!   plus a WCAG AAA (`>= 7:1`) high-contrast palette verified with integer sRGB
//!   luminance math ([`theme`]).
//! - Checked HiDPI layout engine (`1280x800`, `1920x1080`, `2560x1600`,
//!   `1x`/`2x`/`3x` integer scale factors) with pairwise non-overlap and
//!   viewport-containment invariants ([`layout`]).
//! - 6-step installer state machine (`Welcome` -> `DiskSafety` -> `Encryption`
//!   -> `LayoutPlan` -> `Assistant` -> `ConfirmSummary`) with **RED LOCKED**
//!   existing-ZPool protection (`agents` 18 features, `rpool` 19 features) and
//!   strict unclickable/unconfirmable safety gates ([`state`]).
//! - Deterministic SVG, RGB PPM, TUI (`80x24` / `120x40`), and JSON manifest
//!   renderers for headless VM UX verification ([`render`]).
//! - Zero-`kani::assume` formal proofs (`kani_proofs`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod headless;
pub mod layout;
pub mod render;
pub mod state;
pub mod theme;

#[cfg(kani)]
mod kani_proofs;

pub use headless::{
    CAPACITY_POISON_32, CAPACITY_POISON_64, DeviceProbe, HeadlessError, HeadlessInstaller,
    LiveUsbStage, MAX_MIRROR_URL_LEN, MAX_PARTITIONS, MAX_VOICE_CMD_LEN, MIN_INSTALL_DISK_BYTES,
    PartitionKind, PartitionSpec, SECTOR_ALIGN_BYTES, SecureBootConfig, VoiceCommand,
    VoiceDispatchOutcome, VoiceRejectReason, ZfsPoolPlan, parse_voice_dictation, ranges_overlap,
    validate_device_probe, validate_mirror_url, validate_partition_layout,
    validate_secure_boot_config, validate_zfs_pool_plan,
};

pub use layout::{ControlId, ControlRect, Layout, Rect, Viewport};
pub use state::{
    DiskEntry, EncryptionMode, ExistingZpool, FocusAction, InputEvent, InstallStep, InstallerState,
    LockedReason, SelectionOutcome, ZpoolFeatureSummary, default_cyrene_fixture,
};
pub use theme::{Color, Palette, ThemeKind, contrast_ratio_x100, relative_luminance_x10000};
