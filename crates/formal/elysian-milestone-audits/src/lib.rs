//! Consolidated pure-safe Purple-Team security and license-isolation audit
//! harnesses for Milestones `M32`, `M34`-`M38`, and `M49`-`M51` (`DAB-3494`,
//! `M63.2`; strict separation of duties per `DAB-1213`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

/// Milestone M32 live nested-SVM escape, virtiofsd RO CAS, and auth isolation audit.
pub mod m32;
/// Milestone M34 multi-hop VFIO, nested AMD-Vi vIOMMU, and control-plane isolation audit.
pub mod m34;
/// Milestone M35 security audit checks and absorbing latch.
pub mod m35;
/// Milestone M36 DRM atomic/syncobj, Wine/Proton/KVM MMIO, and RT-Audio audit.
pub mod m36;
/// Milestone M37 PipeWire/JACK audio stack and ALSA mmap ring audit.
pub mod m37;
/// Milestone M38 PipeWire/JACK C-ABI drop-ins and PulseAudio/ALSA compat audit.
pub mod m38;
/// Milestone M49 `elysian-sys`, ABI facades, and app-corpus license/security audit.
pub mod m49;
/// Milestone M50 cross-ISA/UEFI soundness and clean-cache `antt-core` audit.
pub mod m50;
/// Milestone M51 RV64GC/Sv39-Sv57/PMP/RVV and `simpipe-oracle` audit.
pub mod m51;
