//! Honest `DAB-638` bare-metal blocker burn-down classifier.
//!
//! Separates blockers reproducible inside the `L0 -> L1 -> L2` nested lab from
//! physical hardware behaviors that strictly require bare-metal validation.

/// Honest verification disposition for a `DAB-638` blocker item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockerDisposition {
    /// Can be reproduced and regression-tested inside the nested L1/L2 lab.
    NestedLabReproducible,
    /// Strictly requires physical bare-metal silicon, buses, or power events.
    BareMetalOnly,
}

/// Representative `DAB-638` blocker categories tracked during Milestone M28.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockerClass {
    /// Nested SVM/VMX exit handling and MSR intercept policy.
    NestedSvmExit,
    /// NVMe `blkdebug` fault injection and timeout handling.
    NvmeBlkdebugChaos,
    /// PCIe surprise hot-unplug / MMIO `0xFFFF_FFFF` poison handling.
    PcieSurprisePull,
    /// `swtpm` TPM2 PCR sealing and reboot state persistence.
    SwtpmPcrLock,
    /// Multi-FS crash-consistency and journal/checkpoint replay.
    MultiFsCrashReplay,
    /// QMP socket containment and unauthorized command rejection.
    QmpFaultInjection,
    /// Physical AMD Zen 5 PMU/IBS hardware counter accuracy.
    RealZen5PmuIbs,
    /// Physical RTX 4090 BAR layout and GPUDirect P2P DMA timings.
    PhysicalRtx4090BarP2p,
    /// Physical USB3 RTL9210 bridge enumeration and UAS quirks.
    PhysicalUsb3Rtl9210,
    /// Physical Wi-Fi/BT (`0e8d:0717`) radio firmware and DMA rings.
    PhysicalWifiBtRadio,
    /// True cold power-loss capacitor discharge and flash retention.
    ColdPowerLossCapacitor,
    /// Physical display EDID/HDR/VRR link training.
    RealDisplayEdidHdr,
}

/// Classifies a `DAB-638` blocker honestly without overclaiming coverage.
#[must_use]
pub const fn classify_dab638_blocker(class: BlockerClass) -> BlockerDisposition {
    match class {
        BlockerClass::NestedSvmExit
        | BlockerClass::NvmeBlkdebugChaos
        | BlockerClass::PcieSurprisePull
        | BlockerClass::SwtpmPcrLock
        | BlockerClass::MultiFsCrashReplay
        | BlockerClass::QmpFaultInjection => BlockerDisposition::NestedLabReproducible,
        BlockerClass::RealZen5PmuIbs
        | BlockerClass::PhysicalRtx4090BarP2p
        | BlockerClass::PhysicalUsb3Rtl9210
        | BlockerClass::PhysicalWifiBtRadio
        | BlockerClass::ColdPowerLossCapacitor
        | BlockerClass::RealDisplayEdidHdr => BlockerDisposition::BareMetalOnly,
    }
}
