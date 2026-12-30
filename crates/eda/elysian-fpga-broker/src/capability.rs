//! Accelerator core capability descriptors, resource budgets, and lease
//! tokens for `elysian-fpga-broker`.

/// Maximum number of concurrent active capability leases tracked by the broker.
pub const MAX_ACTIVE_LEASES: usize = 16;

/// Maximum permitted capability lease duration in monotonic ticks.
pub const MAX_LEASE_TICKS: u64 = 60_000;

/// Physical fabric transport class managed by the broker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BrokerTransportKind {
    /// Discrete PCIe BAR endpoint.
    PcieBar = 0,
    /// Discrete CXL FlexBus endpoint (Type-2 / Type-3).
    CxlFlexBus = 1,
    /// USB-JTAG debug/configuration adapter.
    UsbJtag = 2,
}

/// Functional class of a dynamically loaded FPGA accelerator core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AccelCoreKind {
    /// AV1/HEVC video codec offload core.
    VideoCodec = 0,
    /// AI vision / ISP pipeline core.
    VisionIsp = 1,
    /// AI audio / Voicebox DSP pipeline core.
    AudioDsp = 2,
    /// Wire-rate networking / firewall offload core.
    NetFirewall = 3,
    /// ZFS / crypto acceleration core (BLAKE3/AES-GCM/LZ4).
    ZfsCrypto = 4,
    /// Custom user-synthesized accelerator core.
    Custom = 5,
}

/// Checked FPGA fabric resource budget (LUTs, BRAM tiles, DSP slices).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FabricBudget {
    /// Lookup tables required or available.
    pub luts: u32,
    /// Block RAM tiles required or available.
    pub bram_tiles: u32,
    /// DSP slices required or available.
    pub dsp_slices: u32,
}

impl FabricBudget {
    /// Zero resource budget.
    pub const ZERO: Self = Self {
        luts: 0,
        bram_tiles: 0,
        dsp_slices: 0,
    };

    /// Returns `true` if `self` can satisfy `req` without underflow.
    #[must_use]
    pub const fn can_fit(&self, req: &Self) -> bool {
        self.luts >= req.luts
            && self.bram_tiles >= req.bram_tiles
            && self.dsp_slices >= req.dsp_slices
    }

    /// Reserves `req` from `self`, returning `None` if insufficient capacity.
    #[must_use]
    pub const fn checked_sub(&self, req: &Self) -> Option<Self> {
        let Some(luts) = self.luts.checked_sub(req.luts) else {
            return None;
        };
        let Some(bram_tiles) = self.bram_tiles.checked_sub(req.bram_tiles) else {
            return None;
        };
        let Some(dsp_slices) = self.dsp_slices.checked_sub(req.dsp_slices) else {
            return None;
        };
        Some(Self {
            luts,
            bram_tiles,
            dsp_slices,
        })
    }

    /// Releases `req` back into `self`, rejecting arithmetic overflow.
    #[must_use]
    pub const fn checked_add(&self, req: &Self) -> Option<Self> {
        let Some(luts) = self.luts.checked_add(req.luts) else {
            return None;
        };
        let Some(bram_tiles) = self.bram_tiles.checked_add(req.bram_tiles) else {
            return None;
        };
        let Some(dsp_slices) = self.dsp_slices.checked_add(req.dsp_slices) else {
            return None;
        };
        Some(Self {
            luts,
            bram_tiles,
            dsp_slices,
        })
    }
}

/// Capability descriptor for a signed dynamic accelerator core bitstream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreCapability {
    /// Non-zero stable core identifier.
    pub core_id: u32,
    /// Functional accelerator class.
    pub kind: AccelCoreKind,
    /// Fabric resources required to instantiate this core in a PR slot.
    pub budget: FabricBudget,
    /// Minimum anti-rollback epoch required by this core image.
    pub anti_rollback_epoch: u64,
    /// Truncated SHA-384/Ed25519 measurement tag (first 16 bytes for slot tracking).
    pub digest_tag: [u8; 16],
    /// `true` if the core performs DMA and strictly requires IOMMU isolation.
    pub requires_iommu: bool,
}

impl CoreCapability {
    /// Validates basic structural invariants of this capability descriptor.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.core_id != 0
            && (self.budget.luts > 0 || self.budget.bram_tiles > 0 || self.budget.dsp_slices > 0)
    }
}

/// Issued capability lease binding a tenant to a PR/DFX slot and IOMMU domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilityLease {
    /// Monotonic non-zero lease generation token.
    pub generation: u64,
    /// PR/DFX slot index holding the leased core.
    pub slot_id: u8,
    /// Non-zero tenant identifier.
    pub tenant_id: u32,
    /// Bound IOMMU domain ID (`0` only when `requires_iommu == false`).
    pub domain_id: u32,
    /// Scheduling priority (`0` lowest, `u8::MAX` highest).
    pub priority: u8,
    /// Expiration timestamp in monotonic ticks.
    pub expires_tick: u64,
    /// Core capability granted by this lease.
    pub capability: CoreCapability,
}
