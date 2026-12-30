//! Exact OpenZFS 2.3+ feature flag registry and reference pool profiles
//! (`agents` 18 features, `rpool` 19 features).

/// Canonical OpenZFS pool feature identifiers tracked by the compatibility gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FeatureId {
    /// `com.delphix:empty_bpobj`
    EmptyBpobj = 0,
    /// `org.illumos:lz4_compress`
    Lz4Compress = 1,
    /// `com.delphix:spacemap_histogram`
    SpacemapHistogram = 2,
    /// `com.delphix:enabled_txg`
    EnabledTxg = 3,
    /// `com.delphix:hole_birth`
    HoleBirth = 4,
    /// `com.delphix:extensible_dataset`
    ExtensibleDataset = 5,
    /// `com.delphix:embedded_data`
    EmbeddedData = 6,
    /// `org.zfsonlinux:userobj_accounting`
    UserobjAccounting = 7,
    /// `com.datto:encryption` (for-write parity gated)
    Encryption = 8,
    /// `org.zfsonlinux:project_quota`
    ProjectQuota = 9,
    /// `com.delphix:spacemap_v2`
    SpacemapV2 = 10,
    /// `com.delphix:log_spacemap` (for-write parity gated)
    LogSpacemap = 11,
    /// `org.freebsd:zstd_compress`
    ZstdCompress = 12,
    /// `org.openzfs:zilsaxattr` (for-write parity gated)
    Zilsaxattr = 13,
    /// `com.delphix:head_errlog` (for-write parity gated)
    HeadErrlog = 14,
    /// `com.fudosecurity:block_cloning` (for-write parity gated)
    BlockCloning = 15,
    /// `com.klarasystems:vdev_zaps_v2` (for-write parity gated)
    VdevZapsV2 = 16,
    /// `com.truenas:block_cloning_endian` (for-write parity gated)
    BlockCloningEndian = 17,
    /// `org.zfsonlinux:large_dnode` (for-write parity gated)
    LargeDnode = 18,
}

impl FeatureId {
    /// Returns the single-bit mask representing this feature inside [`FeatureBitmask`].
    #[must_use]
    pub const fn bit(self) -> u32 {
        1u32 << (self as u8)
    }

    /// Returns the full metadata entry from [`ALL_KNOWN_FEATURES`].
    #[must_use]
    pub const fn info(self) -> &'static ZfsFeatureInfo {
        &ALL_KNOWN_FEATURES[self as usize]
    }
}

/// Compact bitset over [`FeatureId`] values (zero allocation, `u32`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeatureBitmask(pub u32);

impl FeatureBitmask {
    /// Empty bitset with no active features.
    pub const EMPTY: Self = Self(0);

    /// Builds a bitset from a slice of [`FeatureId`] entries.
    #[must_use]
    pub const fn from_slice(features: &[FeatureId]) -> Self {
        let mut mask = 0u32;
        let mut i = 0;
        while i < features.len() {
            mask |= features[i].bit();
            i += 1;
        }
        Self(mask)
    }

    /// Returns `true` when `id` is set in this mask.
    #[must_use]
    pub const fn contains(self, id: FeatureId) -> bool {
        (self.0 & id.bit()) != 0
    }

    /// Inserts `id` into this mask.
    #[must_use]
    pub const fn with(self, id: FeatureId) -> Self {
        Self(self.0 | id.bit())
    }

    /// Returns the bitwise intersection of two masks.
    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Returns `true` when no bits are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Number of active known features in this mask.
    #[must_use]
    pub const fn count(self) -> u32 {
        (self.0 & ALL_KNOWN_FEATURES_MASK).count_ones()
    }
}

/// Verified Elysia-ZFS implementation parity for one OpenZFS feature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeatureParity {
    /// Both read and write paths have verified on-disk parity.
    VerifiedReadWrite,
    /// Read path is supported; write path must remain refused until parity lands.
    ReadOnlyOnly,
    /// Neither read nor write path is implemented.
    Unsupported,
}

/// Complete OpenZFS feature flag descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZfsFeatureInfo {
    /// Internal enum identifier.
    pub id: FeatureId,
    /// OpenZFS short property name (suffix after `feature@`).
    pub short_name: &'static str,
    /// Reverse-DNS feature GUID stored in MOS `features_for_read` / `features_for_write`.
    pub guid: &'static str,
    /// OpenZFS `ZFEATURE_FLAG_READONLY_COMPAT` flag.
    pub read_only_compatible: bool,
    /// True when Elysia strictly gates read-write mount on verified parity for this feature.
    pub requires_for_write_gate: bool,
    /// Current verified parity level in Elysia-ZFS.
    pub elysia_parity: FeatureParity,
    /// Concise feature description.
    pub summary: &'static str,
}

/// Mask of all 19 canonical features tracked in [`ALL_KNOWN_FEATURES`].
pub const ALL_KNOWN_FEATURES_MASK: u32 = (1u32 << 19) - 1;

/// Exact bitmask of the 8 `for_write`-gated features requiring verified RW parity.
pub const FOR_WRITE_GATE_MASK: u32 = FeatureId::BlockCloning.bit()
    | FeatureId::BlockCloningEndian.bit()
    | FeatureId::Zilsaxattr.bit()
    | FeatureId::LogSpacemap.bit()
    | FeatureId::LargeDnode.bit()
    | FeatureId::VdevZapsV2.bit()
    | FeatureId::HeadErrlog.bit()
    | FeatureId::Encryption.bit();

/// Complete OpenZFS 2.3+ feature registry covering every active feature on Cyrene.
pub const ALL_KNOWN_FEATURES: [ZfsFeatureInfo; 19] = [
    ZfsFeatureInfo {
        id: FeatureId::EmptyBpobj,
        short_name: "empty_bpobj",
        guid: "com.delphix:empty_bpobj",
        read_only_compatible: true,
        requires_for_write_gate: false,
        elysia_parity: FeatureParity::VerifiedReadWrite,
        summary: "Stores empty snapshot bpobj references without allocating an object.",
    },
    ZfsFeatureInfo {
        id: FeatureId::Lz4Compress,
        short_name: "lz4_compress",
        guid: "org.illumos:lz4_compress",
        read_only_compatible: false,
        requires_for_write_gate: false,
        elysia_parity: FeatureParity::VerifiedReadWrite,
        summary: "LZ4 block compression algorithm.",
    },
    ZfsFeatureInfo {
        id: FeatureId::SpacemapHistogram,
        short_name: "spacemap_histogram",
        guid: "com.delphix:spacemap_histogram",
        read_only_compatible: true,
        requires_for_write_gate: false,
        elysia_parity: FeatureParity::VerifiedReadWrite,
        summary: "Tracks free-space size histograms in spacemaps.",
    },
    ZfsFeatureInfo {
        id: FeatureId::EnabledTxg,
        short_name: "enabled_txg",
        guid: "com.delphix:enabled_txg",
        read_only_compatible: true,
        requires_for_write_gate: false,
        elysia_parity: FeatureParity::VerifiedReadWrite,
        summary: "Records the TXG in which each feature was enabled.",
    },
    ZfsFeatureInfo {
        id: FeatureId::HoleBirth,
        short_name: "hole_birth",
        guid: "com.delphix:hole_birth",
        read_only_compatible: false,
        requires_for_write_gate: false,
        elysia_parity: FeatureParity::VerifiedReadWrite,
        summary: "Tracks hole birth TXG for accurate incremental send.",
    },
    ZfsFeatureInfo {
        id: FeatureId::ExtensibleDataset,
        short_name: "extensible_dataset",
        guid: "com.delphix:extensible_dataset",
        read_only_compatible: false,
        requires_for_write_gate: false,
        elysia_parity: FeatureParity::VerifiedReadWrite,
        summary: "Extensible per-dataset ZAP metadata.",
    },
    ZfsFeatureInfo {
        id: FeatureId::EmbeddedData,
        short_name: "embedded_data",
        guid: "com.delphix:embedded_data",
        read_only_compatible: false,
        requires_for_write_gate: false,
        elysia_parity: FeatureParity::VerifiedReadWrite,
        summary: "Stores small compressed blocks directly inside block pointers.",
    },
    ZfsFeatureInfo {
        id: FeatureId::UserobjAccounting,
        short_name: "userobj_accounting",
        guid: "org.zfsonlinux:userobj_accounting",
        read_only_compatible: true,
        requires_for_write_gate: false,
        elysia_parity: FeatureParity::VerifiedReadWrite,
        summary: "Tracks per-UID/GID object counts.",
    },
    ZfsFeatureInfo {
        id: FeatureId::Encryption,
        short_name: "encryption",
        guid: "com.datto:encryption",
        read_only_compatible: false,
        requires_for_write_gate: true,
        elysia_parity: FeatureParity::ReadOnlyOnly,
        summary: "Native dataset AES-256-GCM encryption (raw key and passphrase).",
    },
    ZfsFeatureInfo {
        id: FeatureId::ProjectQuota,
        short_name: "project_quota",
        guid: "org.zfsonlinux:project_quota",
        read_only_compatible: true,
        requires_for_write_gate: false,
        elysia_parity: FeatureParity::VerifiedReadWrite,
        summary: "Project ID space and object accounting.",
    },
    ZfsFeatureInfo {
        id: FeatureId::SpacemapV2,
        short_name: "spacemap_v2",
        guid: "com.delphix:spacemap_v2",
        read_only_compatible: true,
        requires_for_write_gate: false,
        elysia_parity: FeatureParity::VerifiedReadWrite,
        summary: "Two-word spacemap encoding for large vdevs.",
    },
    ZfsFeatureInfo {
        id: FeatureId::LogSpacemap,
        short_name: "log_spacemap",
        guid: "com.delphix:log_spacemap",
        read_only_compatible: true,
        requires_for_write_gate: true,
        elysia_parity: FeatureParity::ReadOnlyOnly,
        summary: "Per-TXG metaslab change log spacemap.",
    },
    ZfsFeatureInfo {
        id: FeatureId::ZstdCompress,
        short_name: "zstd_compress",
        guid: "org.freebsd:zstd_compress",
        read_only_compatible: false,
        requires_for_write_gate: false,
        elysia_parity: FeatureParity::VerifiedReadWrite,
        summary: "ZSTD block compression algorithm.",
    },
    ZfsFeatureInfo {
        id: FeatureId::Zilsaxattr,
        short_name: "zilsaxattr",
        guid: "org.openzfs:zilsaxattr",
        read_only_compatible: true,
        requires_for_write_gate: true,
        elysia_parity: FeatureParity::ReadOnlyOnly,
        summary: "Logs xattr=sa extended attributes inside the ZIL.",
    },
    ZfsFeatureInfo {
        id: FeatureId::HeadErrlog,
        short_name: "head_errlog",
        guid: "com.delphix:head_errlog",
        read_only_compatible: false,
        requires_for_write_gate: true,
        elysia_parity: FeatureParity::ReadOnlyOnly,
        summary: "Per-dataset on-disk head error log format.",
    },
    ZfsFeatureInfo {
        id: FeatureId::BlockCloning,
        short_name: "block_cloning",
        guid: "com.fudosecurity:block_cloning",
        read_only_compatible: true,
        requires_for_write_gate: true,
        elysia_parity: FeatureParity::ReadOnlyOnly,
        summary: "Block Reference Table (BRT) copy-on-write cloning.",
    },
    ZfsFeatureInfo {
        id: FeatureId::VdevZapsV2,
        short_name: "vdev_zaps_v2",
        guid: "com.klarasystems:vdev_zaps_v2",
        read_only_compatible: false,
        requires_for_write_gate: true,
        elysia_parity: FeatureParity::ReadOnlyOnly,
        summary: "Creates root vdev ZAP metadata object.",
    },
    ZfsFeatureInfo {
        id: FeatureId::BlockCloningEndian,
        short_name: "block_cloning_endian",
        guid: "com.truenas:block_cloning_endian",
        read_only_compatible: true,
        requires_for_write_gate: true,
        elysia_parity: FeatureParity::ReadOnlyOnly,
        summary: "Fixes BRT ZAP entry endianness for cross-architecture safety.",
    },
    ZfsFeatureInfo {
        id: FeatureId::LargeDnode,
        short_name: "large_dnode",
        guid: "org.zfsonlinux:large_dnode",
        read_only_compatible: false,
        requires_for_write_gate: true,
        elysia_parity: FeatureParity::ReadOnlyOnly,
        summary: "Variable-size dnodes larger than 512 bytes.",
    },
];

/// Exact 18 active features observed on Cyrene's `agents` pool.
pub const CYRENE_AGENTS_FEATURES: [FeatureId; 18] = [
    FeatureId::EmptyBpobj,
    FeatureId::Lz4Compress,
    FeatureId::SpacemapHistogram,
    FeatureId::EnabledTxg,
    FeatureId::HoleBirth,
    FeatureId::ExtensibleDataset,
    FeatureId::EmbeddedData,
    FeatureId::UserobjAccounting,
    FeatureId::Encryption,
    FeatureId::ProjectQuota,
    FeatureId::SpacemapV2,
    FeatureId::LogSpacemap,
    FeatureId::ZstdCompress,
    FeatureId::Zilsaxattr,
    FeatureId::HeadErrlog,
    FeatureId::BlockCloning,
    FeatureId::VdevZapsV2,
    FeatureId::BlockCloningEndian,
];

/// Exact 19 active features observed on Cyrene's `rpool` mirror (`agents` 18 + `large_dnode`).
pub const CYRENE_RPOOL_FEATURES: [FeatureId; 19] = [
    FeatureId::EmptyBpobj,
    FeatureId::Lz4Compress,
    FeatureId::SpacemapHistogram,
    FeatureId::EnabledTxg,
    FeatureId::HoleBirth,
    FeatureId::ExtensibleDataset,
    FeatureId::EmbeddedData,
    FeatureId::UserobjAccounting,
    FeatureId::Encryption,
    FeatureId::ProjectQuota,
    FeatureId::SpacemapV2,
    FeatureId::LogSpacemap,
    FeatureId::ZstdCompress,
    FeatureId::Zilsaxattr,
    FeatureId::HeadErrlog,
    FeatureId::BlockCloning,
    FeatureId::VdevZapsV2,
    FeatureId::BlockCloningEndian,
    FeatureId::LargeDnode,
];

/// Static metadata snapshot describing a known real-world OpenZFS pool layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolProfile {
    /// Pool name (`agents`, `rpool`).
    pub name: &'static str,
    /// Number of vdev legs (`1` single NVMe, `2` mirror).
    pub vdev_count: u8,
    /// True when the pool uses a 2-way mirror top-level vdev.
    pub is_mirror: bool,
    /// Configured `ashift` (`12` for 4 KiB sectors).
    pub ashift: u8,
    /// True when `autotrim=on`.
    pub autotrim: bool,
    /// Primary dataset compression label.
    pub compression: &'static str,
    /// Encryption summary (`aes-256-gcm/raw` or `aes-256-gcm/passphrase`).
    pub encryption_summary: &'static str,
    /// Active feature bitmask.
    pub active_features: FeatureBitmask,
}

/// Read-only ground-truth profile for Cyrene's `agents` pool (18 active features).
pub const CYRENE_AGENTS_PROFILE: PoolProfile = PoolProfile {
    name: "agents",
    vdev_count: 1,
    is_mirror: false,
    ashift: 12,
    autotrim: true,
    compression: "zstd",
    encryption_summary: "mixed: off + agents/coda aes-256-gcm/raw",
    active_features: FeatureBitmask::from_slice(&CYRENE_AGENTS_FEATURES),
};

/// Read-only ground-truth profile for Cyrene's `rpool` mirror (19 active features).
pub const CYRENE_RPOOL_PROFILE: PoolProfile = PoolProfile {
    name: "rpool",
    vdev_count: 2,
    is_mirror: true,
    ashift: 12,
    autotrim: true,
    compression: "zstd",
    encryption_summary: "root aes-256-gcm/passphrase + rpool/swap zle zvol",
    active_features: FeatureBitmask::from_slice(&CYRENE_RPOOL_FEATURES),
};

/// Looks up a canonical feature by short name (`"block_cloning"`),
/// `feature@<name>`, or full GUID (`"com.fudosecurity:block_cloning"`).
#[must_use]
pub fn find_feature_by_name(raw: &str) -> Option<&'static ZfsFeatureInfo> {
    let trimmed = raw.strip_prefix("feature@").unwrap_or(raw);
    ALL_KNOWN_FEATURES
        .iter()
        .find(|f| f.short_name == trimmed || f.guid == trimmed)
}
