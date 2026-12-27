//! Pure-safe `#![no_std]` (`+ alloc`) in-memory read-only **GPT + FAT32** seed
//! disk synthesizer replacing QEMU `fat:ro:` MBR/FAT16 `vvfat` (`M46.1`,
//! `DAB-1943`).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod crc32;
pub mod policy;
pub mod seal;
pub mod synth;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use crc32::crc32_ieee;
pub use policy::{
    MAX_AUTHORIZED_KEYS_BYTES, MAX_ENTRY_BYTES, MAX_IMAGE_BYTES, MAX_SEED_ENTRIES,
    MIN_FAT32_DATA_CLUSTERS, SeedEntry, SeedEntryKind, SeedError, validate_authorized_keys,
    validate_dos_short_name,
};
pub use seal::{AtomicSeedSeal, SeedSealState};
pub use synth::{
    BACKUP_GPT_ENTRIES_LBA, BACKUP_GPT_HEADER_LBA, FAT32_DATA_CLUSTERS, FAT32_NUM_FATS,
    FAT32_RESERVED_SECTORS, FAT32_SECTORS_PER_CLUSTER, FAT32_SECTORS_PER_FAT, FIRST_USABLE_LBA,
    LAST_USABLE_LBA, PARTITION_END_LBA, PARTITION_SECTORS, PARTITION_START_LBA,
    PRIMARY_GPT_ENTRIES_LBA, PRIMARY_GPT_HEADER_LBA, SECTOR_SIZE, SeedDiskBuilder, SeedDiskImage,
    TOTAL_DISK_SECTORS,
};
