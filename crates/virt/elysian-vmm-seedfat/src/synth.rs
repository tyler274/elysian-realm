//! In-memory read-only **GPT + FAT32** disk synthesizer replacing QEMU
//! `fat:ro:` MBR/FAT16 `vvfat` (`M46.1`, `DAB-1943`).
//!
//! Geometry produces a strictly compliant FAT32 partition (`65,536` data
//! clusters >= `65,525`), protective MBR at LBA `0`, CRC32-verified primary and
//! backup GPT headers and entry arrays, FAT32 BPB + FSInfo + backup boot sector,
//! two mirrored FAT32 tables, and root directory entries at cluster `2`.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::crc32::crc32_ieee;
use crate::policy::{MAX_IMAGE_BYTES, MAX_SEED_ENTRIES, SeedEntry, SeedError};
use crate::seal::AtomicSeedSeal;

/// Sector size in bytes.
pub const SECTOR_SIZE: usize = 512;

/// Primary GPT header LBA.
pub const PRIMARY_GPT_HEADER_LBA: u64 = 1;

/// Primary GPT partition entry array start LBA (32 sectors, 128 entries x 128B).
pub const PRIMARY_GPT_ENTRIES_LBA: u64 = 2;

/// First usable LBA after primary GPT headers and entry array.
pub const FIRST_USABLE_LBA: u64 = 34;

/// 1 MiB-aligned start LBA of the FAT32 seed partition.
pub const PARTITION_START_LBA: u64 = 2048;

/// Number of reserved sectors inside the FAT32 partition.
pub const FAT32_RESERVED_SECTORS: u32 = 32;

/// Number of mirrored FAT tables.
pub const FAT32_NUM_FATS: u32 = 2;

/// Sectors per cluster (`1` sector = 512B/cluster).
pub const FAT32_SECTORS_PER_CLUSTER: u32 = 1;

/// Total FAT32 data clusters (`>= 65,525`, strictly FAT32).
pub const FAT32_DATA_CLUSTERS: u32 = 65_536;

/// Sectors per FAT table: `ceil((65_536 + 2) * 4 / 512) = 513`.
pub const FAT32_SECTORS_PER_FAT: u32 = 513;

/// Total sectors in the FAT32 partition (`32 + 2*513 + 65_536 = 66_594`).
pub const PARTITION_SECTORS: u64 = (FAT32_RESERVED_SECTORS as u64)
    + (FAT32_NUM_FATS as u64) * (FAT32_SECTORS_PER_FAT as u64)
    + (FAT32_DATA_CLUSTERS as u64);

/// Inclusive last LBA of the FAT32 partition.
pub const PARTITION_END_LBA: u64 = PARTITION_START_LBA + PARTITION_SECTORS - 1;

/// Last usable LBA before the backup GPT entry array.
pub const LAST_USABLE_LBA: u64 = PARTITION_END_LBA;

/// Backup GPT partition entry array start LBA (32 sectors).
pub const BACKUP_GPT_ENTRIES_LBA: u64 = LAST_USABLE_LBA + 1;

/// Backup GPT header LBA (final sector of the synthesized disk).
pub const BACKUP_GPT_HEADER_LBA: u64 = BACKUP_GPT_ENTRIES_LBA + 32;

/// Total disk size in 512-byte sectors (`68_675` = `35,161,600` bytes).
pub const TOTAL_DISK_SECTORS: u64 = BACKUP_GPT_HEADER_LBA + 1;

/// Microsoft Basic Data Partition Type GUID (`EBD0A0A2-B9E5-4433-87C0-68B6B72699C7`)
/// encoded in GPT mixed-endian layout.
const BASIC_DATA_GUID: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
];

/// Fixed deterministic disk GUID for reproducible synthesis.
const DEFAULT_DISK_GUID: [u8; 16] = [
    0x45, 0x4C, 0x59, 0x53, 0x49, 0x41, 0x4E, 0x4D, 0x34, 0x36, 0x31, 0x53, 0x45, 0x45, 0x44, 0x01,
];

/// Fixed deterministic partition GUID for reproducible synthesis.
const DEFAULT_PART_GUID: [u8; 16] = [
    0x45, 0x4C, 0x59, 0x53, 0x49, 0x41, 0x4E, 0x50, 0x34, 0x36, 0x31, 0x53, 0x45, 0x45, 0x44, 0x02,
];

const FAT32_ROOT_CLUSTER: u32 = 2;
const FAT32_EOC: u32 = 0x0FFF_FFFF;

/// Verifies disk geometry stays overflow-free, FAT32-compliant, and under
/// [`MAX_IMAGE_BYTES`].
#[must_use]
pub const fn geometry_is_valid() -> bool {
    let total_bytes = TOTAL_DISK_SECTORS.checked_mul(SECTOR_SIZE as u64);
    let Some(bytes) = total_bytes else {
        return false;
    };
    let fat_bytes = (FAT32_DATA_CLUSTERS as u64 + 2) * 4;
    let fat_capacity = (FAT32_SECTORS_PER_FAT as u64) * (SECTOR_SIZE as u64);
    FAT32_DATA_CLUSTERS >= 65_525
        && fat_bytes <= fat_capacity
        && PARTITION_START_LBA >= FIRST_USABLE_LBA
        && PARTITION_END_LBA <= LAST_USABLE_LBA
        && BACKUP_GPT_ENTRIES_LBA > LAST_USABLE_LBA
        && bytes <= MAX_IMAGE_BYTES as u64
}

/// Builder for a validated, sealed, read-only [`SeedDiskImage`].
pub struct SeedDiskBuilder {
    volume_label: [u8; 11],
    entries: Vec<SeedEntry>,
}

impl Default for SeedDiskBuilder {
    fn default() -> Self {
        Self::new(*b"ELYSIANSEED")
    }
}

impl SeedDiskBuilder {
    /// Creates a new builder with an 11-byte uppercase ASCII volume label.
    #[must_use]
    pub const fn new(volume_label: [u8; 11]) -> Self {
        Self {
            volume_label,
            entries: Vec::new(),
        }
    }

    /// Appends a validated [`SeedEntry`], enforcing [`MAX_SEED_ENTRIES`] and
    /// unique 8.3 DOS short names.
    pub fn add_entry(mut self, entry: SeedEntry) -> Result<Self, SeedError> {
        if self.entries.len() >= MAX_SEED_ENTRIES {
            return Err(SeedError::TooManyEntries);
        }
        if self
            .entries
            .iter()
            .any(|existing| existing.dos_name == entry.dos_name)
        {
            return Err(SeedError::DuplicateEntryName);
        }
        self.entries.push(entry);
        Ok(self)
    }

    /// Synthesizes and seals the sparse, read-only GPT + FAT32 disk image.
    pub fn build(self) -> Result<SeedDiskImage, SeedError> {
        if !geometry_is_valid() {
            return Err(SeedError::ImageTooLarge);
        }
        let mut sectors = BTreeMap::new();
        write_protective_mbr(&mut sectors);
        let entry_array = build_gpt_entry_array();
        let entries_crc = crc32_ieee(&entry_array);
        write_gpt_entries(&mut sectors, PRIMARY_GPT_ENTRIES_LBA, &entry_array);
        write_gpt_entries(&mut sectors, BACKUP_GPT_ENTRIES_LBA, &entry_array);
        write_gpt_header(
            &mut sectors,
            PRIMARY_GPT_HEADER_LBA,
            BACKUP_GPT_HEADER_LBA,
            PRIMARY_GPT_ENTRIES_LBA,
            entries_crc,
        );
        write_gpt_header(
            &mut sectors,
            BACKUP_GPT_HEADER_LBA,
            PRIMARY_GPT_HEADER_LBA,
            BACKUP_GPT_ENTRIES_LBA,
            entries_crc,
        );
        write_fat32_volume(&mut sectors, self.volume_label, &self.entries)?;

        Ok(SeedDiskImage {
            sectors,
            total_sectors: TOTAL_DISK_SECTORS,
            seal: AtomicSeedSeal::sealed(),
        })
    }
}

/// Sealed, read-only, sparse GPT + FAT32 disk image.
pub struct SeedDiskImage {
    sectors: BTreeMap<u64, [u8; SECTOR_SIZE]>,
    total_sectors: u64,
    seal: AtomicSeedSeal,
}

impl SeedDiskImage {
    /// Returns the total addressable disk size in 512-byte sectors.
    #[must_use]
    pub const fn total_sectors(&self) -> u64 {
        self.total_sectors
    }

    /// Returns the total flat image size in bytes.
    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_sectors * (SECTOR_SIZE as u64)
    }

    /// Returns the number of materialized non-zero sectors stored in memory.
    #[must_use]
    pub fn sparse_sector_count(&self) -> usize {
        self.sectors.len()
    }

    /// Reads one 512-byte sector at `lba` if the image is sealed and in bounds.
    pub fn read_sector(&self, lba: u64, out: &mut [u8; SECTOR_SIZE]) -> Result<(), SeedError> {
        self.seal.check_readable()?;
        if lba >= self.total_sectors {
            return Err(SeedError::ImageTooLarge);
        }
        if let Some(sec) = self.sectors.get(&lba) {
            out.copy_from_slice(sec);
        } else {
            out.fill(0);
        }
        Ok(())
    }

    /// Retires the image (absorbing transition; blocks subsequent reads).
    pub fn retire(&self) {
        self.seal.retire();
    }

    /// Materializes the entire GPT + FAT32 raw disk image into a flat `Vec<u8>`.
    pub fn materialize(&self) -> Result<Vec<u8>, SeedError> {
        self.seal.check_readable()?;
        let total = usize::try_from(self.total_bytes()).map_err(|_| SeedError::ImageTooLarge)?;
        if total > MAX_IMAGE_BYTES {
            return Err(SeedError::ImageTooLarge);
        }
        let mut raw = vec![0u8; total];
        for (&lba, sec) in &self.sectors {
            let offset = (lba as usize) * SECTOR_SIZE;
            raw[offset..offset + SECTOR_SIZE].copy_from_slice(sec);
        }
        Ok(raw)
    }
}

fn write_protective_mbr(sectors: &mut BTreeMap<u64, [u8; SECTOR_SIZE]>) {
    let mut mbr = [0u8; SECTOR_SIZE];
    // Partition entry 1 at offset 446: protective GPT entry (type 0xEE).
    mbr[446] = 0x00;
    mbr[447..450].copy_from_slice(&[0x00, 0x02, 0x00]);
    mbr[450] = 0xEE;
    mbr[451..454].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    mbr[454..458].copy_from_slice(&1u32.to_le_bytes());
    let span = (TOTAL_DISK_SECTORS - 1).min(u32::MAX as u64) as u32;
    mbr[458..462].copy_from_slice(&span.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    sectors.insert(0, mbr);
}

fn build_gpt_entry_array() -> Vec<u8> {
    let mut arr = vec![0u8; 128 * 128];
    arr[0..16].copy_from_slice(&BASIC_DATA_GUID);
    arr[16..32].copy_from_slice(&DEFAULT_PART_GUID);
    arr[32..40].copy_from_slice(&PARTITION_START_LBA.to_le_bytes());
    arr[40..48].copy_from_slice(&PARTITION_END_LBA.to_le_bytes());
    // UTF-16LE partition name "ELYSIANSEED"
    let label = b"ELYSIANSEED";
    for (idx, &ch) in label.iter().enumerate() {
        let off = 56 + idx * 2;
        arr[off] = ch;
        arr[off + 1] = 0;
    }
    arr
}

fn write_gpt_entries(
    sectors: &mut BTreeMap<u64, [u8; SECTOR_SIZE]>,
    start_lba: u64,
    entry_array: &[u8],
) {
    // Only insert non-zero sectors to keep sparse image minimal.
    for (idx, chunk) in entry_array.as_chunks::<SECTOR_SIZE>().0.iter().enumerate() {
        if chunk.iter().any(|&b| b != 0) {
            sectors.insert(start_lba + idx as u64, *chunk);
        }
    }
}

fn write_gpt_header(
    sectors: &mut BTreeMap<u64, [u8; SECTOR_SIZE]>,
    my_lba: u64,
    alternate_lba: u64,
    entry_lba: u64,
    entries_crc: u32,
) {
    let mut hdr = [0u8; SECTOR_SIZE];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
    // hdr[16..20] CRC32 filled below
    hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&alternate_lba.to_le_bytes());
    hdr[40..48].copy_from_slice(&FIRST_USABLE_LBA.to_le_bytes());
    hdr[48..56].copy_from_slice(&LAST_USABLE_LBA.to_le_bytes());
    hdr[56..72].copy_from_slice(&DEFAULT_DISK_GUID);
    hdr[72..80].copy_from_slice(&entry_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&128u32.to_le_bytes());
    hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
    hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    let hdr_crc = crc32_ieee(&hdr[0..92]);
    hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
    sectors.insert(my_lba, hdr);
}

fn write_fat32_volume(
    sectors: &mut BTreeMap<u64, [u8; SECTOR_SIZE]>,
    volume_label: [u8; 11],
    entries: &[SeedEntry],
) -> Result<(), SeedError> {
    // 1. BPB (sector 0 of partition) + backup BPB (sector 6).
    let mut bpb = [0u8; SECTOR_SIZE];
    bpb[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    bpb[3..11].copy_from_slice(b"ELYSIA  ");
    bpb[11..13].copy_from_slice(&(SECTOR_SIZE as u16).to_le_bytes());
    bpb[13] = FAT32_SECTORS_PER_CLUSTER as u8;
    bpb[14..16].copy_from_slice(&(FAT32_RESERVED_SECTORS as u16).to_le_bytes());
    bpb[16] = FAT32_NUM_FATS as u8;
    // FAT16 root_entry_count (17..19) and fat_size_16 (22..24) remain 0 (strict FAT32).
    bpb[21] = 0xF8;
    bpb[24..26].copy_from_slice(&63u16.to_le_bytes());
    bpb[26..28].copy_from_slice(&255u16.to_le_bytes());
    bpb[28..32].copy_from_slice(&(PARTITION_START_LBA as u32).to_le_bytes());
    bpb[32..36].copy_from_slice(&(PARTITION_SECTORS as u32).to_le_bytes());
    bpb[36..40].copy_from_slice(&FAT32_SECTORS_PER_FAT.to_le_bytes());
    bpb[44..48].copy_from_slice(&FAT32_ROOT_CLUSTER.to_le_bytes());
    bpb[48..50].copy_from_slice(&1u16.to_le_bytes());
    bpb[50..52].copy_from_slice(&6u16.to_le_bytes());
    bpb[64] = 0x80;
    bpb[66] = 0x29;
    bpb[67..71].copy_from_slice(&0x4D46_3436u32.to_le_bytes());
    bpb[71..82].copy_from_slice(&volume_label);
    bpb[82..90].copy_from_slice(b"FAT32   ");
    bpb[510] = 0x55;
    bpb[511] = 0xAA;
    sectors.insert(PARTITION_START_LBA, bpb);
    sectors.insert(PARTITION_START_LBA + 6, bpb);

    // 2. FSInfo sector (sector 1 of partition).
    let mut fsinfo = [0u8; SECTOR_SIZE];
    fsinfo[0..4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
    fsinfo[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
    fsinfo[488..492].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    fsinfo[492..496].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    fsinfo[508..512].copy_from_slice(&0xAA55_0000u32.to_le_bytes());
    sectors.insert(PARTITION_START_LBA + 1, fsinfo);
    // Mirror FSInfo next to backup boot sector (offset 7).
    sectors.insert(PARTITION_START_LBA + 7, fsinfo);

    // 3. Allocate FAT chains and write file data clusters + root directory.
    let fat1_start = PARTITION_START_LBA + FAT32_RESERVED_SECTORS as u64;
    let fat2_start = fat1_start + FAT32_SECTORS_PER_FAT as u64;
    let data_start = fat2_start + FAT32_SECTORS_PER_FAT as u64;

    let mut fat_entries: BTreeMap<u32, u32> = BTreeMap::new();
    fat_entries.insert(0, 0x0FFF_FFF8);
    fat_entries.insert(1, FAT32_EOC);
    fat_entries.insert(FAT32_ROOT_CLUSTER, FAT32_EOC);

    let mut next_cluster = FAT32_ROOT_CLUSTER + 1;
    let mut root_dir = [0u8; SECTOR_SIZE];
    // Directory entry 0: volume label (attr 0x08).
    root_dir[0..11].copy_from_slice(&volume_label);
    root_dir[11] = 0x08;

    for (idx, entry) in entries.iter().enumerate() {
        let off = (idx + 1) * 32;
        if off + 32 > SECTOR_SIZE {
            return Err(SeedError::TooManyEntries);
        }
        let first_cluster = if entry.data.is_empty() {
            0
        } else {
            let start = next_cluster;
            let count = entry.data.len().div_ceil(SECTOR_SIZE);
            for c in 0..count {
                let cluster = start + c as u32;
                let link = if c + 1 == count {
                    FAT32_EOC
                } else {
                    cluster + 1
                };
                fat_entries.insert(cluster, link);
                let chunk_start = c * SECTOR_SIZE;
                let chunk_end = (chunk_start + SECTOR_SIZE).min(entry.data.len());
                let mut sec = [0u8; SECTOR_SIZE];
                let slice = &entry.data[chunk_start..chunk_end];
                sec[..slice.len()].copy_from_slice(slice);
                let lba = data_start + (cluster - FAT32_ROOT_CLUSTER) as u64;
                sectors.insert(lba, sec);
            }
            next_cluster += count as u32;
            start
        };

        root_dir[off..off + 11].copy_from_slice(&entry.dos_name);
        root_dir[off + 11] = 0x01; // read-only attribute
        root_dir[off + 20..off + 22].copy_from_slice(&((first_cluster >> 16) as u16).to_le_bytes());
        root_dir[off + 26..off + 28].copy_from_slice(&(first_cluster as u16).to_le_bytes());
        root_dir[off + 28..off + 32].copy_from_slice(&(entry.data.len() as u32).to_le_bytes());
    }
    sectors.insert(data_start, root_dir);

    // 4. Write sparse FAT sectors to both mirrored FAT1 and FAT2.
    let mut fat_sectors: BTreeMap<u64, [u8; SECTOR_SIZE]> = BTreeMap::new();
    for (&cluster, &val) in &fat_entries {
        let sec_idx = (cluster / 128) as u64;
        let off = ((cluster % 128) * 4) as usize;
        let sec = fat_sectors.entry(sec_idx).or_insert([0u8; SECTOR_SIZE]);
        sec[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }
    for (&sec_idx, sec) in &fat_sectors {
        sectors.insert(fat1_start + sec_idx, *sec);
        sectors.insert(fat2_start + sec_idx, *sec);
    }
    Ok(())
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::policy::TEST_KEY_LINE;

    #[test]
    fn synthesizes_valid_gpt_crc_and_fat32_volume() {
        assert!(geometry_is_valid());
        let key_entry = SeedEntry::authorized_keys(TEST_KEY_LINE.as_bytes().to_vec()).expect("key");
        let img = SeedDiskBuilder::default()
            .add_entry(key_entry)
            .expect("add")
            .build()
            .expect("build");

        // Protective MBR
        let mut sec = [0u8; SECTOR_SIZE];
        img.read_sector(0, &mut sec).expect("mbr");
        assert_eq!(sec[450], 0xEE);
        assert_eq!(&sec[510..512], &[0x55, 0xAA]);

        // Primary GPT header CRC32
        img.read_sector(PRIMARY_GPT_HEADER_LBA, &mut sec)
            .expect("pgpt");
        assert_eq!(&sec[0..8], b"EFI PART");
        let stored_crc = u32::from_le_bytes(sec[16..20].try_into().unwrap());
        let mut check = sec;
        check[16..20].fill(0);
        assert_eq!(stored_crc, crc32_ieee(&check[0..92]));

        // Backup GPT header CRC32 and swapped LBAs
        let mut bsec = [0u8; SECTOR_SIZE];
        img.read_sector(BACKUP_GPT_HEADER_LBA, &mut bsec)
            .expect("bgpt");
        assert_eq!(&bsec[0..8], b"EFI PART");
        let my_lba = u64::from_le_bytes(bsec[24..32].try_into().unwrap());
        let alt_lba = u64::from_le_bytes(bsec[32..40].try_into().unwrap());
        assert_eq!(my_lba, BACKUP_GPT_HEADER_LBA);
        assert_eq!(alt_lba, PRIMARY_GPT_HEADER_LBA);
        let b_stored = u32::from_le_bytes(bsec[16..20].try_into().unwrap());
        let mut bcheck = bsec;
        bcheck[16..20].fill(0);
        assert_eq!(b_stored, crc32_ieee(&bcheck[0..92]));

        // Primary & backup GPT entry arrays match CRC32
        let stored_entries_crc = u32::from_le_bytes(sec[88..92].try_into().unwrap());
        let mut parr = alloc::vec![0u8; 32 * SECTOR_SIZE];
        let mut barr = alloc::vec![0u8; 32 * SECTOR_SIZE];
        for i in 0..32u64 {
            let mut s = [0u8; SECTOR_SIZE];
            img.read_sector(PRIMARY_GPT_ENTRIES_LBA + i, &mut s)
                .unwrap();
            parr[i as usize * SECTOR_SIZE..(i as usize + 1) * SECTOR_SIZE].copy_from_slice(&s);
            img.read_sector(BACKUP_GPT_ENTRIES_LBA + i, &mut s).unwrap();
            barr[i as usize * SECTOR_SIZE..(i as usize + 1) * SECTOR_SIZE].copy_from_slice(&s);
        }
        assert_eq!(parr, barr);
        assert_eq!(crc32_ieee(&parr), stored_entries_crc);

        // FAT32 BPB invariants (FAT16 fields zero, signature "FAT32   ")
        img.read_sector(PARTITION_START_LBA, &mut sec).expect("bpb");
        assert_eq!(&sec[17..19], &[0, 0]);
        assert_eq!(&sec[22..24], &[0, 0]);
        assert_eq!(&sec[82..90], b"FAT32   ");

        // Root directory holds volume label + read-only AUTHKEYS entry
        let data_start = PARTITION_START_LBA
            + (FAT32_RESERVED_SECTORS as u64)
            + (FAT32_NUM_FATS as u64) * (FAT32_SECTORS_PER_FAT as u64);
        img.read_sector(data_start, &mut sec).expect("root");
        assert_eq!(&sec[0..11], b"ELYSIANSEED");
        assert_eq!(sec[11], 0x08);
        assert_eq!(&sec[32..43], b"AUTHKEYS   ");
        assert_eq!(sec[43], 0x01);
        let file_len = u32::from_le_bytes(sec[60..64].try_into().unwrap()) as usize;
        assert_eq!(file_len, TEST_KEY_LINE.len());

        // Read back file payload from cluster 3
        let mut fsec = [0u8; SECTOR_SIZE];
        img.read_sector(data_start + 1, &mut fsec).expect("file");
        assert_eq!(&fsec[..file_len], TEST_KEY_LINE.as_bytes());

        // Retire blocks subsequent reads
        img.retire();
        assert_eq!(
            img.read_sector(0, &mut sec),
            Err(SeedError::InvalidSealState)
        );
    }

    #[test]
    fn rejects_duplicate_entry_names() {
        let e1 = SeedEntry::new(crate::policy::SeedEntryKind::RegularFile, "A", vec![1]).unwrap();
        let e2 = SeedEntry::new(crate::policy::SeedEntryKind::RegularFile, "A", vec![2]).unwrap();
        let res = SeedDiskBuilder::default()
            .add_entry(e1)
            .unwrap()
            .add_entry(e2);
        assert!(matches!(res, Err(SeedError::DuplicateEntryName)));
    }

    #[test]
    fn supports_max_seed_entries_without_truncation_and_rejects_overflow() {
        let mut builder = SeedDiskBuilder::default();
        for i in 0..MAX_SEED_ENTRIES {
            let name = alloc::format!("F{i:02}");
            let entry = SeedEntry::new(
                crate::policy::SeedEntryKind::RegularFile,
                &name,
                vec![i as u8],
            )
            .expect("entry");
            builder = builder.add_entry(entry).expect("add");
        }
        // Adding one more entry past MAX_SEED_ENTRIES must fail closed.
        let extra =
            SeedEntry::new(crate::policy::SeedEntryKind::RegularFile, "EXTRA", vec![99]).unwrap();
        let mut full_builder = SeedDiskBuilder::default();
        for i in 0..MAX_SEED_ENTRIES {
            let name = alloc::format!("F{i:02}");
            let entry = SeedEntry::new(
                crate::policy::SeedEntryKind::RegularFile,
                &name,
                vec![i as u8],
            )
            .unwrap();
            full_builder = full_builder.add_entry(entry).unwrap();
        }
        assert!(matches!(
            full_builder.add_entry(extra),
            Err(SeedError::TooManyEntries)
        ));

        let img = builder.build().expect("build");
        let data_start = PARTITION_START_LBA
            + (FAT32_RESERVED_SECTORS as u64)
            + (FAT32_NUM_FATS as u64) * (FAT32_SECTORS_PER_FAT as u64);
        let mut root = [0u8; SECTOR_SIZE];
        img.read_sector(data_start, &mut root).expect("root");
        for i in 0..MAX_SEED_ENTRIES {
            let off = (i + 1) * 32;
            let expected = alloc::format!("F{i:02}        ");
            assert_eq!(&root[off..off + 11], expected.as_bytes());
            assert_eq!(root[off + 11], 0x01);
        }
    }
}
