//! Assume-free Kani bounded model-checking proofs for `elysian-vmm-seedfat`.

use crate::crc32::crc32_ieee;
use crate::policy::{MAX_IMAGE_BYTES, MIN_FAT32_DATA_CLUSTERS, is_dos_bytes};
use crate::synth::{FAT32_DATA_CLUSTERS, TOTAL_DISK_SECTORS, geometry_is_valid};

#[kani::proof]
fn proof_geometry_always_valid_fat32() {
    assert!(geometry_is_valid());
    assert!(FAT32_DATA_CLUSTERS >= MIN_FAT32_DATA_CLUSTERS);
    assert!((TOTAL_DISK_SECTORS as u128) * 512 <= MAX_IMAGE_BYTES as u128);
}

#[kani::proof]
#[kani::unwind(10)]
fn proof_crc32_deterministic_4bytes() {
    let buf: [u8; 4] = kani::any();
    let a = crc32_ieee(&buf);
    let b = crc32_ieee(&buf);
    assert!(a == b);
}

#[kani::proof]
#[kani::unwind(4)]
fn proof_dos_bytes_rejects_traversal_and_slash() {
    let bytes: [u8; 2] = kani::any();
    if is_dos_bytes(&bytes) {
        for &c in &bytes {
            assert!((c >= b'A' && c <= b'Z') || (c >= b'0' && c <= b'9') || c == b'_' || c == b'-');
            assert!(c != b'/');
            assert!(c != b'\\');
            assert!(c != b'.');
            assert!(c != 0);
        }
    }
}
