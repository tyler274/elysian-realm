//! Zero-assume Kani bounded model-checking harnesses for `elysian-udevd`.

use crate::devnode::{DEVNODE_MODE_MASK, major, makedev, minor};
use crate::monitor::{LATCH_FAULT_BIT, LATCH_RUNNING_BIT, LATCH_SEQ_MASK};
use crate::uevent::MonitorPacketHeader;

#[kani::proof]
fn kani_makedev_round_trip() {
    let maj: u32 = kani::any();
    let min: u32 = kani::any();
    let dev = makedev(maj, min);
    kani::assert(major(dev) == maj, "major round-trip mismatch");
    kani::assert(minor(dev) == min, "minor round-trip mismatch");
}

#[kani::proof]
fn kani_devnode_mode_mask_excludes_suid_sgid_sticky() {
    let raw: u32 = kani::any();
    let masked = raw & DEVNODE_MODE_MASK;
    kani::assert(masked <= 0o0777, "masked mode exceeded 0777");
    kani::assert((masked & 0o7000) == 0, "special mode bit survived mask");
}

#[kani::proof]
fn kani_monitor_header_round_trip() {
    let hdr = MonitorPacketHeader {
        magic: 0xfeed_cafe,
        header_size: 40,
        properties_off: 40,
        properties_len: kani::any(),
        filter_subsystem_hash: kani::any(),
        filter_devtype_hash: kani::any(),
        filter_tag_bloom_hi: kani::any(),
        filter_tag_bloom_lo: kani::any(),
    };
    let bytes = hdr.to_bytes();
    let back_magic = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let back_size = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let back_len = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    kani::assert(back_magic == 0xfeed_cafe, "magic mismatch");
    kani::assert(back_size == 40, "header_size mismatch");
    kani::assert(back_len == hdr.properties_len, "properties_len mismatch");
}

#[kani::proof]
fn kani_latch_bits_disjoint() {
    kani::assert(
        (LATCH_SEQ_MASK & LATCH_RUNNING_BIT) == 0,
        "seq overlaps running",
    );
    kani::assert(
        (LATCH_SEQ_MASK & LATCH_FAULT_BIT) == 0,
        "seq overlaps fault",
    );
    kani::assert(
        (LATCH_RUNNING_BIT & LATCH_FAULT_BIT) == 0,
        "running overlaps fault",
    );
}
