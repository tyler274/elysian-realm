//! Unbounded Verus formal invariants for Wave 82C (`DAB-1489`, `M30.3`):
//! - `ashift` bounds (`12..=16`) and mandatory encryption for `l1agents/elysian`
//! - Virtual NVMe image size bounds (`[64 MiB, 4 TiB]`) and 4 KiB sector alignment
//! - Real `0bda:9210` provisioning requires exact VID/PID, no host-pool membership,
//!   no mounted partitions, valid sentinel, and zero denylisted IDs (`144d:a80a`, `144d:a80c`)
//! - Single-word packed `AtomicProvisionLatch` `(phase: 0..=4, epoch: 3..=63)` roundtrip

use vstd::prelude::*;

verus! {

pub spec const L1_ASHIFT: u8 = 12u8;
pub spec const MAX_ASHIFT: u8 = 16u8;
pub spec const MIN_VIRTUAL_IMAGE_BYTES: u64 = 67_108_864u64;
pub spec const MAX_VIRTUAL_IMAGE_BYTES: u64 = 4_398_046_511_104u64;
pub spec const SECTOR_4K_MASK: u64 = 4095u64;
pub spec const REQUIRED_CHILD_COUNT: usize = 7usize;

pub spec const DENY_SAMSUNG_980_PRO_VENDOR: u16 = 0x144du16;
pub spec const DENY_SAMSUNG_980_PRO_DEVICE: u16 = 0xa80au16;
pub spec const DENY_SAMSUNG_990_PRO_VENDOR: u16 = 0x144du16;
pub spec const DENY_SAMSUNG_990_PRO_DEVICE: u16 = 0xa80cu16;
pub spec const OPTIN_RTL9210_VENDOR: u16 = 0x0bdau16;
pub spec const OPTIN_RTL9210_DEVICE: u16 = 0x9210u16;

pub spec const STATE_MASK: u64 = 0x7u64;
pub spec const EPOCH_SHIFT: u64 = 3u64;
pub spec const MAX_EPOCH: u64 = 0x1FFF_FFFF_FFFF_FFFFu64;

pub open spec fn is_denied_nvme(vendor: u16, device: u16) -> bool {
    (vendor == DENY_SAMSUNG_980_PRO_VENDOR && device == DENY_SAMSUNG_980_PRO_DEVICE)
        || (vendor == DENY_SAMSUNG_990_PRO_VENDOR && device == DENY_SAMSUNG_990_PRO_DEVICE)
}

pub open spec fn real_target_admitted(
    vendor: u16,
    device: u16,
    is_protected_backing: bool,
    is_host_pool_member: bool,
    has_mounted_parts: bool,
    opt_in: bool,
    sentinel_ok: bool,
) -> bool {
    !is_denied_nvme(vendor, device)
        && vendor == OPTIN_RTL9210_VENDOR
        && device == OPTIN_RTL9210_DEVICE
        && !is_protected_backing
        && !is_host_pool_member
        && !has_mounted_parts
        && opt_in
        && sentinel_ok
}

pub proof fn proof_samsung_host_nvme_never_provisioned(
    vendor: u16,
    device: u16,
    is_protected_backing: bool,
    is_host_pool_member: bool,
    has_mounted_parts: bool,
    opt_in: bool,
    sentinel_ok: bool,
)
    requires
        is_denied_nvme(vendor, device)
            || is_protected_backing
            || is_host_pool_member
            || has_mounted_parts
            || !opt_in
            || !sentinel_ok,
    ensures
        !real_target_admitted(
            vendor,
            device,
            is_protected_backing,
            is_host_pool_member,
            has_mounted_parts,
            opt_in,
            sentinel_ok,
        ),
{
}

pub proof fn proof_only_rtl9210_can_pass_real_gate(
    vendor: u16,
    device: u16,
    is_protected_backing: bool,
    is_host_pool_member: bool,
    has_mounted_parts: bool,
    opt_in: bool,
    sentinel_ok: bool,
)
    requires
        real_target_admitted(
            vendor,
            device,
            is_protected_backing,
            is_host_pool_member,
            has_mounted_parts,
            opt_in,
            sentinel_ok,
        ),
    ensures
        vendor == OPTIN_RTL9210_VENDOR && device == OPTIN_RTL9210_DEVICE,
        !is_denied_nvme(vendor, device),
{
}

pub open spec fn pool_config_ok(is_host_pool: bool, ashift: u8, encrypted: bool) -> bool {
    !is_host_pool && ashift >= L1_ASHIFT && ashift <= MAX_ASHIFT && encrypted
}

pub proof fn proof_pool_config_enforces_isolation_and_encryption(
    is_host_pool: bool,
    ashift: u8,
    encrypted: bool,
)
    requires
        pool_config_ok(is_host_pool, ashift, encrypted),
    ensures
        !is_host_pool,
        ashift >= 12u8 && ashift <= 16u8,
        encrypted,
{
}

pub open spec fn virtual_image_size_ok(size: u64) -> bool {
    size >= MIN_VIRTUAL_IMAGE_BYTES
        && size <= MAX_VIRTUAL_IMAGE_BYTES
        && (size & SECTOR_4K_MASK) == 0u64
}

pub proof fn proof_virtual_image_size_non_vacuous()
    ensures
        virtual_image_size_ok(MIN_VIRTUAL_IMAGE_BYTES),
        virtual_image_size_ok(MAX_VIRTUAL_IMAGE_BYTES),
        !virtual_image_size_ok(4096u64),
        !virtual_image_size_ok((MIN_VIRTUAL_IMAGE_BYTES + 1u64) as u64),
        real_target_admitted(OPTIN_RTL9210_VENDOR, OPTIN_RTL9210_DEVICE, false, false, false, true, true),
        !real_target_admitted(DENY_SAMSUNG_980_PRO_VENDOR, DENY_SAMSUNG_980_PRO_DEVICE, false, false, false, true, true),
        !real_target_admitted(DENY_SAMSUNG_990_PRO_VENDOR, DENY_SAMSUNG_990_PRO_DEVICE, false, false, false, true, true),
        REQUIRED_CHILD_COUNT == 7usize,
{
    assert((67_108_864u64 & 4095u64) == 0u64) by (bit_vector);
    assert((4_398_046_511_104u64 & 4095u64) == 0u64) by (bit_vector);
    assert((67_108_865u64 & 4095u64) == 1u64) by (bit_vector);
}

pub open spec fn pack_phase_word(phase: u8, epoch: u64) -> u64 {
    ((epoch & MAX_EPOCH) << EPOCH_SHIFT) | ((phase as u64) & STATE_MASK)
}

pub proof fn proof_phase_word_roundtrip(phase: u8, epoch: u64)
    requires
        phase <= 4u8,
        epoch <= MAX_EPOCH,
    ensures
        (pack_phase_word(phase, epoch) & STATE_MASK) == (phase as u64),
        (pack_phase_word(phase, epoch) >> EPOCH_SHIFT) == epoch,
{
    let p = phase as u64;
    let w = ((epoch & 0x1FFF_FFFF_FFFF_FFFFu64) << 3u64) | (p & 0x7u64);
    assert(w == pack_phase_word(phase, epoch));
    assert((w & 0x7u64) == p) by(bit_vector)
        requires
            p <= 4u64,
            epoch <= 0x1FFF_FFFF_FFFF_FFFFu64,
            w == (((epoch & 0x1FFF_FFFF_FFFF_FFFFu64) << 3u64) | (p & 0x7u64));
    assert((w >> 3u64) == epoch) by(bit_vector)
        requires
            p <= 4u64,
            epoch <= 0x1FFF_FFFF_FFFF_FFFFu64,
            w == (((epoch & 0x1FFF_FFFF_FFFF_FFFFu64) << 3u64) | (p & 0x7u64));
}

fn main() {}

} // verus!
