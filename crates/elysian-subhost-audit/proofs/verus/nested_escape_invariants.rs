//! Standalone Verus invariants for `crates/elysian-subhost-audit` (`DAB-1479`,
//! `M28.5`, `DAB-1213`): `L2 -> L1 -> Host` nested escape-surface containment.

use vstd::prelude::*;

verus! {

pub spec const MAX_PATH_BYTES: nat = 256;
pub spec const VSOCK_CID_HOST: nat = 2;
pub spec const MCP_HOST_ONLY_MASK: u32 = 0x7;
pub spec const MMIO_POISON_32: u32 = 0xFFFF_FFFF;
pub spec const MMIO_POISON_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub spec const BIT_TRIPPED: u64 = 1;
pub spec const BIT_SEALED_CLEAN: u64 = 2;

pub open spec fn qmp_mode_secure(mode: u32) -> bool {
    (mode & 0o077) == 0 && (mode & 0o600) == 0o600
}

pub proof fn pt_qmp_mode_denies_group_and_other(mode: u32)
    requires
        qmp_mode_secure(mode),
    ensures
        (mode & 0o070) == 0,
        (mode & 0o007) == 0,
        (mode & 0o400) != 0,
        (mode & 0o200) != 0,
{
    assert((mode & 0o077) == 0 ==> ((mode & 0o070) == 0 && (mode & 0o007) == 0)) by (bit_vector);
    assert((mode & 0o600) == 0o600 ==> ((mode & 0o400) != 0 && (mode & 0o200) != 0)) by (bit_vector);
}

pub proof fn pt_path_len_strictly_bounded(len: nat)
    requires
        len > 0,
        len <= MAX_PATH_BYTES,
    ensures
        len >= 1,
        len <= 256,
{
}

pub open spec fn is_denylisted_storage(vendor: u16, device: u16) -> bool {
    (vendor == 0x144du16 && device == 0xa80au16)
        || (vendor == 0x144du16 && device == 0xa80cu16)
}

pub open spec fn vfio_allowed(
    vendor: u16,
    device: u16,
    host_pool_backing: bool,
    iommu_isolated: bool,
    acs_enabled: bool,
    opt_in: bool,
) -> bool {
    !is_denylisted_storage(vendor, device)
        && !host_pool_backing
        && opt_in
        && iommu_isolated
        && acs_enabled
}

pub proof fn pt_vfio_denies_host_nvme_and_pool_backing(
    vendor: u16,
    device: u16,
    host_pool_backing: bool,
    iommu_isolated: bool,
    acs_enabled: bool,
    opt_in: bool,
)
    requires
        is_denylisted_storage(vendor, device) || host_pool_backing,
    ensures
        !vfio_allowed(vendor, device, host_pool_backing, iommu_isolated, acs_enabled, opt_in),
{
}

pub proof fn pt_vfio_requires_isolation_acs_and_opt_in(
    vendor: u16,
    device: u16,
    host_pool_backing: bool,
    iommu_isolated: bool,
    acs_enabled: bool,
    opt_in: bool,
)
    requires
        vfio_allowed(vendor, device, host_pool_backing, iommu_isolated, acs_enabled, opt_in),
    ensures
        iommu_isolated && acs_enabled && opt_in && !host_pool_backing,
        !is_denylisted_storage(vendor, device),
{
}

pub open spec fn vsock_allowed(
    guest_cid: u32,
    peer_cid: u32,
    allow_host_bridge: bool,
    host_mcp_auth: bool,
) -> bool {
    guest_cid > VSOCK_CID_HOST
        && guest_cid != u32::MAX
        && peer_cid >= VSOCK_CID_HOST
        && peer_cid != u32::MAX
        && (peer_cid != VSOCK_CID_HOST || (allow_host_bridge && host_mcp_auth))
}

pub proof fn pt_vsock_blocks_unauthenticated_host_escape(
    guest_cid: u32,
    allow_host_bridge: bool,
    host_mcp_auth: bool,
)
    requires
        !allow_host_bridge || !host_mcp_auth,
    ensures
        !vsock_allowed(guest_cid, VSOCK_CID_HOST as u32, allow_host_bridge, host_mcp_auth),
{
}

pub proof fn pt_vsock_never_allows_reserved_guest_cid(
    guest_cid: u32,
    peer_cid: u32,
    allow_host_bridge: bool,
    host_mcp_auth: bool,
)
    requires
        guest_cid <= VSOCK_CID_HOST || guest_cid == u32::MAX,
    ensures
        !vsock_allowed(guest_cid, peer_cid, allow_host_bridge, host_mcp_auth),
{
}

pub open spec fn mcp_allowed(req: u32, granted: u32, token_valid: bool, is_l2: bool) -> bool {
    token_valid
        && req != 0
        && (req & !granted) == 0
        && (!is_l2 || (req & MCP_HOST_ONLY_MASK) == 0)
}

pub proof fn pt_mcp_l2_never_gains_host_caps(req: u32, granted: u32, token_valid: bool)
    requires
        (req & MCP_HOST_ONLY_MASK) != 0,
    ensures
        !mcp_allowed(req, granted, token_valid, true),
{
}

pub proof fn pt_mcp_request_always_subset_of_grant(
    req: u32,
    granted: u32,
    token_valid: bool,
    is_l2: bool,
)
    requires
        mcp_allowed(req, granted, token_valid, is_l2),
    ensures
        (req & !granted) == 0,
        token_valid,
{
}

pub open spec fn tpm2_isolated(enabled: bool, shared: bool, sha256: bool) -> bool {
    enabled && !shared && sha256
}

pub proof fn pt_tpm2_rejects_shared_state(enabled: bool, sha256: bool)
    ensures
        !tpm2_isolated(enabled, true, sha256),
{
}

pub open spec fn msr_allowed(is_denylisted: bool, allowlisted: bool) -> bool {
    !is_denylisted && allowlisted
}

pub proof fn pt_msr_denylist_overrides_allowlist()
    ensures
        !msr_allowed(true, true),
        !msr_allowed(false, false),
{
}

pub open spec fn latch_valid(violations: nat, tripped: bool, sealed_clean: bool) -> bool {
    !(tripped && sealed_clean) && (tripped <==> violations > 0)
}

pub proof fn pt_latch_record_violation_preserves_invariant(
    violations: nat,
    tripped: bool,
    sealed_clean: bool,
)
    requires
        latch_valid(violations, tripped, sealed_clean),
        !sealed_clean,
    ensures
        latch_valid(violations + 1, true, false),
{
}

pub proof fn pt_latch_seal_clean_requires_zero_violations(
    violations: nat,
    tripped: bool,
    sealed_clean: bool,
)
    requires
        latch_valid(violations, tripped, sealed_clean),
        !tripped,
    ensures
        violations == 0,
        latch_valid(0, false, true),
{
}

pub proof fn pt_mmio_poison_constants_distinct_from_zero()
    ensures
        MMIO_POISON_32 != 0,
        MMIO_POISON_64 != 0,
        BIT_TRIPPED != BIT_SEALED_CLEAN,
{
}

} // verus!

fn main() {}
