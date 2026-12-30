//! Verus formal invariants for Wave 72 Track 72B (`DAB-601`):
//! - Packed 64-bit `AtomicSandboxLatch` bit-field bijection.
//! - Absorbing `Removed` terminal states for both PodSandbox and Container.
//! - Rootless network policy forbids `host_network`, `privileged`, missing
//!   isolation, privileged ports (`< 1024`), and SSRF loopback/metadata/Tailscale targets.

use vstd::prelude::*;

verus! {

pub const PHASE_MASK: u64 = 0x7;
pub const EPOCH_SHIFT: u64 = 3;
pub const MAX_LATCH_EPOCH: u64 = 0x1fff_ffff_ffff_ffffu64;
pub const MAX_DAG_NODES: usize = 128;
pub const MAX_LAYERS: usize = 128;
pub const MIN_UNPRIVILEGED_PORT: u16 = 1024;

pub open spec fn spec_pack_latch(phase: u8, epoch: u64) -> u64 {
    ((epoch & MAX_LATCH_EPOCH) << EPOCH_SHIFT) | ((phase as u64) & PHASE_MASK)
}

pub open spec fn spec_unpack_phase(raw: u64) -> u8 {
    (raw & PHASE_MASK) as u8
}

pub open spec fn spec_unpack_epoch(raw: u64) -> u64 {
    raw >> EPOCH_SHIFT
}

pub proof fn lemma_pack_unpack_sandbox_latch_bijection(phase: u8, epoch: u64)
    requires
        phase <= 4,
        epoch <= MAX_LATCH_EPOCH,
    ensures
        spec_unpack_phase(spec_pack_latch(phase, epoch)) == phase,
        spec_unpack_epoch(spec_pack_latch(phase, epoch)) == epoch,
{
    let raw = spec_pack_latch(phase, epoch);
    assert((raw & 0x7u64) == (phase as u64)) by (bit_vector)
        requires
            phase <= 4u8,
            epoch <= 0x1fff_ffff_ffff_ffffu64,
            raw == (((epoch & 0x1fff_ffff_ffff_ffffu64) << 3u64) | ((phase as u64) & 0x7u64));
    assert((raw >> 3u64) == epoch) by (bit_vector)
        requires
            phase <= 4u8,
            epoch <= 0x1fff_ffff_ffff_ffffu64,
            raw == (((epoch & 0x1fff_ffff_ffff_ffffu64) << 3u64) | ((phase as u64) & 0x7u64));
}

pub open spec fn spec_sandbox_edge(from: u8, to: u8) -> bool {
    (from == 0 && to == 1)
        || (from == 1 && (to == 2 || to == 3))
        || (from == 2 && to == 3)
        || (from == 3 && to == 4)
}

pub proof fn lemma_sandbox_removed_absorbing(to: u8)
    ensures
        !spec_sandbox_edge(4, to),
{
}

pub open spec fn spec_container_edge(from: u8, to: u8) -> bool {
    (from == 0 && (to == 1 || to == 3))
        || (from == 1 && to == 2)
        || (from == 2 && to == 3)
}

pub proof fn lemma_container_removed_absorbing(to: u8)
    ensures
        !spec_container_edge(3, to),
{
}

pub open spec fn spec_ssrf_forbidden_v4(o0: u8, o1: u8, o2: u8, o3: u8) -> bool {
    (o0 == 0 && o1 == 0 && o2 == 0 && o3 == 0)
        || o0 == 127
        || (o0 == 169 && o1 == 254)
        || (o0 == 100 && o1 >= 64 && o1 <= 127)
}

pub open spec fn spec_rootless_net_ok(
    host_network: bool,
    privileged: bool,
    netns_isolated: bool,
    userns_isolated: bool,
    o0: u8,
    o1: u8,
    o2: u8,
    o3: u8,
    host_port: u16,
    container_port: u16,
) -> bool {
    !host_network
        && !privileged
        && netns_isolated
        && userns_isolated
        && host_port >= MIN_UNPRIVILEGED_PORT
        && container_port > 0
        && !spec_ssrf_forbidden_v4(o0, o1, o2, o3)
}

pub proof fn lemma_rootless_net_denies_ssrf_and_privilege(
    host_network: bool,
    privileged: bool,
    netns_isolated: bool,
    userns_isolated: bool,
    o0: u8,
    o1: u8,
    o2: u8,
    o3: u8,
    host_port: u16,
    container_port: u16,
)
    requires
        spec_rootless_net_ok(
            host_network,
            privileged,
            netns_isolated,
            userns_isolated,
            o0,
            o1,
            o2,
            o3,
            host_port,
            container_port,
        ),
    ensures
        !host_network,
        !privileged,
        netns_isolated,
        userns_isolated,
        host_port >= MIN_UNPRIVILEGED_PORT,
        container_port > 0,
        o0 != 127,
        !(o0 == 169 && o1 == 254),
        !(o0 == 100 && o1 >= 64 && o1 <= 127),
{
}

fn main() {}

} // verus!
