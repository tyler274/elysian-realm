// Standalone Verus model for `elysian-metal-runtime` (`DAB-3500`, M43).

use vstd::prelude::*;

verus! {

pub const MAX_AIR_BYTES: nat = 1_048_576;
pub const MAX_AIR_FUNCTIONS: nat = 256;
pub const MAX_BUFFER_BINDINGS: nat = 31;
pub const MAX_TEXTURE_BINDINGS: nat = 128;
pub const MAX_SAMPLER_BINDINGS: nat = 16;
pub const MAX_HEAP_BYTES: nat = 268_435_456;
pub const MAX_COMMAND_BUFFERS: nat = 64;
pub const MAX_DRAWS_PER_ENCODER: nat = 4_096;
pub const METAL_FAULT_BIT: u64 = 0x8000_0000_0000_0000;

pub open spec fn slots_valid(buffers: nat, textures: nat, samplers: nat) -> bool {
    buffers <= MAX_BUFFER_BINDINGS
        && textures <= MAX_TEXTURE_BINDINGS
        && samplers <= MAX_SAMPLER_BINDINGS
}

pub open spec fn total_descriptors(buffers: nat, textures: nat, samplers: nat) -> nat {
    buffers + textures + samplers
}

proof fn lemma_total_descriptors_bounded(buffers: nat, textures: nat, samplers: nat)
    requires
        slots_valid(buffers, textures, samplers),
    ensures
        total_descriptors(buffers, textures, samplers) <= 175,
{
}

proof fn lemma_fault_bit_absorbing(prev: u64)
    ensures
        ((prev | METAL_FAULT_BIT) & METAL_FAULT_BIT) != 0,
{
    assert(((prev | METAL_FAULT_BIT) & METAL_FAULT_BIT) == METAL_FAULT_BIT) by (bit_vector);
}

fn main() {}

} // verus!
