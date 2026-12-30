// Standalone Verus specification for Wave 97 Track 97C
// (`elysian-libjack-abi` and `elysian-pw-cli`).

use vstd::prelude::*;

verus! {

pub const JACK_PORT_IS_INPUT: u32 = 1;
pub const JACK_PORT_IS_OUTPUT: u32 = 2;
pub const JACK_PORT_IS_PHYSICAL: u32 = 4;
pub const JACK_PORT_TYPE_MIDI: u32 = 16;
pub const JACK_ABI_FAULT_BIT: u64 = 1;
pub const JACK_ABI_EPOCH_SHIFT: u64 = 1;
pub const MAX_JACK_ABI_EPOCH: u64 = 9_223_372_036_854_775_807;
pub const MAX_JACK_ABI_CLIENTS: u64 = 64;
pub const MAX_CLI_ARG_LEN: u64 = 128;
pub const MAX_CLI_ARGS: u64 = 16;
pub const MAX_SNAPSHOT_NODES: u64 = 64;
pub const CLI_FAULT_BIT: u64 = 1;
pub const MAX_CLI_EPOCH: u64 = 9_223_372_036_854_775_807;

pub open spec fn pack_word(faulted: bool, epoch: u64) -> u64 {
    let ep = if epoch > MAX_JACK_ABI_EPOCH { MAX_JACK_ABI_EPOCH } else { epoch };
    ((ep << 1u64) | (if faulted { 1u64 } else { 0u64 }))
}

pub open spec fn unpack_faulted(word: u64) -> bool {
    (word & JACK_ABI_FAULT_BIT) != 0
}

pub open spec fn unpack_epoch(word: u64) -> u64 {
    word >> 1u64
}

pub open spec fn port_dir_valid(flags: u32) -> bool {
    let has_in = (flags & JACK_PORT_IS_INPUT) != 0;
    let has_out = (flags & JACK_PORT_IS_OUTPUT) != 0;
    (has_in && !has_out) || (!has_in && has_out)
}

proof fn lemma_jack_pack_unpack(faulted: bool, epoch: u64)
    requires epoch <= MAX_JACK_ABI_EPOCH
    ensures
        unpack_faulted(pack_word(faulted, epoch)) == faulted,
        unpack_epoch(pack_word(faulted, epoch)) == epoch,
{
    let f: u64 = if faulted { 1u64 } else { 0u64 };
    assert((f == 0u64 || f == 1u64) ==> (((epoch << 1u64) | f) & 1u64) == f) by (bit_vector);
    assert(epoch <= 0x7FFF_FFFF_FFFF_FFFFu64 && (f == 0u64 || f == 1u64)
        ==> (((epoch << 1u64) | f) >> 1u64) == epoch) by (bit_vector);
}

proof fn lemma_jack_fault_absorbing(epoch: u64)
    requires epoch < MAX_JACK_ABI_EPOCH
    ensures
        unpack_faulted(pack_word(true, (epoch + 1) as u64)) == true,
        unpack_epoch(pack_word(true, (epoch + 1) as u64)) == (epoch + 1) as u64,
{
    lemma_jack_pack_unpack(true, (epoch + 1) as u64);
}

proof fn lemma_both_dir_flags_rejected(flags: u32)
    requires
        (flags & JACK_PORT_IS_INPUT) != 0,
        (flags & JACK_PORT_IS_OUTPUT) != 0,
    ensures
        !port_dir_valid(flags),
{
}

proof fn lemma_neither_dir_flag_rejected(flags: u32)
    requires
        (flags & JACK_PORT_IS_INPUT) == 0,
        (flags & JACK_PORT_IS_OUTPUT) == 0,
    ensures
        !port_dir_valid(flags),
{
}

} // verus!

fn main() {}
