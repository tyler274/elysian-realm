use vstd::prelude::*;

verus! {

pub const TRACE_SCHEMA_VERSION: u32 = 1u32;
pub const MAX_TRACE_EVENTS: usize = 64usize;
pub const MAX_TRACE_JSON_BYTES: usize = 16384usize;
pub const MODEL_DOMAIN_COUNT: usize = 4usize;

pub open spec fn seq_contiguous(len: nat, next_seq: nat) -> bool {
    next_seq == len
}

pub open spec fn domain_isolated(trace_domain: u8, event_domain: u8) -> bool {
    trace_domain < 4u8 && event_domain == trace_domain
}

pub open spec fn trace_append_valid(len: nat, next_seq: nat, trace_domain: u8, event_domain: u8) -> bool {
    len < (MAX_TRACE_EVENTS as nat)
        && seq_contiguous(len, next_seq)
        && domain_isolated(trace_domain, event_domain)
}

pub open spec fn target_arch_domain_match(domain: u8, arch: u8) -> bool {
    // domain: 0=X86_64, 1=AArch64, 2=RiscV64, 3=Uefi
    // arch:   0=X86_64, 1=AArch64, 2=RiscV64
    (domain == 0u8 && arch == 0u8)
        || (domain == 1u8 && arch == 1u8)
        || (domain == 2u8 && arch == 2u8)
        || (domain == 3u8 && (arch == 0u8 || arch == 1u8))
}

proof fn lemma_trace_append_preserves_bounds(len: nat, next_seq: nat, trace_domain: u8, event_domain: u8)
    requires
        trace_append_valid(len, next_seq, trace_domain, event_domain),
    ensures
        len + 1 <= (MAX_TRACE_EVENTS as nat),
        next_seq + 1 == len + 1,
        event_domain == trace_domain,
{
}

proof fn lemma_cross_domain_rejected(trace_domain: u8, event_domain: u8)
    requires
        trace_domain < 4u8,
        event_domain < 4u8,
        event_domain != trace_domain,
    ensures
        !domain_isolated(trace_domain, event_domain),
{
}

proof fn lemma_riscv64_uefi_handover_fails_closed()
    ensures
        !target_arch_domain_match(3u8, 2u8),
{
}

proof fn lemma_all_three_isa_domains_self_match(isa: u8)
    requires
        isa < 3u8,
    ensures
        target_arch_domain_match(isa, isa),
{
}

proof fn lemma_trace_constants_sane()
    ensures
        TRACE_SCHEMA_VERSION == 1u32,
        MAX_TRACE_EVENTS == 64usize,
        MAX_TRACE_JSON_BYTES == 16384usize,
        MODEL_DOMAIN_COUNT == 4usize,
        MAX_TRACE_EVENTS < MAX_TRACE_JSON_BYTES,
{
}

fn main() {}

} // verus!
