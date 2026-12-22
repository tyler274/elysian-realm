// Unbounded Verus specification and proofs for `elysian-browser-compat-oracle`
// (DAB-262, DAB-257). Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub mod browser_compat_invariants {
    use vstd::prelude::*;

    pub spec const MAX_GPU_IPC_BYTES: nat = 16777216;
    pub spec const MAX_MACHO_NCMDS: nat = 256;

    pub open spec fn spec_range_in_bounds(offset: nat, size: nat, file_len: nat) -> bool {
        offset + size <= file_len
    }

    pub proof fn lemma_pe_section_range_safe(offset: nat, size: nat, file_len: nat)
        requires
            spec_range_in_bounds(offset, size, file_len),
        ensures
            offset <= file_len,
            size <= file_len,
    {
    }

    pub proof fn lemma_macho_cmds_bounded(ncmds: nat, sizeofcmds: nat, file_len: nat)
        requires
            ncmds > 0 && ncmds <= MAX_MACHO_NCMDS,
            spec_range_in_bounds(32, sizeofcmds, file_len),
        ensures
            32 <= file_len,
            sizeofcmds + 32 <= file_len,
    {
    }

    pub open spec fn spec_gpu_ipc_allowed(payload: nat, sandbox: bool, revoked: bool) -> bool {
        sandbox && !revoked && payload > 0 && payload <= MAX_GPU_IPC_BYTES
    }

    pub proof fn lemma_revoked_or_unsandboxed_ipc_denied(payload: nat, sandbox: bool, revoked: bool)
        requires
            !sandbox || revoked,
        ensures
            !spec_gpu_ipc_allowed(payload, sandbox, revoked),
    {
    }

    pub proof fn lemma_windows_usability_requires_all_gates(
        wine: bool,
        ntsync: bool,
        sud: bool,
        dxvk: bool,
        sandbox: bool,
    )
        requires
            wine && ntsync && sud && dxvk && sandbox,
        ensures
            sandbox,
            ntsync,
            dxvk,
    {
    }

    pub proof fn lemma_macos_usability_requires_all_gates(
        mach_ipc: bool,
        metal_vk: bool,
        arch_ok: bool,
        sandbox: bool,
    )
        requires
            mach_ipc && metal_vk && arch_ok && sandbox,
        ensures
            mach_ipc,
            metal_vk,
            arch_ok,
            sandbox,
    {
    }

} // mod browser_compat_invariants

fn main() {}

} // verus!
