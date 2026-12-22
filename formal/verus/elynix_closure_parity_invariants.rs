use vstd::prelude::*;

verus! {

/// Equality predicate over fixed-size SHA-256 digests (`Seq<u8>` length 32).
pub open spec fn digests_equal(a: Seq<u8>, b: Seq<u8>) -> bool {
    a.len() == 32 && b.len() == 32 && forall|i: int| 0 <= i < 32 ==> a[i] == b[i]
}

/// Proof: digest equality is reflexive, symmetric, and transitive.
pub proof fn lemma_digest_eq_equivalence(a: Seq<u8>, b: Seq<u8>, c: Seq<u8>)
    requires
        a.len() == 32,
        b.len() == 32,
        c.len() == 32,
    ensures
        digests_equal(a, a),
        digests_equal(a, b) == digests_equal(b, a),
        (digests_equal(a, b) && digests_equal(b, c)) ==> digests_equal(a, c),
{
}

/// Abstract closure parity entry mirroring `elynix_cli::parity::ClosureEntry`.
pub struct SpecClosureEntry {
    pub path_id: nat,
    pub nar_hash: Seq<u8>,
    pub nar_size: nat,
    pub refs: Set<nat>,
}

pub open spec fn entry_bit_exact(exp: SpecClosureEntry, act: SpecClosureEntry) -> bool {
    exp.path_id == act.path_id
        && digests_equal(exp.nar_hash, act.nar_hash)
        && exp.nar_size == act.nar_size
        && exp.refs =~= act.refs
}

/// Unbounded `forall N`: if two closures match entry-by-entry across `N` entries,
/// every entry has identical path, digest, size, and reference set.
pub proof fn lemma_closure_parity_sound(
    exp: Seq<SpecClosureEntry>,
    act: Seq<SpecClosureEntry>,
    idx: int,
)
    requires
        exp.len() == act.len(),
        forall|i: int| 0 <= i < exp.len() ==> entry_bit_exact(#[trigger] exp[i], act[i]),
        0 <= idx < exp.len(),
    ensures
        exp[idx].path_id == act[idx].path_id,
        digests_equal(exp[idx].nar_hash, act[idx].nar_hash),
        exp[idx].nar_size == act[idx].nar_size,
        exp[idx].refs =~= act[idx].refs,
{
}

/// Fail-closed `.narinfo` acceptance requires trusted key match, valid signature,
/// matching hash, and matching NAR size.
pub open spec fn accept_narinfo(
    key_trusted: bool,
    sig_valid: bool,
    hash_match: bool,
    size_match: bool,
) -> bool {
    key_trusted && sig_valid && hash_match && size_match
}

pub proof fn lemma_narinfo_fail_closed(
    key_trusted: bool,
    sig_valid: bool,
    hash_match: bool,
    size_match: bool,
)
    ensures
        (!key_trusted || !sig_valid || !hash_match || !size_match)
            ==> !accept_narinfo(key_trusted, sig_valid, hash_match, size_match),
{
}

/// Fail-closed cache/LSP readiness gate.
pub open spec fn accept_probe(
    endpoint_ok: bool,
    lsp_alive: bool,
    narinfo_verified: bool,
    closure_parity_ok: bool,
) -> bool {
    endpoint_ok && lsp_alive && narinfo_verified && closure_parity_ok
}

pub proof fn lemma_probe_fail_closed_and_non_vacuous()
    ensures
        accept_probe(true, true, true, true),
        !accept_probe(true, false, true, true),
        !accept_narinfo(true, false, true, true),
        accept_narinfo(true, true, true, true),
{
}

} // verus!

fn main() {}
