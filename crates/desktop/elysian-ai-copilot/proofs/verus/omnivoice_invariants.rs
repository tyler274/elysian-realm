use vstd::prelude::*;

verus! {

// ============================================================================
// elysian-ai-copilot: OmniVoice NAR diffusion schedule, mask & license invariants
// ============================================================================

pub open spec fn ease_out_numerator(s: nat, total_steps: nat) -> nat {
    if s <= total_steps {
        (2 * total_steps * s - s * s) as nat
    } else {
        total_steps * total_steps
    }
}

pub open spec fn unmasked_target_spec(total_tokens: nat, step: nat, total_steps: nat) -> nat {
    if total_tokens == 0 || total_steps == 0 || step == 0 {
        0
    } else if step >= total_steps {
        total_tokens
    } else {
        (total_tokens * ease_out_numerator(step, total_steps)) / (total_steps * total_steps)
    }
}

pub proof fn lemma_ease_out_strictly_increasing(s: nat, total_steps: nat)
    requires
        total_steps > 0,
        s < total_steps,
    ensures
        ease_out_numerator(s, total_steps) < ease_out_numerator(s + 1, total_steps),
        ease_out_numerator(s + 1, total_steps) <= total_steps * total_steps,
{
    assert(s + 1 <= total_steps);
    let diff: int = 2 * (total_steps as int) - 2 * (s as int) - 1;
    assert(diff >= 1);
    assert(ease_out_numerator(s + 1, total_steps) as int == ease_out_numerator(s, total_steps) as int + diff) by (nonlinear_arith)
        requires
            total_steps > 0,
            s < total_steps,
            diff == 2 * (total_steps as int) - 2 * (s as int) - 1,
    {
    };
    let d: int = (total_steps as int) - ((s + 1) as int);
    let rem: int = d * d;
    assert(rem >= 0) by (nonlinear_arith)
        requires
            rem == d * d,
    {
    };
    assert((total_steps * total_steps) as int == ease_out_numerator(s + 1, total_steps) as int + rem) by (nonlinear_arith)
        requires
            total_steps > 0,
            s + 1 <= total_steps,
            d == (total_steps as int) - ((s + 1) as int),
            rem == d * d,
    {
    };
}

pub proof fn lemma_schedule_bounded(total_tokens: nat, step: nat, total_steps: nat)
    ensures
        unmasked_target_spec(total_tokens, step, total_steps) <= total_tokens,
{
    if total_tokens > 0 && total_steps > 0 && step > 0 && step < total_steps {
        let denom = total_steps * total_steps;
        assert(denom > 0) by (nonlinear_arith)
            requires total_steps > 0, denom == total_steps * total_steps;
        let num = ease_out_numerator(step, total_steps);
        let d: int = (total_steps as int) - (step as int);
        let rem: int = d * d;
        assert(rem >= 0) by (nonlinear_arith)
            requires
                rem == d * d;
        assert((denom as int) == (num as int) + rem) by (nonlinear_arith)
            requires
                step < total_steps,
                denom == total_steps * total_steps,
                num == ease_out_numerator(step, total_steps),
                d == (total_steps as int) - (step as int),
                rem == d * d;
        assert(total_tokens * num <= total_tokens * denom) by (nonlinear_arith)
            requires num <= denom;
        assert((total_tokens * num) / denom <= total_tokens) by (nonlinear_arith)
            requires denom > 0, total_tokens * num <= total_tokens * denom;
    }
}

pub proof fn lemma_schedule_monotone_step(total_tokens: nat, s: nat, total_steps: nat)
    requires
        total_steps > 0,
        s < total_steps,
    ensures
        unmasked_target_spec(total_tokens, s, total_steps)
            <= unmasked_target_spec(total_tokens, s + 1, total_steps),
{
    lemma_ease_out_strictly_increasing(s, total_steps);
    lemma_schedule_bounded(total_tokens, s, total_steps);
    if total_tokens > 0 && s > 0 && s + 1 < total_steps {
        let denom = total_steps * total_steps;
        assert(denom > 0) by (nonlinear_arith)
            requires total_steps > 0, denom == total_steps * total_steps;
        let n1 = ease_out_numerator(s, total_steps);
        let n2 = ease_out_numerator(s + 1, total_steps);
        assert(total_tokens * n1 <= total_tokens * n2) by (nonlinear_arith)
            requires n1 < n2;
        assert((total_tokens * n1) / denom <= (total_tokens * n2) / denom) by (nonlinear_arith)
            requires denom > 0, total_tokens * n1 <= total_tokens * n2;
    }
}

pub proof fn lemma_schedule_endpoints(total_tokens: nat, total_steps: nat)
    requires
        total_steps > 0,
    ensures
        unmasked_target_spec(total_tokens, 0, total_steps) == 0,
        unmasked_target_spec(total_tokens, total_steps, total_steps) == total_tokens,
{
}

pub open spec fn mask_id_distinct(tok: nat, vocab: nat) -> bool {
    vocab > 0 && tok < vocab && tok != vocab
}

pub proof fn lemma_mod_token_distinct_from_mask(raw: nat, vocab: nat)
    requires
        vocab > 0,
    ensures
        mask_id_distinct(raw % vocab, vocab),
{
}

pub open spec fn license_gate_spec(is_commercial: bool, has_attribution: bool) -> bool {
    !is_commercial && has_attribution
}

pub proof fn lemma_commercial_always_excludes_cc_by_nc(has_attribution: bool)
    ensures
        !license_gate_spec(true, has_attribution),
{
}

pub proof fn witness_noncommercial_with_attribution_allowed()
    ensures
        license_gate_spec(false, true),
        !license_gate_spec(false, false),
{
}

fn main() {}

} // verus!
