//! Zero-`kani::assume` formal verification harnesses for `elysian-skydive-a11y`
//! (`DAB-721`).

use crate::focus_tree::{MAX_FOCUS_DEPTH, MAX_FOCUS_NODES, is_valid_node_depth_and_count};
use crate::session::{CallerPrivilege, PromptBudget, can_dispatch_tool};
use crate::voice_turn::next_turn_epoch;

#[kani::proof]
fn proof_tool_dispatch_fail_closed_gate() {
    let tool_mutating: bool = kani::any();
    let caller_is_root: bool = kani::any();
    let confirmed: bool = kani::any();
    let epoch_matches: bool = kani::any();
    let args_clean: bool = kani::any();

    let allowed = can_dispatch_tool(
        tool_mutating,
        caller_is_root,
        confirmed,
        epoch_matches,
        args_clean,
    );
    if allowed {
        assert!(!caller_is_root);
        assert!(args_clean);
        if tool_mutating {
            assert!(confirmed);
            assert!(epoch_matches);
        }
    } else {
        assert!(caller_is_root || !args_clean || (tool_mutating && (!confirmed || !epoch_matches)));
    }
}

#[kani::proof]
fn proof_focus_tree_bounds_enforced() {
    let depth: usize = kani::any();
    let existing: usize = kani::any();
    let ok = is_valid_node_depth_and_count(depth, existing);
    assert_eq!(ok, depth <= MAX_FOCUS_DEPTH && existing < MAX_FOCUS_NODES);
}

#[kani::proof]
fn proof_prompt_budget_monotonic_no_overflow() {
    let max_tokens: u32 = kani::any();
    let reserved: u32 = kani::any();
    let first: u32 = kani::any();
    let second: u32 = kani::any();

    let mut budget = PromptBudget::new(max_tokens, reserved);
    let ceiling = max_tokens.saturating_sub(budget.reserved_system_tokens);
    assert!(budget.reserved_system_tokens <= max_tokens);
    assert_eq!(budget.used_tokens, 0);

    if let Ok(after_first) = budget.try_consume(first) {
        assert_eq!(after_first, first);
        assert!(after_first <= ceiling);
        if let Ok(after_second) = budget.try_consume(second) {
            assert!(after_second >= after_first);
            assert!(after_second <= ceiling);
        } else {
            assert_eq!(budget.used_tokens, after_first);
        }
    } else {
        assert_eq!(budget.used_tokens, 0);
    }
}

#[kani::proof]
fn proof_unprivileged_caller_required_for_mutating_tools() {
    let uid: u32 = kani::any();
    let caller = if kani::any() {
        CallerPrivilege::Root
    } else {
        CallerPrivilege::Unprivileged { uid }
    };
    if caller.is_root() {
        assert!(!can_dispatch_tool(true, true, true, true, true));
        assert!(!can_dispatch_tool(false, true, true, true, true));
    } else {
        assert!(uid > 0);
        assert!(can_dispatch_tool(true, false, true, true, true));
    }
}

#[kani::proof]
fn proof_turn_epoch_monotonic_and_checked() {
    let current: u64 = kani::any();
    match next_turn_epoch(current) {
        Some(next) => {
            assert!(next > current);
            assert_eq!(next - current, 1);
        }
        None => assert_eq!(current, u64::MAX),
    }
}
