//! Non-vacuous Kani proofs for MCP workspace path confinement (zero `kani::assume`).

use crate::confinement::{ConfinementError, check_relative_lexical};

/// Proves that any path accepted by `check_relative_lexical` is non-empty,
/// contains no NUL byte, has no parent-directory traversal, and is relative.
#[kani::proof]
fn kani_mcp_confinement_never_accepts_traversal_or_escape() {
    let is_empty: bool = kani::any();
    let has_nul: bool = kani::any();
    let has_parent_dir: bool = kani::any();
    let is_absolute: bool = kani::any();

    let res = check_relative_lexical(is_empty, has_nul, has_parent_dir, is_absolute);
    if res.is_ok() {
        assert!(!is_empty);
        assert!(!has_nul);
        assert!(!has_parent_dir);
        assert!(!is_absolute);
    } else {
        assert!(is_empty || has_nul || has_parent_dir || is_absolute);
    }
}

/// Non-vacuity witness proving out-of-root, traversal, and NUL paths ARE rejected.
#[kani::proof]
fn kani_mcp_confinement_rejection_witness() {
    assert!(check_relative_lexical(true, false, false, false) == Err(ConfinementError::EmptyPath));
    assert!(check_relative_lexical(false, true, false, false) == Err(ConfinementError::NulByte));
    assert!(
        check_relative_lexical(false, false, true, false) == Err(ConfinementError::ParentTraversal)
    );
    assert!(
        check_relative_lexical(false, false, false, true) == Err(ConfinementError::AbsoluteEscape)
    );
    assert!(check_relative_lexical(false, false, false, false).is_ok());
}
