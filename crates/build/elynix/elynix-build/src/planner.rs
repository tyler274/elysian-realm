//! Deterministic topological derivation build planner reusing `elynix-drv`.

use std::collections::{BTreeMap, BTreeSet};

use elynix_drv::{Derivation, validate_dag};

use crate::sandbox::BuildError;

/// Validates the derivation DAG and returns deterministic topological build order
/// (dependencies before dependents) rooted at `root_drv_path`.
pub fn plan_build_order(
    root_drv_path: &str,
    drvs: &BTreeMap<String, Derivation>,
) -> Result<Vec<String>, BuildError> {
    if !drvs.contains_key(root_drv_path) {
        return Err(BuildError::MissingRoot(root_drv_path.to_string()));
    }
    validate_dag(drvs).map_err(BuildError::Dag)?;

    let mut visited = BTreeSet::new();
    let mut order = Vec::new();
    visit(root_drv_path, drvs, &mut visited, &mut order);
    Ok(order)
}

fn visit(
    path: &str,
    drvs: &BTreeMap<String, Derivation>,
    visited: &mut BTreeSet<String>,
    order: &mut Vec<String>,
) {
    if !visited.insert(path.to_string()) {
        return;
    }
    if let Some(drv) = drvs.get(path) {
        for input in &drv.input_drvs {
            visit(&input.path, drvs, visited, order);
        }
    }
    order.push(path.to_string());
}
