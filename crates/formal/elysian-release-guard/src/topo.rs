//! Deterministic Kahn topological publish-order solver with cycle rejection.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Errors returned while resolving topological crate publish order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TopoError {
    /// Duplicate crate name appeared in the input graph.
    DuplicateCrate(String),
    /// A dependency cycle prevents linear publish ordering.
    CycleDetected(Vec<String>),
}

impl fmt::Display for TopoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateCrate(name) => write!(f, "duplicate crate in graph: {name}"),
            Self::CycleDetected(nodes) => {
                write!(f, "dependency cycle detected among: {}", nodes.join(", "))
            }
        }
    }
}

/// A workspace crate node and its internal workspace dependencies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrateNode {
    /// Crate name.
    pub name: String,
    /// Workspace-internal dependencies that must publish before `name`.
    pub deps: Vec<String>,
}

/// Computes a deterministic lexical topological publish order (dependencies first).
pub fn topo_publish_order(nodes: &[CrateNode]) -> Result<Vec<String>, TopoError> {
    let mut known: BTreeSet<&str> = BTreeSet::new();
    for node in nodes {
        if !known.insert(node.name.as_str()) {
            return Err(TopoError::DuplicateCrate(node.name.clone()));
        }
    }

    let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for node in nodes {
        indegree.entry(node.name.as_str()).or_insert(0);
        let mut seen_dep = BTreeSet::new();
        for dep in &node.deps {
            if !known.contains(dep.as_str()) {
                continue;
            }
            if !seen_dep.insert(dep.as_str()) {
                continue;
            }
            *indegree.entry(node.name.as_str()).or_insert(0) += 1;
            dependents
                .entry(dep.as_str())
                .or_default()
                .push(node.name.as_str());
        }
    }

    let mut ready: BTreeSet<&str> = indegree
        .iter()
        .filter_map(|(&name, &deg)| if deg == 0 { Some(name) } else { None })
        .collect();

    let mut order = Vec::with_capacity(nodes.len());
    while let Some(next) = ready.pop_first() {
        order.push(next.to_owned());
        if let Some(children) = dependents.get(next) {
            for &child in children {
                if let Some(deg) = indegree.get_mut(child) {
                    *deg -= 1;
                    if *deg == 0 {
                        ready.insert(child);
                    }
                }
            }
        }
    }

    if order.len() != nodes.len() {
        let stuck: Vec<String> = indegree
            .into_iter()
            .filter_map(|(k, v)| if v > 0 { Some(k.to_owned()) } else { None })
            .collect();
        return Err(TopoError::CycleDetected(stuck));
    }
    Ok(order)
}
