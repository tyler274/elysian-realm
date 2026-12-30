//! Deterministic cycle-free DAG transaction solver.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::parser::UnitFile;
use crate::{MAX_UNITS, UnitError};

/// Transaction operation kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobMode {
    /// Bring the unit and its transitive `Requires`/`Wants`/`BindsTo` up.
    Start,
    /// Stop the unit (ordered reverse of `After`/`Before`).
    Stop,
    /// Restart the unit (`Stop` followed by `Start`).
    Restart,
    /// Reload configuration without restarting.
    Reload,
}

/// One node in the dependency graph.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UnitNode {
    /// Hard dependencies pulled into `Start`.
    pub requires: BTreeSet<String>,
    /// Soft dependencies pulled into `Start`.
    pub wants: BTreeSet<String>,
    /// Bound hard dependencies pulled into `Start`.
    pub binds_to: BTreeSet<String>,
    /// Units that cannot coexist with this unit in one `Start` transaction.
    pub conflicts: BTreeSet<String>,
    /// Units that must be ordered after this unit on `Start`.
    pub before: BTreeSet<String>,
    /// Units that must be ordered before this unit on `Start`.
    pub after: BTreeSet<String>,
}

impl UnitNode {
    /// Build a [`UnitNode`] from a parsed [`UnitFile`].
    #[must_use]
    pub fn from_unit_file(unit: &UnitFile) -> Self {
        Self {
            requires: unit.unit_list("Requires").into_iter().collect(),
            wants: unit.unit_list("Wants").into_iter().collect(),
            binds_to: unit.unit_list("BindsTo").into_iter().collect(),
            conflicts: unit.unit_list("Conflicts").into_iter().collect(),
            before: unit.unit_list("Before").into_iter().collect(),
            after: unit.unit_list("After").into_iter().collect(),
        }
    }
}

/// Deterministic ordered transaction plan produced by [`TransactionSolver`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransactionPlan {
    /// Requested job mode.
    pub mode: JobMode,
    /// Units in guaranteed dependency-respecting execution order.
    pub order: Vec<String>,
}

/// Bounded dependency graph and cycle-free topological transaction solver.
#[derive(Clone, Debug, Default)]
pub struct TransactionSolver {
    nodes: BTreeMap<String, UnitNode>,
}

impl TransactionSolver {
    /// Create an empty solver.
    #[must_use]
    pub fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
        }
    }

    /// Insert or replace a unit node, enforcing [`MAX_UNITS`].
    pub fn insert(&mut self, name: String, node: UnitNode) -> Result<(), UnitError> {
        if !self.nodes.contains_key(&name) && self.nodes.len() >= MAX_UNITS {
            return Err(UnitError::LimitExceeded("transaction unit count"));
        }
        self.nodes.insert(name, node);
        Ok(())
    }

    /// Insert a parsed [`UnitFile`].
    pub fn insert_unit(&mut self, unit: &UnitFile) -> Result<(), UnitError> {
        self.insert(unit.name.clone(), UnitNode::from_unit_file(unit))
    }

    /// Solve a deterministic transaction order for `root` under `mode`.
    pub fn solve(&self, root: &str, mode: JobMode) -> Result<TransactionPlan, UnitError> {
        if !self.nodes.contains_key(root) {
            return Err(UnitError::UnknownUnit(root.to_string()));
        }

        let mut active: BTreeSet<String> = BTreeSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        active.insert(root.to_string());
        queue.push_back(root.to_string());

        if matches!(mode, JobMode::Start | JobMode::Restart) {
            while let Some(name) = queue.pop_front() {
                let node = self
                    .nodes
                    .get(&name)
                    .ok_or_else(|| UnitError::UnknownUnit(name.clone()))?;
                for dep in node
                    .requires
                    .iter()
                    .chain(node.wants.iter())
                    .chain(node.binds_to.iter())
                {
                    if !self.nodes.contains_key(dep) {
                        if node.requires.contains(dep) || node.binds_to.contains(dep) {
                            return Err(UnitError::UnknownUnit(dep.clone()));
                        }
                        continue;
                    }
                    if active.insert(dep.clone()) {
                        queue.push_back(dep.clone());
                    }
                }
            }

            // Detect mutual Conflicts within the resolved Start set.
            for name in &active {
                if let Some(node) = self.nodes.get(name) {
                    for conflict in &node.conflicts {
                        if active.contains(conflict) {
                            let (first, second) = if name < conflict {
                                (name.clone(), conflict.clone())
                            } else {
                                (conflict.clone(), name.clone())
                            };
                            return Err(UnitError::Conflict { first, second });
                        }
                    }
                }
            }
        }

        // Build ordering edges (u -> v means u runs before v on Start).
        let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut indegree: BTreeMap<String, usize> = BTreeMap::new();
        for name in &active {
            adj.insert(name.clone(), BTreeSet::new());
            indegree.insert(name.clone(), 0);
        }

        for name in &active {
            if let Some(node) = self.nodes.get(name) {
                for after_dep in &node.after {
                    if active.contains(after_dep) {
                        add_edge(&mut adj, &mut indegree, after_dep, name);
                    }
                }
                for before_dep in &node.before {
                    if active.contains(before_dep) {
                        add_edge(&mut adj, &mut indegree, name, before_dep);
                    }
                }
            }
        }

        // Kahn's algorithm with BTreeSet for deterministic lexicographic order.
        let mut ready: BTreeSet<String> = indegree
            .iter()
            .filter_map(|(k, &d)| if d == 0 { Some(k.clone()) } else { None })
            .collect();
        let mut order: Vec<String> = Vec::with_capacity(active.len());

        while let Some(u) = ready.pop_first() {
            order.push(u.clone());
            if let Some(nexts) = adj.get(&u) {
                for v in nexts {
                    if let Some(d) = indegree.get_mut(v) {
                        *d = d.saturating_sub(1);
                        if *d == 0 {
                            ready.insert(v.clone());
                        }
                    }
                }
            }
        }

        if order.len() != active.len() {
            let remaining: Vec<String> = indegree
                .into_iter()
                .filter_map(|(k, d)| if d > 0 { Some(k) } else { None })
                .collect();
            return Err(UnitError::DependencyCycle(remaining));
        }

        if mode == JobMode::Stop {
            order.reverse();
        }
        Ok(TransactionPlan { mode, order })
    }
}

fn add_edge(
    adj: &mut BTreeMap<String, BTreeSet<String>>,
    indegree: &mut BTreeMap<String, usize>,
    from: &str,
    to: &str,
) {
    if let Some(set) = adj.get_mut(from)
        && set.insert(to.to_string())
        && let Some(d) = indegree.get_mut(to)
    {
        *d = d.saturating_add(1);
    }
}
