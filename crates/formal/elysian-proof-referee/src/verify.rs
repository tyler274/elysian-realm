//! Axiom allowlist enforcement, iterative DAG cycle detection, and Proof Atlas.

use std::collections::{BTreeMap, BTreeSet};

use crate::compare::compare_challenge_solution;
use crate::json::json_escape;
use crate::ndjson::{DeclKind, ExportArtifact, RefereeError};

/// Strict standard Lean kernel axioms permitted in verified proofs.
pub const ALLOWED_AXIOMS: [&str; 3] = ["propext", "Classical.choice", "Quot.sound"];

/// Returns `true` if `name` is in the strict [`ALLOWED_AXIOMS`] allowlist.
pub fn is_allowed_axiom(name: &str) -> bool {
    ALLOWED_AXIOMS.contains(&name)
}

/// Checks whether a small fixed-size dependency bitmask graph (`N <= 8`) has
/// any directed cycle using bitmask transitive closure (zero recursion).
pub fn has_cycle_bitmask(adj: &[u8]) -> bool {
    let limit = adj.len().min(8);
    let mut reach = [0u8; 8];
    let mut i = 0;
    while i < limit {
        reach[i] = adj[i];
        i += 1;
    }
    let mut k = 0;
    while k < limit {
        let mut r = 0;
        while r < limit {
            if (reach[r] & (1u8 << k)) != 0 {
                reach[r] |= reach[k];
            }
            r += 1;
        }
        k += 1;
    }
    let mut d = 0;
    while d < limit {
        if (reach[d] & (1u8 << d)) != 0 {
            return true;
        }
        d += 1;
    }
    false
}

/// Detects direct or indirect dependency cycles across all declarations using
/// iterative 3-color DFS (zero recursion overflow risk).
pub fn check_acyclic_dag(artifact: &ExportArtifact) -> Result<(), RefereeError> {
    // 0 = white, 1 = gray (on active stack), 2 = black (done).
    let mut color: BTreeMap<&str, u8> = BTreeMap::new();
    for name in artifact.decls.keys() {
        color.insert(name.as_str(), 0);
    }

    let keys: Vec<&str> = artifact.decls.keys().map(String::as_str).collect();
    for start in keys {
        if color.get(start).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut stack: Vec<(&str, usize)> = vec![(start, 0)];
        let mut path: Vec<&str> = vec![start];
        color.insert(start, 1);

        while let Some((node, next_idx)) = stack.last_mut() {
            let deps: Vec<&str> = artifact
                .decls
                .get(*node)
                .map(|d| d.deps.iter().map(String::as_str).collect())
                .unwrap_or_default();

            if *next_idx < deps.len() {
                let dep = deps[*next_idx];
                *next_idx += 1;
                if !artifact.decls.contains_key(dep) {
                    continue;
                }
                match color.get(dep).copied().unwrap_or(0) {
                    1 => {
                        let pos = path.iter().position(|&p| p == dep).unwrap_or(0);
                        let mut cycle: Vec<String> =
                            path[pos..].iter().map(|s| (*s).to_string()).collect();
                        cycle.push(dep.to_string());
                        return Err(RefereeError::CycleDetected(cycle));
                    }
                    0 => {
                        color.insert(dep, 1);
                        path.push(dep);
                        stack.push((dep, 0));
                    }
                    _ => {}
                }
            } else {
                let finished = *node;
                color.insert(finished, 2);
                stack.pop();
                path.pop();
            }
        }
    }
    Ok(())
}

/// Computes the transitive dependency cone and axiom closure for `root`.
pub fn transitive_closure(
    artifact: &ExportArtifact,
    root: &str,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut axioms: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<String> = vec![root.to_string()];

    while let Some(name) = stack.pop() {
        let Some(decl) = artifact.decls.get(&name) else {
            // Unresolved external axioms like `sorryAx` or custom imports.
            if name == "sorryAx" || name == "Lean.ofReduceBool" || name == "Lean.trustCompiler" {
                axioms.insert(name);
            }
            continue;
        };
        if decl.kind == DeclKind::Axiom {
            axioms.insert(decl.name.clone());
        }
        for dep in &decl.deps {
            if visited.insert(dep.clone()) {
                stack.push(dep.clone());
            }
        }
    }

    visited.remove(root);
    (visited, axioms)
}

/// Verified Proof Atlas entry for a single theorem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TheoremAtlasEntry {
    /// Fully qualified theorem name.
    pub name: String,
    /// Direct dependencies referenced by the theorem.
    pub direct_deps: Vec<String>,
    /// Total transitive dependency count (excluding self).
    pub transitive_cone_count: usize,
    /// Sorted list of all axioms reachable in the transitive closure.
    pub axiom_closure: Vec<String>,
}

/// Complete Proof Atlas generated for an export artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofAtlas {
    /// Export format version.
    pub format_version: String,
    /// Total declaration count in the artifact.
    pub total_declarations: usize,
    /// Per-theorem atlas entries sorted deterministically by name.
    pub theorems: Vec<TheoremAtlasEntry>,
}

impl ProofAtlas {
    /// Renders the Proof Atlas as deterministic JSON.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\"format_version\":");
        out.push_str(&json_escape(&self.format_version));
        out.push_str(",\"total_declarations\":");
        out.push_str(&self.total_declarations.to_string());
        out.push_str(",\"theorems\":[");
        for (i, t) in self.theorems.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            out.push_str(&json_escape(&t.name));
            out.push_str(",\"direct_deps\":[");
            for (j, d) in t.direct_deps.iter().enumerate() {
                if j > 0 {
                    out.push(',');
                }
                out.push_str(&json_escape(d));
            }
            out.push_str("],\"transitive_cone_count\":");
            out.push_str(&t.transitive_cone_count.to_string());
            out.push_str(",\"axiom_closure\":[");
            for (j, a) in t.axiom_closure.iter().enumerate() {
                if j > 0 {
                    out.push(',');
                }
                out.push_str(&json_escape(a));
            }
            out.push_str("]}");
        }
        out.push_str("]}");
        out
    }

    /// Renders the Proof Atlas as deterministic Markdown.
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("# Proof Atlas\n\n");
        out.push_str(&format!(
            "Format version: `{}` | Declarations: `{}`\n\n",
            self.format_version, self.total_declarations
        ));
        out.push_str("| Theorem | Direct Deps | Cone Size | Axiom Closure |\n");
        out.push_str("| --- | --- | ---: | --- |\n");
        for t in &self.theorems {
            let direct = if t.direct_deps.is_empty() {
                "(none)".to_string()
            } else {
                t.direct_deps.join(", ")
            };
            let axioms = if t.axiom_closure.is_empty() {
                "(axiom-free)".to_string()
            } else {
                t.axiom_closure.join(", ")
            };
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | `{}` |\n",
                t.name, direct, t.transitive_cone_count, axioms
            ));
        }
        out
    }

    /// Renders the Proof Atlas as deterministic Graphviz DOT.
    pub fn to_dot(&self) -> String {
        let mut out = String::new();
        out.push_str("digraph ProofAtlas {\n  rankdir=LR;\n");
        for t in &self.theorems {
            for d in &t.direct_deps {
                out.push_str(&format!(
                    "  {} -> {};\n",
                    json_escape(&t.name),
                    json_escape(d)
                ));
            }
        }
        out.push_str("}\n");
        out
    }
}

/// Builds a deterministic [`ProofAtlas`] for every theorem in `artifact`.
pub fn build_proof_atlas(artifact: &ExportArtifact) -> ProofAtlas {
    let mut theorems = Vec::new();
    for decl in artifact.decls.values() {
        if decl.kind != DeclKind::Theorem {
            continue;
        }
        let (cone, axioms) = transitive_closure(artifact, &decl.name);
        theorems.push(TheoremAtlasEntry {
            name: decl.name.clone(),
            direct_deps: decl.deps.iter().cloned().collect(),
            transitive_cone_count: cone.len(),
            axiom_closure: axioms.into_iter().collect(),
        });
    }
    ProofAtlas {
        format_version: artifact.format_version.clone(),
        total_declarations: artifact.decls.len(),
        theorems,
    }
}

/// Summary verdict emitted by [`verify_submission`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefereeVerdict {
    /// Target theorem names checked and matched.
    pub verified_theorems: Vec<String>,
    /// Union of all allowed axioms used across verified theorems.
    pub axioms_used: Vec<String>,
    /// Generated Proof Atlas for the verified solution.
    pub atlas: ProofAtlas,
}

/// Runs the complete structural referee pipeline:
/// 1. Validates acyclicity of the solution declaration DAG.
/// 2. Compares normalized Challenge-vs-Solution statements and kinds.
/// 3. Enforces the strict axiom allowlist across every target theorem closure.
/// 4. Generates the deterministic [`ProofAtlas`].
pub fn verify_submission(
    challenge: &ExportArtifact,
    solution: &ExportArtifact,
    targets: &[String],
) -> Result<RefereeVerdict, RefereeError> {
    check_acyclic_dag(solution)?;
    let verified_theorems = compare_challenge_solution(challenge, solution, targets)?;
    let mut axioms_used = BTreeSet::new();

    for thm in &verified_theorems {
        let (_, axioms) = transitive_closure(solution, thm);
        for ax in axioms {
            if !is_allowed_axiom(&ax) {
                return Err(RefereeError::ForbiddenAxiom {
                    axiom: ax,
                    theorem: thm.clone(),
                });
            }
            axioms_used.insert(ax);
        }
    }

    let atlas = build_proof_atlas(solution);
    Ok(RefereeVerdict {
        verified_theorems,
        axioms_used: axioms_used.into_iter().collect(),
        atlas,
    })
}
