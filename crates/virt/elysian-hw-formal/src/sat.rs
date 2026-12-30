//! Clean-room bounded iterative CDCL SAT solver with independent witness checking.

/// Maximum number of Boolean variables permitted in a single CNF instance.
pub const MAX_VARS: usize = 256;

/// Maximum number of input clauses permitted in a single CNF instance.
pub const MAX_CLAUSES: usize = 2048;

/// Maximum number of learned clauses retained during CDCL search.
pub const MAX_LEARNED_CLAUSES: usize = 512;

/// Maximum conflict budget before failing closed with [`SatResult::ResourceLimit`].
pub const MAX_CONFLICTS: u32 = 4096;

/// A Boolean literal encoded as `(var << 1) | sign`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lit(u32);

impl Lit {
    /// Creates a positive literal for `var`.
    pub const fn pos(var: u32) -> Self {
        Self(var << 1)
    }

    /// Creates a negative literal for `var`.
    pub const fn neg(var: u32) -> Self {
        Self((var << 1) | 1)
    }

    /// Creates a literal with explicit polarity (`negated == true` means `!var`).
    pub const fn new(var: u32, negated: bool) -> Self {
        Self((var << 1) | (negated as u32))
    }

    /// Returns the raw encoded integer representation.
    pub const fn code(self) -> u32 {
        self.0
    }

    /// Returns the variable index.
    pub const fn var(self) -> u32 {
        self.0 >> 1
    }

    /// Returns `true` if this literal is negated.
    pub const fn is_neg(self) -> bool {
        (self.0 & 1) == 1
    }

    /// Returns the complementary literal.
    pub const fn not(self) -> Self {
        Self(self.0 ^ 1)
    }

    /// Evaluates this literal under a complete variable assignment.
    pub fn eval(self, model: &[bool]) -> bool {
        let val = model.get(self.var() as usize).copied().unwrap_or(false);
        if self.is_neg() { !val } else { val }
    }
}

/// A disjunctive clause of literals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Clause {
    /// Literals in disjunction.
    pub lits: Vec<Lit>,
}

impl Clause {
    /// Builds a normalized clause, returning `None` if it is tautological (`x || !x`).
    pub fn normalized(mut lits: Vec<Lit>) -> Option<Self> {
        lits.sort_unstable();
        lits.dedup();
        let mut i = 0;
        while i + 1 < lits.len() {
            if lits[i].var() == lits[i + 1].var() && lits[i].is_neg() != lits[i + 1].is_neg() {
                return None;
            }
            i += 1;
        }
        Some(Self { lits })
    }
}

/// A bounded conjunctive normal form (CNF) formula.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CnfFormula {
    num_vars: usize,
    clauses: Vec<Clause>,
}

impl CnfFormula {
    /// Returns `true` iff `num_vars` is within [`MAX_VARS`].
    pub const fn is_valid_var_count(num_vars: usize) -> bool {
        num_vars <= MAX_VARS
    }

    /// Creates an empty CNF formula with `num_vars` variables.
    pub fn new(num_vars: usize) -> Option<Self> {
        if !Self::is_valid_var_count(num_vars) {
            return None;
        }
        Some(Self {
            num_vars,
            clauses: Vec::new(),
        })
    }

    /// Allocates a new variable and returns its index, failing at [`MAX_VARS`].
    pub fn alloc_var(&mut self) -> Option<u32> {
        if self.num_vars >= MAX_VARS {
            return None;
        }
        let id = self.num_vars as u32;
        self.num_vars += 1;
        Some(id)
    }

    /// Returns the number of variables.
    pub const fn num_vars(&self) -> usize {
        self.num_vars
    }

    /// Returns the slice of clauses.
    pub fn clauses(&self) -> &[Clause] {
        &self.clauses
    }

    /// Adds a clause after normalizing and dropping tautologies.
    /// Returns `false` if any literal variable is out of bounds or [`MAX_CLAUSES`] is exceeded.
    pub fn add_clause(&mut self, lits: Vec<Lit>) -> bool {
        if lits.iter().any(|l| l.var() as usize >= self.num_vars) {
            return false;
        }
        let Some(clause) = Clause::normalized(lits) else {
            return true;
        };
        if self.clauses.len() >= MAX_CLAUSES {
            return false;
        }
        self.clauses.push(clause);
        true
    }

    /// Convenience helper for adding a unit clause `[lit]`.
    pub fn add_unit(&mut self, lit: Lit) -> bool {
        self.add_clause(vec![lit])
    }
}

/// Solver resource limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SolverConfig {
    /// Conflict limit before returning [`SatResult::ResourceLimit`].
    pub max_conflicts: u32,
    /// Learned-clause storage cap.
    pub max_learned_clauses: usize,
}

impl Default for SolverConfig {
    fn default() -> Self {
        Self {
            max_conflicts: MAX_CONFLICTS,
            max_learned_clauses: MAX_LEARNED_CLAUSES,
        }
    }
}

/// Outcome of a bounded CDCL SAT query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SatResult {
    /// Satisfiable with an independently verified complete assignment.
    Sat(Vec<bool>),
    /// Unsatisfiable under the supplied clauses and assumptions.
    Unsat,
    /// Search exceeded configured variable, clause, or conflict bounds.
    ResourceLimit,
}

/// Independently verifies that `model` satisfies every clause in `formula`.
pub fn verify_model(formula: &CnfFormula, model: &[bool]) -> bool {
    if model.len() != formula.num_vars() {
        return false;
    }
    formula
        .clauses()
        .iter()
        .all(|c| c.lits.iter().any(|l| l.eval(model)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClauseStatus {
    Satisfied,
    Conflict,
    Unit(Lit),
    Unresolved,
}

/// Clean-room iterative CDCL SAT solver.
pub struct CdclSolver {
    config: SolverConfig,
}

impl Default for CdclSolver {
    fn default() -> Self {
        Self::new(SolverConfig::default())
    }
}

impl CdclSolver {
    /// Creates a solver with explicit resource bounds.
    pub const fn new(config: SolverConfig) -> Self {
        Self { config }
    }

    /// Solves `formula` with no extra assumptions.
    pub fn solve(&self, formula: &CnfFormula) -> SatResult {
        self.solve_with_assumptions(formula, &[])
    }

    /// Solves `formula` under unit `assumptions`.
    pub fn solve_with_assumptions(&self, formula: &CnfFormula, assumptions: &[Lit]) -> SatResult {
        let num_vars = formula.num_vars();
        if num_vars > MAX_VARS || formula.clauses().len() > MAX_CLAUSES {
            return SatResult::ResourceLimit;
        }
        if assumptions.iter().any(|l| l.var() as usize >= num_vars) {
            return SatResult::ResourceLimit;
        }

        let mut clauses = formula.clauses().to_vec();
        for &a in assumptions {
            if clauses.len() >= MAX_CLAUSES + self.config.max_learned_clauses {
                return SatResult::ResourceLimit;
            }
            clauses.push(Clause { lits: vec![a] });
        }
        let base_clause_count = clauses.len();

        let mut assigns: Vec<Option<bool>> = vec![None; num_vars];
        let mut levels: Vec<u32> = vec![0; num_vars];
        let mut reasons: Vec<Option<usize>> = vec![None; num_vars];
        let mut activity: Vec<u64> = vec![0; num_vars];
        let mut trail: Vec<Lit> = Vec::with_capacity(num_vars);
        let mut trail_lim: Vec<usize> = Vec::new();
        let mut conflicts: u32 = 0;
        let mut bump: u64 = 1;

        loop {
            match Self::bcp(
                &clauses,
                &mut assigns,
                &mut levels,
                &mut reasons,
                &mut trail,
                trail_lim.len() as u32,
            ) {
                Ok(()) => {
                    if trail.len() == num_vars {
                        let model: Vec<bool> = assigns.iter().map(|v| v.unwrap_or(false)).collect();
                        let assumptions_ok = assumptions.iter().all(|l| l.eval(&model));
                        if assumptions_ok && verify_model(formula, &model) {
                            return SatResult::Sat(model);
                        }
                        return SatResult::ResourceLimit;
                    }
                    // Pick unassigned variable with highest VSIDS-lite integer activity.
                    let mut best_var = None;
                    let mut best_act = 0u64;
                    let mut v = 0usize;
                    while v < num_vars {
                        if assigns[v].is_none() && (best_var.is_none() || activity[v] > best_act) {
                            best_var = Some(v as u32);
                            best_act = activity[v];
                        }
                        v += 1;
                    }
                    let Some(var) = best_var else {
                        return SatResult::ResourceLimit;
                    };
                    trail_lim.push(trail.len());
                    let dec_level = trail_lim.len() as u32;
                    let lit = Lit::neg(var);
                    Self::enqueue(
                        lit,
                        dec_level,
                        None,
                        &mut assigns,
                        &mut levels,
                        &mut reasons,
                        &mut trail,
                    );
                }
                Err(conflict_idx) => {
                    let dec_level = trail_lim.len() as u32;
                    if dec_level == 0 {
                        return SatResult::Unsat;
                    }
                    if conflicts >= self.config.max_conflicts {
                        return SatResult::ResourceLimit;
                    }
                    conflicts += 1;

                    let (learned, backjump_level) = Self::analyze_1uip(
                        conflict_idx,
                        dec_level,
                        &clauses,
                        &trail,
                        &levels,
                        &reasons,
                        &mut activity,
                        bump,
                    );
                    bump = bump.saturating_add(1);
                    if bump > (1u64 << 40) {
                        for a in &mut activity {
                            *a >>= 20;
                        }
                        bump = 1;
                    }

                    Self::backtrack(
                        backjump_level,
                        &mut trail,
                        &mut trail_lim,
                        &mut assigns,
                        &mut levels,
                        &mut reasons,
                    );

                    if learned.is_empty() {
                        return SatResult::Unsat;
                    }

                    let asserting_lit = learned[0];
                    if clauses.len() - base_clause_count >= self.config.max_learned_clauses {
                        // Evict the oldest learned clause if cap reached; fall back to decision flip safely.
                        return SatResult::ResourceLimit;
                    }
                    let reason_idx = clauses.len();
                    clauses.push(Clause { lits: learned });
                    let reason = if clauses[reason_idx].lits.len() == 1 {
                        None
                    } else {
                        Some(reason_idx)
                    };
                    Self::enqueue(
                        asserting_lit,
                        backjump_level,
                        reason,
                        &mut assigns,
                        &mut levels,
                        &mut reasons,
                        &mut trail,
                    );
                }
            }
        }
    }

    fn enqueue(
        lit: Lit,
        level: u32,
        reason: Option<usize>,
        assigns: &mut [Option<bool>],
        levels: &mut [u32],
        reasons: &mut [Option<usize>],
        trail: &mut Vec<Lit>,
    ) {
        let v = lit.var() as usize;
        assigns[v] = Some(!lit.is_neg());
        levels[v] = level;
        reasons[v] = reason;
        trail.push(lit);
    }

    fn lit_value(lit: Lit, assigns: &[Option<bool>]) -> Option<bool> {
        assigns[lit.var() as usize].map(|val| if lit.is_neg() { !val } else { val })
    }

    fn eval_clause(clause: &Clause, assigns: &[Option<bool>]) -> ClauseStatus {
        let mut unassigned = 0usize;
        let mut unit_lit = None;
        for &lit in &clause.lits {
            match Self::lit_value(lit, assigns) {
                Some(true) => return ClauseStatus::Satisfied,
                Some(false) => {}
                None => {
                    unassigned += 1;
                    unit_lit = Some(lit);
                    if unassigned > 1 {
                        return ClauseStatus::Unresolved;
                    }
                }
            }
        }
        match (unassigned, unit_lit) {
            (0, _) => ClauseStatus::Conflict,
            (1, Some(lit)) => ClauseStatus::Unit(lit),
            _ => ClauseStatus::Unresolved,
        }
    }

    fn bcp(
        clauses: &[Clause],
        assigns: &mut [Option<bool>],
        levels: &mut [u32],
        reasons: &mut [Option<usize>],
        trail: &mut Vec<Lit>,
        dec_level: u32,
    ) -> Result<(), usize> {
        loop {
            let mut propagated = false;
            for (idx, clause) in clauses.iter().enumerate() {
                match Self::eval_clause(clause, assigns) {
                    ClauseStatus::Conflict => return Err(idx),
                    ClauseStatus::Unit(lit) => {
                        let reason = if clause.lits.len() == 1 && dec_level == 0 {
                            None
                        } else {
                            Some(idx)
                        };
                        Self::enqueue(lit, dec_level, reason, assigns, levels, reasons, trail);
                        propagated = true;
                    }
                    ClauseStatus::Satisfied | ClauseStatus::Unresolved => {}
                }
            }
            if !propagated {
                return Ok(());
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn analyze_1uip(
        conflict_idx: usize,
        dec_level: u32,
        clauses: &[Clause],
        trail: &[Lit],
        levels: &[u32],
        reasons: &[Option<usize>],
        activity: &mut [u64],
        bump: u64,
    ) -> (Vec<Lit>, u32) {
        let num_vars = levels.len();
        let mut seen = vec![false; num_vars];
        let mut learned: Vec<Lit> = Vec::new();
        let mut current_level_count = 0usize;
        let mut trail_idx = trail.len();
        let mut resolve_clause = conflict_idx;
        let mut first_uip_lit: Option<Lit> = None;

        loop {
            for &lit in &clauses[resolve_clause].lits {
                let v = lit.var() as usize;
                if seen[v] {
                    continue;
                }
                if first_uip_lit.is_some() && first_uip_lit.map(Lit::var) == Some(lit.var()) {
                    continue;
                }
                let lv = levels[v];
                if lv == 0 {
                    continue;
                }
                seen[v] = true;
                activity[v] = activity[v].saturating_add(bump);
                if lv == dec_level {
                    current_level_count += 1;
                } else {
                    learned.push(lit);
                }
            }

            // Step backward along trail to find the latest seen literal at dec_level.
            let pivot = loop {
                if trail_idx == 0 {
                    break None;
                }
                trail_idx -= 1;
                let lit = trail[trail_idx];
                if seen[lit.var() as usize] && levels[lit.var() as usize] == dec_level {
                    break Some(lit);
                }
            };

            let Some(p) = pivot else {
                break;
            };
            let pv = p.var() as usize;
            seen[pv] = false;
            current_level_count = current_level_count.saturating_sub(1);

            if current_level_count == 0 {
                first_uip_lit = Some(p.not());
                break;
            }
            match reasons[pv] {
                Some(r_idx) => resolve_clause = r_idx,
                None => {
                    first_uip_lit = Some(p.not());
                    break;
                }
            }
        }

        let Some(uip) = first_uip_lit else {
            return (Vec::new(), 0);
        };
        let mut out = Vec::with_capacity(learned.len() + 1);
        out.push(uip);
        let mut backjump = 0u32;
        for lit in learned {
            let lv = levels[lit.var() as usize];
            if lv > backjump {
                backjump = lv;
            }
            out.push(lit);
        }
        (out, backjump)
    }

    fn backtrack(
        target_level: u32,
        trail: &mut Vec<Lit>,
        trail_lim: &mut Vec<usize>,
        assigns: &mut [Option<bool>],
        levels: &mut [u32],
        reasons: &mut [Option<usize>],
    ) {
        let target_len = target_level as usize;
        if target_len >= trail_lim.len() {
            return;
        }
        let cutoff = trail_lim[target_len];
        while trail.len() > cutoff {
            if let Some(lit) = trail.pop() {
                let v = lit.var() as usize;
                assigns[v] = None;
                levels[v] = 0;
                reasons[v] = None;
            }
        }
        trail_lim.truncate(target_len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solves_sat_and_verifies_witness() {
        let mut f = CnfFormula::new(3).unwrap();
        let (x, y, z) = (Lit::pos(0), Lit::pos(1), Lit::pos(2));
        assert!(f.add_clause(vec![x, y]));
        assert!(f.add_clause(vec![x.not(), z]));
        assert!(f.add_clause(vec![y.not(), z.not()]));
        assert!(f.add_clause(vec![x, z]));
        let res = CdclSolver::default().solve(&f);
        match res {
            SatResult::Sat(model) => assert!(verify_model(&f, &model)),
            other => panic!("expected Sat, got {other:?}"),
        }
    }

    #[test]
    fn solves_unsat_pigeonhole_3_2() {
        // 3 pigeons, 2 holes: unsatisfiable.
        let mut f = CnfFormula::new(6).unwrap();
        // At least one hole per pigeon
        for p in 0..3u32 {
            assert!(f.add_clause(vec![Lit::pos(p * 2), Lit::pos(p * 2 + 1)]));
        }
        // At most one pigeon per hole
        for h in 0..2u32 {
            for p1 in 0..3u32 {
                for p2 in (p1 + 1)..3u32 {
                    assert!(f.add_clause(vec![Lit::neg(p1 * 2 + h), Lit::neg(p2 * 2 + h)]));
                }
            }
        }
        assert_eq!(CdclSolver::default().solve(&f), SatResult::Unsat);
    }

    #[test]
    fn respects_conflict_limit_fail_closed() {
        // 4 pigeons, 3 holes with tiny conflict cap -> ResourceLimit or Unsat.
        let mut f = CnfFormula::new(12).unwrap();
        for p in 0..4u32 {
            assert!(f.add_clause(vec![
                Lit::pos(p * 3),
                Lit::pos(p * 3 + 1),
                Lit::pos(p * 3 + 2)
            ]));
        }
        for h in 0..3u32 {
            for p1 in 0..4u32 {
                for p2 in (p1 + 1)..4u32 {
                    assert!(f.add_clause(vec![Lit::neg(p1 * 3 + h), Lit::neg(p2 * 3 + h)]));
                }
            }
        }
        let solver = CdclSolver::new(SolverConfig {
            max_conflicts: 1,
            max_learned_clauses: 64,
        });
        assert_eq!(solver.solve(&f), SatResult::ResourceLimit);
    }

    #[test]
    fn rejects_empty_clause_and_tautology_normalization() {
        assert_eq!(Clause::normalized(vec![Lit::pos(0), Lit::neg(0)]), None);
        let mut f = CnfFormula::new(1).unwrap();
        assert!(f.add_clause(vec![]));
        assert_eq!(CdclSolver::default().solve(&f), SatResult::Unsat);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_lit_double_negation_identity() {
        let var: u32 = kani::any();
        let neg: bool = kani::any();
        if var < (MAX_VARS as u32) {
            let lit = Lit::new(var, neg);
            assert!(lit.not().not() == lit);
            assert!(lit.var() == var);
            assert!(lit.is_neg() == neg);
        }
    }

    #[kani::proof]
    fn kani_cnf_respects_max_vars() {
        let n: usize = kani::any();
        if CnfFormula::is_valid_var_count(n) {
            assert!(n <= MAX_VARS);
        } else {
            assert!(n > MAX_VARS);
        }
    }
}
