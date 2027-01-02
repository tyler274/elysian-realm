/-
  Core-only Lean 4 formal invariants for `elynix-mcp` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def isConfinedRelPath (isAbsolute hasParentDir hasNul hasBackslash : Bool) : Bool :=
  (!isAbsolute) && (!hasParentDir) && (!hasNul) && (!hasBackslash)

theorem absolute_path_rejected (hp hn hb : Bool) :
    isConfinedRelPath true hp hn hb = false := by
  simp [isConfinedRelPath]

theorem parent_traversal_rejected (ha hn hb : Bool) :
    isConfinedRelPath ha true hn hb = false := by
  simp [isConfinedRelPath]

theorem nul_byte_rejected (ha hp hb : Bool) :
    isConfinedRelPath ha hp true hb = false := by
  simp [isConfinedRelPath]

theorem backslash_rejected (ha hp hn : Bool) :
    isConfinedRelPath ha hp hn true = false := by
  simp [isConfinedRelPath]

theorem confined_implies_all_guards_clear (ha hp hn hb : Bool)
    (h : isConfinedRelPath ha hp hn hb = true) :
    ha = false ∧ hp = false ∧ hn = false ∧ hb = false := by
  cases ha <;> cases hp <;> cases hn <;> cases hb <;> simp [isConfinedRelPath] at h ⊢
