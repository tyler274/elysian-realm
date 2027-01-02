/-
  Core-only Lean 4 formal invariants for `elysian-sv` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def isValidSizedLiteralWidth (width : Nat) : Bool :=
  decide (0 < width)

def fitsInWidth (width value : Nat) : Bool :=
  decide (value < 2 ^ width)

theorem zero_width_literal_rejected :
    isValidSizedLiteralWidth 0 = false := by
  decide

theorem zero_value_fits_positive_width (width : Nat) (_h : 0 < width) :
    fitsInWidth width 0 = true := by
  have hp : 0 < 2 ^ width := Nat.two_pow_pos width
  simp [fitsInWidth, hp]

theorem fits_width_monotonic (w1 w2 v : Nat) (hw : w1 <= w2) (hf : fitsInWidth w1 v = true) :
    fitsInWidth w2 v = true := by
  simp only [fitsInWidth, decide_eq_true_eq] at hf ⊢
  have hpow : 2 ^ w1 <= 2 ^ w2 := Nat.pow_le_pow_right (by decide) hw
  omega

theorem one_bit_exact_range (v : Nat) (h : fitsInWidth 1 v = true) :
    v = 0 ∨ v = 1 := by
  simp only [fitsInWidth, decide_eq_true_eq] at h
  omega
