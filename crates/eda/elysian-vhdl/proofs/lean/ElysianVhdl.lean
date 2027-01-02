/-
  Core-only Lean 4 formal invariants for `elysian-vhdl` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

inductive VhdlBitBase where
  | bin
  | oct
  | hex
deriving DecidableEq

def bitsPerDigit : VhdlBitBase → Nat
  | .bin => 1
  | .oct => 3
  | .hex => 4

def bitStringWidth (base : VhdlBitBase) (digits : Nat) : Nat :=
  digits * bitsPerDigit base

theorem bits_per_digit_positive (base : VhdlBitBase) :
    1 <= bitsPerDigit base ∧ bitsPerDigit base <= 4 := by
  cases base <;> decide

theorem empty_bit_string_zero_width (base : VhdlBitBase) :
    bitStringWidth base 0 = 0 := by
  simp [bitStringWidth]

theorem hex_width_ge_oct_ge_bin (digits : Nat) :
    bitStringWidth .bin digits <= bitStringWidth .oct digits ∧
    bitStringWidth .oct digits <= bitStringWidth .hex digits := by
  simp only [bitStringWidth, bitsPerDigit]
  omega

theorem nonempty_bit_string_positive_width (base : VhdlBitBase) (digits : Nat) (h : 0 < digits) :
    0 < bitStringWidth base digits := by
  cases base <;> simp only [bitStringWidth, bitsPerDigit] <;> omega
