/-
  Core-only Lean 4 formal invariants for `elynix-nar` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def DEFAULT_MAX_NODE_BYTES : Nat := 268435456
def DEFAULT_MAX_ENTRIES : Nat := 65536
def DEFAULT_MAX_DEPTH : Nat := 256

def narPadBytes (len : Nat) : Nat :=
  (8 - (len % 8)) % 8

def narPaddedLen (len : Nat) : Nat :=
  len + narPadBytes len

theorem nar_pad_bounded (len : Nat) :
    narPadBytes len < 8 := by
  unfold narPadBytes
  omega

theorem nar_padded_len_aligned (len : Nat) :
    narPaddedLen len % 8 = 0 := by
  unfold narPaddedLen narPadBytes
  omega

theorem nar_padded_len_ge_original (len : Nat) :
    len <= narPaddedLen len := by
  unfold narPaddedLen
  omega

theorem nar_default_limits_positive :
    0 < DEFAULT_MAX_NODE_BYTES ∧ 0 < DEFAULT_MAX_ENTRIES ∧ 0 < DEFAULT_MAX_DEPTH := by
  decide
