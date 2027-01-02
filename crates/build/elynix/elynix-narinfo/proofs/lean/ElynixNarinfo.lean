/-
  Core-only Lean 4 formal invariants for `elynix-narinfo` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def ED25519_L : Nat := 7237005577332262213973186563042994240857116359379907606001950938285454250989

def isCanonicalScalar (s : Nat) : Bool :=
  decide (s < ED25519_L)

theorem scalar_equal_to_order_rejected :
    isCanonicalScalar ED25519_L = false := by
  decide

theorem scalar_above_order_rejected (s : Nat) (h : ED25519_L <= s) :
    isCanonicalScalar s = false := by
  have hnot : ¬ (s < ED25519_L) := by omega
  simp [isCanonicalScalar, hnot]

theorem zero_scalar_canonical :
    isCanonicalScalar 0 = true := by
  decide

theorem signature_verification_requires_key_match (keyMatches sigValid : Bool) :
    (keyMatches && sigValid) = true → keyMatches = true ∧ sigValid = true := by
  cases keyMatches <;> cases sigValid <;> simp
