/-
  Core-only Lean 4 formal invariants for `elynix-compat` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_STORE_PATH_NAME_LEN : Nat := 211
def STORE_PATH_HASH_LEN : Nat := 32

def isValidStorePathBaseLen (len : Nat) : Bool :=
  let minLen := STORE_PATH_HASH_LEN + 2
  let maxLen := STORE_PATH_HASH_LEN + 1 + MAX_STORE_PATH_NAME_LEN
  decide (minLen <= len ∧ len <= maxLen)

theorem store_path_hash_len_exact :
    STORE_PATH_HASH_LEN = 32 ∧ MAX_STORE_PATH_NAME_LEN = 211 := by
  decide

theorem too_short_store_path_rejected (len : Nat) (h : len < STORE_PATH_HASH_LEN + 2) :
    isValidStorePathBaseLen len = false := by
  have hnot : ¬ (STORE_PATH_HASH_LEN + 2 <= len ∧ len <= STORE_PATH_HASH_LEN + 1 + MAX_STORE_PATH_NAME_LEN) := by
    omega
  simp [isValidStorePathBaseLen, hnot]

theorem too_long_store_path_rejected (len : Nat) (h : len > STORE_PATH_HASH_LEN + 1 + MAX_STORE_PATH_NAME_LEN) :
    isValidStorePathBaseLen len = false := by
  have hnot : ¬ (STORE_PATH_HASH_LEN + 2 <= len ∧ len <= STORE_PATH_HASH_LEN + 1 + MAX_STORE_PATH_NAME_LEN) := by
    omega
  simp [isValidStorePathBaseLen, hnot]

theorem boundary_store_path_lengths_accepted :
    isValidStorePathBaseLen 34 = true ∧ isValidStorePathBaseLen 244 = true := by
  decide
