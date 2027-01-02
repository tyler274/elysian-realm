/-
  Core-only Lean 4 formal invariants for `elysian-machine-cert` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def CERT_SCHEMA_VERSION : Nat := 1
def REQUIRED_DOMAINS_COUNT : Nat := 6
def ALL_DOMAINS_MASK : Nat := 63
def MAX_CERT_JSON_BYTES : Nat := 32768
def MAX_LABEL_BYTES : Nat := 128

def isAllDomainsCovered (mask : Nat) : Bool :=
  decide (mask &&& ALL_DOMAINS_MASK = ALL_DOMAINS_MASK)

def isValidLabelLen (len : Nat) : Bool :=
  decide (0 < len ∧ len <= MAX_LABEL_BYTES)

def isValidCertJsonLen (len : Nat) : Bool :=
  decide (0 < len ∧ len <= MAX_CERT_JSON_BYTES)

theorem all_domains_mask_matches_count :
    ALL_DOMAINS_MASK = 2 ^ REQUIRED_DOMAINS_COUNT - 1 := by
  decide

theorem full_mask_covers_all_domains :
    isAllDomainsCovered ALL_DOMAINS_MASK = true := by
  decide

theorem incomplete_mask_rejected (mask : Nat) (h : mask < ALL_DOMAINS_MASK) :
    isAllDomainsCovered mask = false := by
  have hle : mask &&& ALL_DOMAINS_MASK <= mask := Nat.and_le_left
  have hne : ¬ (mask &&& ALL_DOMAINS_MASK = ALL_DOMAINS_MASK) := by omega
  simp [isAllDomainsCovered, hne]

theorem cert_limits_positive :
    0 < CERT_SCHEMA_VERSION ∧ 0 < MAX_LABEL_BYTES ∧ MAX_LABEL_BYTES < MAX_CERT_JSON_BYTES := by
  decide

theorem empty_label_rejected :
    isValidLabelLen 0 = false := by
  decide

theorem oversize_cert_rejected (len : Nat) (h : MAX_CERT_JSON_BYTES < len) :
    isValidCertJsonLen len = false := by
  have hnot : ¬ (0 < len ∧ len <= MAX_CERT_JSON_BYTES) := by omega
  simp [isValidCertJsonLen, hnot]
