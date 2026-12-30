/-
  Core-only Lean 4 formal invariants for `elysian-sysdaemons` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_TMPFILES_RULES : Nat := 1024
def MAX_SYSUSERS_ENTRIES : Nat := 512
def SYS_ID_MIN : Nat := 100
def SYS_ID_MAX : Nat := 999
def MAX_DNS_CACHE_ENTRIES : Nat := 1024
def MAX_DNS_NAME_BYTES : Nat := 253

def isSystemId (id : Nat) : Bool :=
  decide (SYS_ID_MIN <= id) && decide (id <= SYS_ID_MAX)

theorem system_id_range_covers_sysusers_cap :
    MAX_SYSUSERS_ENTRIES <= (SYS_ID_MAX - SYS_ID_MIN + 1) := by
  decide

theorem system_id_below_min_rejected (id : Nat) (h : id < SYS_ID_MIN) :
    isSystemId id = false := by
  have hnot : ¬ (SYS_ID_MIN <= id) := by omega
  simp [isSystemId, hnot]

theorem system_id_above_max_rejected (id : Nat) (h : SYS_ID_MAX < id) :
    isSystemId id = false := by
  have hnot : ¬ (id <= SYS_ID_MAX) := by omega
  simp [isSystemId, hnot]

theorem system_id_within_bounds_accepted (id : Nat)
    (hlo : SYS_ID_MIN <= id) (hhi : id <= SYS_ID_MAX) :
    isSystemId id = true := by
  simp [isSystemId, hlo, hhi]

theorem sysdaemons_limits_positive :
    0 < MAX_TMPFILES_RULES ∧
    0 < MAX_SYSUSERS_ENTRIES ∧
    0 < MAX_DNS_CACHE_ENTRIES ∧
    0 < MAX_DNS_NAME_BYTES ∧
    MAX_DNS_NAME_BYTES < 256 := by
  decide
