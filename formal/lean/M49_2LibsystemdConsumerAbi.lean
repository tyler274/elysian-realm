/-
  Lean 4 Core-only invariants for DAB-3409 (M49.2):
  consumer-complete libsystemd.so.0 ABI bounds and split NSS/PAM packaging.
-/

namespace M49_2LibsystemdConsumerAbi

def MAX_ABI_HANDLES : Nat := 256
def MAX_BUS_OWNED_NAMES : Nat := 64
def MAX_JOURNAL_MATCHES : Nat := 64
def DEFAULT_JOURNAL_DATA_THRESHOLD : Nat := 65536
def SD_ID128_STRING_MAX : Nat := 33
def SD_ID128_UUID_STRING_MAX : Nat := 37

def isValidEventMode (m : Int) : Bool :=
  m == 0 || m == 1 || m == -1

theorem bounds_positive :
    MAX_ABI_HANDLES = 256 ∧
    MAX_BUS_OWNED_NAMES = 64 ∧
    MAX_JOURNAL_MATCHES = 64 ∧
    DEFAULT_JOURNAL_DATA_THRESHOLD = 65536 := by
  decide

theorem id128_buffer_sizes :
    32 + 1 = SD_ID128_STRING_MAX ∧
    36 + 1 = SD_ID128_UUID_STRING_MAX ∧
    SD_ID128_STRING_MAX < SD_ID128_UUID_STRING_MAX := by
  decide

theorem event_modes_valid :
    isValidEventMode 0 = true ∧
    isValidEventMode 1 = true ∧
    isValidEventMode (-1) = true := by
  decide

theorem event_mode_invalid_two :
    isValidEventMode 2 = false := by
  decide

theorem bus_names_insert_bound (n : Nat) (h : n < MAX_BUS_OWNED_NAMES) :
    n + 1 ≤ MAX_BUS_OWNED_NAMES := by
  exact Nat.succ_le_of_lt h

theorem journal_matches_insert_bound (n : Nat) (h : n < MAX_JOURNAL_MATCHES) :
    n + 1 ≤ MAX_JOURNAL_MATCHES := by
  exact Nat.succ_le_of_lt h

end M49_2LibsystemdConsumerAbi
