/-
  Core-only Lean 4 formal invariants for `elysian-pw-cli` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def MAX_CLI_ARG_LEN : Nat := 128
def MAX_CLI_ARGS : Nat := 16
def MAX_SNAPSHOT_NODES : Nat := 64
def CLI_FAULT_BIT : Nat := 1
def MAX_CLI_EPOCH : Nat := 9223372036854775807

def isValidArgCount (argc : Nat) : Bool :=
  decide (argc <= MAX_CLI_ARGS)

def isValidArgLen (len : Nat) : Bool :=
  decide (0 < len) && decide (len <= MAX_CLI_ARG_LEN)

theorem arg_count_overflow_rejected (n : Nat) (h : MAX_CLI_ARGS < n) :
    isValidArgCount n = false := by
  have hnot : ¬ (n <= MAX_CLI_ARGS) := by omega
  simp [isValidArgCount, hnot]

theorem empty_arg_rejected :
    isValidArgLen 0 = false := by
  decide

theorem oversized_arg_rejected (n : Nat) (h : MAX_CLI_ARG_LEN < n) :
    isValidArgLen n = false := by
  have hnot : ¬ (n <= MAX_CLI_ARG_LEN) := by omega
  simp [isValidArgLen, hnot]

theorem pw_cli_limits_positive :
    0 < MAX_CLI_ARG_LEN ∧ 0 < MAX_CLI_ARGS ∧ 0 < MAX_SNAPSHOT_NODES ∧
    CLI_FAULT_BIT = 1 ∧ 0 < MAX_CLI_EPOCH := by
  decide
