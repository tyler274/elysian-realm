/-
  Core-only Lean 4 formal invariants for `elysian-systemd-oracle` (M47.6, DAB-2006).
  Zero external imports; core logic only.
-/

def MAX_ORACLE_SYMBOLS : Nat := 4096
def MAX_CLI_CASES : Nat := 256

def layoutMatch (es ea asz aal : Nat) : Bool :=
  es == asz && ea == aal

def cliPassed (rcMatch stdoutMatch : Bool) : Bool :=
  rcMatch && stdoutMatch

theorem oracle_bounds_positive :
    MAX_ORACLE_SYMBOLS > 0 ∧ MAX_CLI_CASES > 0 := by
  decide

theorem layout_mismatch_rejected :
    layoutMatch 16 8 24 8 = false := rfl

theorem layout_exact_accepted :
    layoutMatch 16 8 16 8 = true := rfl

theorem cli_rc_mismatch_fails :
    cliPassed false true = false := rfl

theorem cli_stdout_mismatch_fails :
    cliPassed true false = false := rfl

theorem oracle_fault_bit_absorbing (nextFault : Bool) :
    (true || nextFault) = true := rfl
