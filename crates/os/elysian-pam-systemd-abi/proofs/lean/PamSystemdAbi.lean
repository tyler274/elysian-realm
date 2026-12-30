/-
  Core-only Lean 4 formal invariants for `elysian-pam-systemd-abi`
  (`validate_pam_session_args`, `DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def validatePamSessionArgs (pamhNonzero : Bool) (argc : Int) (argvIsNull : Bool) : Bool :=
  pamhNonzero && decide (0 <= argc) && (decide (argc = 0) || !argvIsNull)

theorem null_pam_handle_rejected (argc : Int) (argvIsNull : Bool) :
    validatePamSessionArgs false argc argvIsNull = false := by
  simp [validatePamSessionArgs]

theorem negative_argc_rejected (pamhNonzero argvIsNull : Bool) (argc : Int)
    (h : argc < 0) :
    validatePamSessionArgs pamhNonzero argc argvIsNull = false := by
  have hnot : ¬ (0 <= argc) := by omega
  simp [validatePamSessionArgs, hnot]

theorem nonzero_argc_null_argv_rejected (pamhNonzero : Bool) (argc : Int)
    (h : 0 < argc) :
    validatePamSessionArgs pamhNonzero argc true = false := by
  have hne : argc ≠ 0 := by omega
  simp [validatePamSessionArgs, hne]

theorem zero_argc_allows_null_argv :
    validatePamSessionArgs true 0 true = true := by
  decide

theorem accepted_args_sound (pamhNonzero argvIsNull : Bool) (argc : Int)
    (h : validatePamSessionArgs pamhNonzero argc argvIsNull = true) :
    pamhNonzero = true ∧ 0 <= argc ∧ (argc = 0 ∨ argvIsNull = false) := by
  unfold validatePamSessionArgs at h
  cases pamhNonzero <;> cases argvIsNull <;> simp_all
