namespace M55_1SystemdAbi

def maxId128FileBytes : Nat := 64

def normalizeBusErrorErrno (err : Int) : Int :=
  if err > 0 then -err else err

theorem normalize_bus_error_zero :
    normalizeBusErrorErrno 0 = 0 := by
  decide

theorem normalize_bus_error_nonpos (err : Int) :
    normalizeBusErrorErrno err ≤ 0 := by
  unfold normalizeBusErrorErrno
  split <;> omega

def initgroupsWriteCap (start size limit : Int) : Option Int :=
  if start < 0 || size < start then none
  else if limit > 0 && limit < size then some limit
  else some size

theorem initgroups_cap_bounded (start size limit cap : Int)
    (h : initgroupsWriteCap start size limit = some cap) :
    cap ≤ size ∧ (limit > 0 → cap ≤ limit) := by
  unfold initgroupsWriteCap at h
  by_cases h1 : start < 0 || size < start
  · simp [h1] at h
  · simp [h1] at h
    by_cases h2 : 0 < limit ∧ limit < size
    · simp [h2] at h
      omega
    · simp [h2] at h
      omega

def validatePamSessionArgs (pamhNonzero : Bool) (argc : Int) (argvIsNull : Bool) : Bool :=
  pamhNonzero && decide (argc ≥ 0) && (decide (argc == 0) || !argvIsNull)

theorem pam_rejects_null_handle (argc : Int) (argvIsNull : Bool) :
    validatePamSessionArgs false argc argvIsNull = false := by
  simp [validatePamSessionArgs]

theorem pam_rejects_neg_argc (pamhNonzero : Bool) (argc : Int) (argvIsNull : Bool)
    (h : argc < 0) :
    validatePamSessionArgs pamhNonzero argc argvIsNull = false := by
  have hge : ¬(argc ≥ 0) := by omega
  simp [validatePamSessionArgs, hge]

theorem id128_file_bounded (len : Nat) :
    (len ≤ maxId128FileBytes) → len ≤ 64 := by
  intro h
  exact h

end M55_1SystemdAbi
