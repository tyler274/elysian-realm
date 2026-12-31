/-
  Core-only Lean 4 formal invariants for `elysian-systemd-nss-pam`
  (`pack_nss_pam_state` / `unpack_nss_pam_state`, `DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def NSS_PAM_FAULT_BIT : Nat := 0x8000000000000000
def NSS_PAM_SESSIONS_MASK : Nat := 0xFFFFFFFF
def NSS_STATUS_NOTFOUND : Nat := 0
def NSS_STATUS_SUCCESS : Nat := 1
def NSS_STATUS_RETURN : Nat := 2
def PAM_SUCCESS : Nat := 0

def packNssPamState (faulted : Bool) (sessions : Nat) : Nat :=
  let s := sessions % (NSS_PAM_SESSIONS_MASK + 1)
  if faulted then NSS_PAM_FAULT_BIT + s else s

def unpackFaulted (word : Nat) : Bool :=
  decide (NSS_PAM_FAULT_BIT <= word)

def unpackSessions (word : Nat) : Nat :=
  word % (NSS_PAM_SESSIONS_MASK + 1)

theorem fault_bit_above_sessions_mask :
    NSS_PAM_SESSIONS_MASK < NSS_PAM_FAULT_BIT := by
  decide

theorem pack_unpack_faulted (faulted : Bool) (sessions : Nat) :
    unpackFaulted (packNssPamState faulted sessions) = faulted := by
  cases faulted <;> unfold unpackFaulted packNssPamState
  · simp [NSS_PAM_FAULT_BIT, NSS_PAM_SESSIONS_MASK]
    omega
  · simp [NSS_PAM_FAULT_BIT, NSS_PAM_SESSIONS_MASK]

theorem pack_unpack_sessions (faulted : Bool) (sessions : Nat)
    (h : sessions <= NSS_PAM_SESSIONS_MASK) :
    unpackSessions (packNssPamState faulted sessions) = sessions := by
  cases faulted <;> unfold unpackSessions packNssPamState <;>
    simp [NSS_PAM_FAULT_BIT, NSS_PAM_SESSIONS_MASK] at h ⊢ <;> omega

theorem status_codes_distinct :
    NSS_STATUS_NOTFOUND ≠ NSS_STATUS_SUCCESS ∧
    NSS_STATUS_SUCCESS ≠ NSS_STATUS_RETURN ∧
    NSS_STATUS_NOTFOUND ≠ NSS_STATUS_RETURN ∧
    PAM_SUCCESS = 0 := by
  decide
