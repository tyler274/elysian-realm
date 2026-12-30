/-
  Core Lean 4 formal model for M47.5 (DAB-2005):
  elysian-systemd-cli and elysian-systemd-nss-pam invariants.
-/

namespace M47_5SystemdCliNssPam

def MAX_CLI_ARGS : Nat := 256
def MAX_CLI_ARG_LEN : Nat := 4096
def MAX_VARLINK_MSG_BYTES : Nat := 16384
def MAX_NSS_ACCOUNTS : Nat := 512
def MAX_PAM_HANDLES : Nat := 256
def DYNAMIC_UID_MIN : Nat := 61184
def DYNAMIC_UID_MAX : Nat := 65519

def isSafeFieldByte (b : Nat) : Bool :=
  b >= 32 && b != 127 && b != 58

def isCanonicalExitCode (c : Int) : Bool :=
  0 <= c && c <= 5

def packFaultActive (faulted : Bool) (active : Nat) : Bool × Nat :=
  (faulted, active)

def latchFault (s : Bool × Nat) : Bool × Nat :=
  (true, s.2)

theorem bounds_positive :
    MAX_CLI_ARGS > 0 ∧ MAX_CLI_ARG_LEN > 0 ∧ MAX_VARLINK_MSG_BYTES ≥ MAX_CLI_ARG_LEN ∧
    MAX_NSS_ACCOUNTS > 0 ∧ MAX_PAM_HANDLES > 0 := by
  decide

theorem dynamic_uid_range_valid : DYNAMIC_UID_MIN < DYNAMIC_UID_MAX := by
  decide

theorem nul_rejected_from_nss_field : isSafeFieldByte 0 = false := by
  decide

theorem colon_rejected_from_nss_field : isSafeFieldByte 58 = false := by
  decide

theorem canonical_exit_rejects_negative : isCanonicalExitCode (-1) = false := by
  decide

theorem fault_latch_absorbs (s : Bool × Nat) : (latchFault s).1 = true := by
  rfl

end M47_5SystemdCliNssPam
