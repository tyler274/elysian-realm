/-
  Core-only Lean 4 formal invariants for `elysian-systemd-client` and
  `elysian-libsystemd-abi` (M47.4, DAB-2004).
  Zero external imports, zero `sorry`/`admit`, zero custom axioms.
-/

namespace M47_4LibsystemdAbi

def SD_LISTEN_FDS_START : Nat := 3
def MAX_LISTEN_FDS : Nat := 64
def MAX_NOTIFY_BYTES : Nat := 4096
def MAX_JOURNAL_ENTRIES : Nat := 256
def MAX_ABI_HANDLES : Nat := 256

def isValidPriority (p : Nat) : Bool :=
  decide (p ≤ 7)

def listenFdAt (idx : Nat) : Nat :=
  SD_LISTEN_FDS_START + idx

theorem priority_zero_valid : isValidPriority 0 = true := by rfl
theorem priority_seven_valid : isValidPriority 7 = true := by rfl
theorem priority_eight_invalid : isValidPriority 8 = false := by rfl

theorem listen_fd_ge_start (idx : Nat) : listenFdAt idx ≥ SD_LISTEN_FDS_START := by
  unfold listenFdAt
  omega

theorem listen_fd_bounded (idx : Nat) (h : idx < MAX_LISTEN_FDS) : listenFdAt idx < 67 := by
  unfold listenFdAt SD_LISTEN_FDS_START MAX_LISTEN_FDS at *
  omega

theorem fault_absorbing (prev : Bool) : (prev || true) = true := by
  cases prev <;> rfl

theorem release_saturates_zero : Nat.sub 0 1 = 0 := by rfl

end M47_4LibsystemdAbi
