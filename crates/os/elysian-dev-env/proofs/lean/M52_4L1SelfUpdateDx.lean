/-
  Core Lean 4 formal model for M52.4 (DAB-3451): elysian-dev-env SSH mux guards.
-/

namespace M52_4L1SelfUpdateDx

def SSH_CONTROL_PERSIST_SECS : Nat := 60
def M52_CONTROL_DIR_MODE : Nat := 448

def controlDirOk (mode : Nat) (isSymlink : Bool) : Bool :=
  !isSymlink && (mode % 512 == M52_CONTROL_DIR_MODE)

theorem control_dir_rejects_symlink (mode : Nat) :
    controlDirOk mode true = false := by
  simp [controlDirOk]

theorem control_dir_accepts_0700 : controlDirOk 448 false = true := by
  decide

theorem control_dir_rejects_0755 : controlDirOk 493 false = false := by
  decide

theorem persist_secs_exact : SSH_CONTROL_PERSIST_SECS = 60 := by
  rfl

end M52_4L1SelfUpdateDx
