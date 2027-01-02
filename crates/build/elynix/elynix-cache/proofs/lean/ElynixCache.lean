/-
  Core-only Lean 4 formal invariants for `elynix-cache` (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def EMPTY : Nat := 0
def UPLOADING : Nat := 1
def PUBLISHED : Nat := 2

def beginUpload (slot : Nat) : Option Nat :=
  if slot = EMPTY then some UPLOADING else none

def publishSlot (slot : Nat) : Option Nat :=
  if slot = UPLOADING then some PUBLISHED else none

theorem double_begin_upload_rejected (s s1 : Nat) (h1 : beginUpload s = some s1) :
    beginUpload s1 = none := by
  unfold beginUpload at h1 ⊢
  split at h1
  · cases h1; decide
  · cases h1

theorem publish_requires_uploading (s s1 : Nat) (h : publishSlot s = some s1) :
    s = UPLOADING ∧ s1 = PUBLISHED := by
  unfold publishSlot at h
  split at h
  · rename_i heq
    cases h
    exact ⟨heq, rfl⟩
  · cases h

theorem published_is_absorbing :
    beginUpload PUBLISHED = none ∧ publishSlot PUBLISHED = none := by
  decide
