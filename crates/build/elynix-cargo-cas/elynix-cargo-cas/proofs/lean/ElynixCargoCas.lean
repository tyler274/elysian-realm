/-
  Core-only Lean 4 formal invariants for `elynix-cargo-cas` lease retention
  and eviction safety (`DAB-3495`).
  Zero external imports, zero sorry/admit/axiom/native_decide.
-/

def isLeaseProtected (pinned : Bool) (expiresAt now : Nat) : Bool :=
  pinned || decide (now <= expiresAt)

def canEvictBlob (activeLease pinnedRoot : Bool) : Bool :=
  !activeLease && !pinnedRoot

theorem pinned_lease_always_protected (expiresAt now : Nat) :
    isLeaseProtected true expiresAt now = true := by
  simp [isLeaseProtected]

theorem unexpired_lease_protected (pinned : Bool) (expiresAt now : Nat)
    (h : now <= expiresAt) :
    isLeaseProtected pinned expiresAt now = true := by
  simp [isLeaseProtected, h]

theorem expired_unpinned_not_protected (expiresAt now : Nat)
    (h : expiresAt < now) :
    isLeaseProtected false expiresAt now = false := by
  have hnot : ¬ (now <= expiresAt) := by omega
  simp [isLeaseProtected, hnot]

theorem eviction_forbids_active_lease (pinnedRoot : Bool) :
    canEvictBlob true pinnedRoot = false := by
  simp [canEvictBlob]

theorem eviction_forbids_pinned_root (activeLease : Bool) :
    canEvictBlob activeLease true = false := by
  simp [canEvictBlob]

theorem eviction_iff_unreferenced (activeLease pinnedRoot : Bool) :
    canEvictBlob activeLease pinnedRoot = true ↔
      activeLease = false ∧ pinnedRoot = false := by
  cases activeLease <;> cases pinnedRoot <;> simp [canEvictBlob]
