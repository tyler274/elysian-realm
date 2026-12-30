-- Lean 4 Core-only formal proof for M46.2 (`crates/elysian-vmm-usernet`).
-- Zero sorry, zero admit, zero axiom, zero unsafe, zero implemented_by, zero extern.

namespace M46_2VmmUsernet

def MIN_HOSTFWD_PORT : Nat := 1024
def MAX_HOSTFWD_PORT : Nat := 65535
def DEFAULT_MAX_FLOWS : Nat := 256
def DEFAULT_FLOW_IDLE_SECS : Nat := 300
def MIN_FRAME_BYTES : Nat := 14
def MAX_FRAME_BYTES : Nat := 1514
def LOOPBACK_IPV4_U32 : Nat := 2130706433
def GATEWAY_IPV4_U32 : Nat := 167772674
def GUEST_IPV4_U32 : Nat := 167772687

def isBlockedCidr (a b : Nat) : Bool :=
  a == 0 ||
  a == 10 ||
  (a == 100 && 64 <= b && b <= 127) ||
  a == 127 ||
  (a == 169 && b == 254) ||
  (a == 172 && 16 <= b && b <= 31) ||
  (a == 192 && b == 168) ||
  224 <= a

def validHostFwd (hostIp hostPort guestPort : Nat) : Bool :=
  hostIp == LOOPBACK_IPV4_U32 &&
  MIN_HOSTFWD_PORT <= hostPort &&
  hostPort <= MAX_HOSTFWD_PORT &&
  1 <= guestPort

def reserveSlot (active maxFlows : Nat) : Nat :=
  if active < maxFlows then active + 1 else active

def releaseSlot (active : Nat) : Nat :=
  active - 1

theorem hostfwd_implies_loopback_and_unprivileged
    (hostIp hostPort guestPort : Nat)
    (h : validHostFwd hostIp hostPort guestPort = true) :
    hostIp = LOOPBACK_IPV4_U32 ∧ MIN_HOSTFWD_PORT ≤ hostPort ∧ 1 ≤ guestPort := by
  unfold validHostFwd at h
  simp [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h
  exact ⟨h.1.1.1, h.1.1.2, h.2⟩

theorem metadata_ip_always_blocked : isBlockedCidr 169 254 = true := by
  decide

theorem loopback_ip_always_blocked : isBlockedCidr 127 0 = true := by
  decide

theorem rfc1918_10_blocked : isBlockedCidr 10 0 = true := by
  decide

theorem rfc1918_172_blocked : isBlockedCidr 172 16 = true := by
  decide

theorem rfc1918_192_blocked : isBlockedCidr 192 168 = true := by
  decide

theorem reserveSlot_preserves_bound (active maxFlows : Nat) (h : active ≤ maxFlows) :
    reserveSlot active maxFlows ≤ maxFlows := by
  unfold reserveSlot
  split <;> omega

theorem releaseSlot_preserves_bound (active maxFlows : Nat) (h : active ≤ maxFlows) :
    releaseSlot active ≤ maxFlows := by
  unfold releaseSlot
  omega

theorem reserve_then_release_identity (active maxFlows : Nat) (h : active < maxFlows) :
    releaseSlot (reserveSlot active maxFlows) = active := by
  unfold reserveSlot releaseSlot
  simp [h]

end M46_2VmmUsernet
