-- SPDX-FileCopyrightText: Copyright 2026 Tyler Port
-- SPDX-License-Identifier: MIT OR Apache-2.0
-- Core-only Lean 4 invariants for DAB-3677 (M68.3).
-- Zero sorry, zero custom axioms.

namespace Elysian.XdgPortal

def MAX_PORTAL_REQUEST_BYTES : Nat := 16384
def MAX_PORTAL_CONSENTS : Nat := 256
def MAX_NOTIFICATIONS : Nat := 128
def MAX_INHIBITORS : Nat := 64

theorem portal_bounds_positive :
    0 < MAX_PORTAL_REQUEST_BYTES ∧ 0 < MAX_PORTAL_CONSENTS ∧
    0 < MAX_NOTIFICATIONS ∧ 0 < MAX_INHIBITORS := by
  decide

end Elysian.XdgPortal
