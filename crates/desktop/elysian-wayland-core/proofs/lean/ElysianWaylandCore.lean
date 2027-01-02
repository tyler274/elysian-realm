-- SPDX-FileCopyrightText: Copyright 2026 Tyler Port
-- SPDX-License-Identifier: MIT OR Apache-2.0
-- Core-only Lean 4 scaffold invariants for DAB-3666 (M66.1).
-- Zero sorry, zero custom axioms.

namespace Elysian.WaylandCore

def WL_HEADER_BYTES : Nat := 8
def MAX_WL_MSG_BYTES : Nat := 65536
def MAX_WL_FDS_PER_MSG : Nat := 16
def MAX_WL_OBJECTS : Nat := 1024

theorem scaffold_bounds_positive :
    0 < WL_HEADER_BYTES ∧ 0 < MAX_WL_MSG_BYTES ∧ 0 < MAX_WL_FDS_PER_MSG ∧ 0 < MAX_WL_OBJECTS := by
  decide

end Elysian.WaylandCore
