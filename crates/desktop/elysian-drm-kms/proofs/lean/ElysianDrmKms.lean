-- SPDX-FileCopyrightText: Copyright 2026 Tyler Port
-- SPDX-License-Identifier: MIT OR Apache-2.0
-- Core-only Lean 4 scaffold invariants for DAB-3667 (M66.2).
-- Zero sorry, zero custom axioms.

namespace Elysian.DrmKms

def MAX_KMS_CRTC : Nat := 8
def MAX_KMS_PLANES : Nat := 32
def MAX_EDID_BYTES : Nat := 512

theorem scaffold_bounds_positive :
    0 < MAX_KMS_CRTC ∧ 0 < MAX_KMS_PLANES ∧ 0 < MAX_EDID_BYTES := by
  decide

end Elysian.DrmKms
