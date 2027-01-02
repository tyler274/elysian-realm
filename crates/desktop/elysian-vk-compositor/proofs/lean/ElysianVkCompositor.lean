-- SPDX-FileCopyrightText: Copyright 2026 Tyler Port
-- SPDX-License-Identifier: MIT OR Apache-2.0
-- Core-only Lean 4 scaffold invariants for DAB-3668 (M66.3).
-- Zero sorry, zero custom axioms.

namespace Elysian.VkCompositor

def MAX_DAMAGE_RECTS : Nat := 64
def MAX_SWAPCHAIN_IMAGES : Nat := 8
def FRAME_BUDGET_US : Nat := 500

theorem scaffold_bounds_positive :
    0 < MAX_DAMAGE_RECTS ∧ 0 < MAX_SWAPCHAIN_IMAGES ∧ 0 < FRAME_BUDGET_US := by
  decide

end Elysian.VkCompositor
