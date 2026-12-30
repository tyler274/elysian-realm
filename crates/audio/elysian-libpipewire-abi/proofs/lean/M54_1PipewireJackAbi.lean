-- SPDX-FileCopyrightText: Copyright 2026 Tyler Port
-- SPDX-License-Identifier: MIT OR Apache-2.0
-- Core-only Lean 4 mechanization for DAB-3456 (M54.1) PipeWire and JACK ABI
-- ring/span bounds. Zero sorry, zero custom axioms.

namespace Elysian.M54_1PipewireJackAbi

def MAX_STREAM_BUFFERS : Nat := 32
def PW_MAX_MMAP_BYTES : Nat := 67108864
def JACK_MIN_BUFFER_SIZE : Nat := 16
def JACK_MAX_BUFFER_SIZE : Nat := 8192
def JACK_MIN_SAMPLE_RATE : Nat := 8000
def JACK_MAX_SAMPLE_RATE : Nat := 384000

theorem spa_chunk_within_map
    (mapLen mapOffset maxSize chunkOffset chunkSize : Nat)
    (hMap : mapOffset + maxSize ≤ mapLen)
    (hChunk : chunkOffset + chunkSize ≤ maxSize) :
    mapOffset + chunkOffset + chunkSize ≤ mapLen := by
  omega

theorem ring_slot_within_total
    (totalBytes slotCount slotBytes idx : Nat)
    (hFit : slotCount * slotBytes ≤ totalBytes)
    (hIdx : idx < slotCount) :
    (idx + 1) * slotBytes ≤ totalBytes := by
  have h1 : idx + 1 ≤ slotCount := Nat.succ_le_of_lt hIdx
  have h2 : (idx + 1) * slotBytes ≤ slotCount * slotBytes := Nat.mul_le_mul_right slotBytes h1
  exact Nat.le_trans h2 hFit

theorem jack_buffer_bounds_witness :
    JACK_MIN_BUFFER_SIZE ≤ 256 ∧ 256 ≤ JACK_MAX_BUFFER_SIZE := by
  decide

theorem jack_rate_bounds_witness :
    JACK_MIN_SAMPLE_RATE ≤ 48000 ∧ 48000 ≤ JACK_MAX_SAMPLE_RATE := by
  decide

end Elysian.M54_1PipewireJackAbi
