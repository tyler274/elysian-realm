-- SPDX-FileCopyrightText: Copyright 2026 Tyler Port
-- SPDX-License-Identifier: MIT OR Apache-2.0
-- Core-only Lean 4 invariants for DAB-3672 (M67.3).
-- Zero sorry, zero custom axioms.

namespace Elysian.OpensslAbi

def CENSUS_UNIQUE_SYMBOLS : Nat := 534
def CENSUS_LIBSSL_SYMBOLS : Nat := 125
def CENSUS_LIBCRYPTO_SYMBOLS : Nat := 407
def CENSUS_LIBPAM_SYMBOLS : Nat := 2
def CENSUS_DEPRECATED_SYMBOLS : Nat := 14
def ERR_RING_CAPACITY : Nat := 64
def BIO_MAX_BUFFER_BYTES : Nat := 65536
def MAX_ALPN_PROTOCOLS : Nat := 16
def MAX_CIPHER_SUITES : Nat := 32

theorem census_partition_exact :
    CENSUS_LIBSSL_SYMBOLS + CENSUS_LIBCRYPTO_SYMBOLS + CENSUS_LIBPAM_SYMBOLS =
      CENSUS_UNIQUE_SYMBOLS := by
  decide

theorem bounds_positive :
    0 < CENSUS_DEPRECATED_SYMBOLS ∧
      0 < ERR_RING_CAPACITY ∧
      0 < BIO_MAX_BUFFER_BYTES ∧
      0 < MAX_ALPN_PROTOCOLS ∧
      0 < MAX_CIPHER_SUITES := by
  decide

end Elysian.OpensslAbi
