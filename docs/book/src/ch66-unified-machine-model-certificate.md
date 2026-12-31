# Chapter 66. Unified End-to-End Machine-Model Certificate (`M56.3`)

Milestone `M56.3` (`DAB-3466`) introduces `elysian-machine-cert`, a clean-room,
`#![forbid(unsafe_code)]`, `MIT OR Apache-2.0` crate that binds verified
digests across all six Elysian formal machine-model and differential-oracle
domains into a single canonical, domain-separated SHA-256 certificate.

## 66.1 Six-Pillar Certificate Architecture

| Pillar | Wire Identifier | Source Crates | Certified Evidence |
| --- | --- | --- | --- |
| 1 | `rattle_antt` | `elysian-rattle-target`, `elysian-antt-bridge` | Clean-cache `antt-core --show` Core-only verdict and zero-C swap blueprint |
| 2 | `uefi` | `elysian-uefi-model` | Measured-boot handover trace (`ExitBootServices`, TPM2 PCR 7, `HandoverContract`) |
| 3 | `x86_64` | `elysian-x86-model-oracle` | Canonical virtual-address trace (4-level / LA57) |
| 4 | `aarch64` | `elysian-aarch64-model` | Stage-1 MMU translation trace |
| 5 | `riscv64` | `elysian-riscv64-model` | `Sv39`, PMP, RVV 1.0 `vsetvl`, and `riscv_hwprobe` trace |
| 6 | `simpipe_diff` | `elysian-simpipe-oracle` | Differential `riscv_hwprobe` and RVV 1.0 parity metrics |

See Chapter 60 (`ch60-rattle-antt-and-formal-machine-models.md`) for the
individual M50 formal model specifications and Chapter 61
(`ch61-riscv64-parity-and-simpipe-oracle.md`) for the confined black-box
`simpipe` oracle isolation boundary.

## 66.2 Domain-Separated Digest Format

`elysian-machine-cert` reuses `elysian_uefi_model::sha256` with unambiguous
domain separation and length prefixing:

- **Per-domain digest**:
  `SHA-256("elysian-machine-cert:v1:domain:" || domain_name || ":" || u64_le(payload_len) || payload)`
- **Certificate root digest**:
  `SHA-256("elysian-machine-cert:v1:root:" || u32_le(schema_version) || u64_le(epoch) || artifact_digest || u64_le(entry_count) || entries...)`
  where every entry encodes `u32_le(domain_len) || domain || u32_le(schema_version) || u32_le(check_count) || digest[32] || u32_le(label_len) || label`.
- **Canonical ordering**: entries must appear in the exact order
  `[rattle_antt, uefi, x86_64, aarch64, riscv64, simpipe_diff]`, matching
  `ALL_DOMAINS_MASK` (`0b0011_1111`, decimal `63`).
- **Verification**: `verify_certificate` rejects unsupported schema versions,
  zero epochs or digests, missing/duplicate/reordered domains, invalid entry
  bounds, unknown high bits in `domain_mask`, and mismatched root digests using
  constant-time 32-byte comparison (`ct_eq_32`).

Serialized deterministic JSON output uses `elysian_antt_bridge::json_escape`
and enforces `MAX_CERT_JSON_BYTES` (`32 KiB`).

## 66.3 Fail-Closed Issuance Rules

`issue_certificate` refuses to mint a certificate unless every pillar satisfies
its verification contract:

1. `epoch >= 1` and `artifact_digest != [0; 32]`.
2. Zero-C swap blueprint passes `verify_zero_c_swap_blueprint`, and the Rattle
   verdict binds the exact `artifact_digest` with non-empty `module`,
   `target_triple`, and `verified_decls >= 1`.
3. Each of the four `CrossIsaTrace` pillars matches its expected `ModelDomain`,
   has at least one event, maintains contiguous sequence numbers starting at
   `0`, contains no cross-domain or failing (`ok == false`) events, matches
   `artifact_digest` whenever non-zero, and serializes within
   `MAX_TRACE_JSON_BYTES`.
4. `simpipe_metrics` matches `SCHEMA_VERSION`, has positive `cycles` and
   `instructions`, and passes `elysian_simpipe_oracle::verify_full_parity`.

## 66.4 CLI and Oracle Integration

The crate ships a standalone `#![forbid(unsafe_code)]` CLI binary
(`crates/formal/elysian-machine-cert/src/main.rs`) and a pure library oracle
hook (`verify_machine_cert_summary`):

```sh
elysian-machine-cert emit [--json]
elysian-machine-cert verify [--json]
elysian-machine-cert self-test [--json]
```

`verify_machine_cert_summary` returns `(domain_count, root_digest_hex)` so
`elysian-oracle` can register the unified certificate check without duplicating
domain verification logic.

## 66.5 Formal Verification and Hardware Gates

Four zero-`kani::assume` bounded Kani harnesses are included in
`crates/formal/elysian-machine-cert/src/kani_proofs.rs`:

- `kani_domain_mask_completeness`: verifies `ALL_DOMAINS_MASK` equals the OR of
  all six unique domain bits and rejects any incomplete or extra-bit mask.
- `kani_ct_eq_32_exact`: proves `ct_eq_32(a, b) == (a == b)` across symbolic
  differences.
- `kani_entry_bounds_rejects_zero_or_oversized`: proves entry-bound rejection
  on zero schema/count/digest and empty or oversized labels.
- `kani_hex_encode_32_len_and_lowercase`: proves fixed 64-byte lower-case hex
  output over symbolic byte fills.

Physical silicon attestation, live TPM2 PCR quotes, and external Mode 2
`simpipe` subprocess execution remain `[hardware-blocked: DAB-638]` and
outside the deterministic offline reference certificate.
