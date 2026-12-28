# Milestone M48 Purple-Team Security Audit: Typed `elynix` Frontends & LSP

- **Ticket**: `DAB-3296` / `DAB-1213` (Milestone `M48.5`, independent separation-of-duties review of `M48.1`-`M48.4`)
- **Audited Commits** (`tyler274/elysian-realm` `main`):
  - `M48.1`: `#407` (`fa7a98f3`, `crates/elynix/elynix-typed-ir`)
  - `M48.2`: `#408` (`47e34cd0`, `crates/elynix/elynix-rs-dsl`)
  - `M48.3`: `#409` (`a82df274`, `crates/elynix/elynix-dep`)
  - `M48.4`: `#412` (`c40ddbe9`, `crates/elynix/elynix-hs`, `tests/typed-elynix-drv-oracle.json`)
- **Companion crate**: `crates/elynix/elynix-typed-audit` (`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`)
- **Formal artifacts**: `formal/verus/m48_elynix_typed_audit.rs`, `formal/lean/M48ElynixTypedAudit.lean`, `formal/proof-manifest.d/m48-elynix-typed-audit.toml`

## Executive Summary

All four Milestone M48 crates are clean-room `MIT OR Apache-2.0`,
`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` Rust crates with zero
`unsafe` blocks, zero external runtime or C dependencies beyond internal
`elynix-*` workspace siblings, zero GPL/LGPL/AGPL contamination, and zero
committed GHC or vendor binaries.

No critical or high-severity vulnerabilities were found. Three low-severity
hardening items (`M48-1`, `M48-2`, `M48-3`, `M48-5`) surfaced during the
`M48.1`-`M48.4` reviews (`#6286`, `#6301`, `#6327`) are **fixed in this PR**
and guarded by regression checks in `elynix-typed-audit`.

## Findings Matrix

| ID | Severity | Location | Finding | Status |
| --- | --- | --- | --- | --- |
| `M48-1` | Low | `crates/elynix/elynix-dep/src/lsp.rs` (`read_lsp_frame`) | No cap on header line length or header count before `\r\n\r\n` (`CWE-400`, `#6301`). | **Fixed in this PR**: enforces `MAX_LSP_HEADERS = 64` and bounded `fill_buf`/`consume` line reading capped at `MAX_LSP_HEADER_LINE_BYTES = 4096`. |
| `M48-2` | Low | `crates/elynix/elynix-dep/src/lsp.rs` (`json_get_raw_id`) | Accepted arbitrary `-`/digit runs (for example `---1`), allowing malformed JSON-RPC responses (`#6301`). | **Fixed in this PR**: accepts only an optional single leading `-` followed by one or more ASCII digits. |
| `M48-3` | Low | `crates/elynix/elynix-typed-ir/src/lowering.rs` (`validate_store_path`, `lower_drv`) | Accepted bare `"/"` (no non-empty segment) and imposed no explicit `drv.args.len()` cap (`#6286`). | **Fixed in this PR**: rejects bare `"/"` and caps `drv.args.len() <= 128` (matching `elynix-rs-dsl::MAX_DRV_ARGS`). |
| `M48-4` | Low | `crates/elynix/elynix-hs/src/bridge.rs:147` (`probe_ghc`) | Calls `cmd.output()` without a wall-clock timeout or stdout size cap (`#6327`). | Documented (trusted local GHC binary only; `run_ghc_emitter` already bounds wall time, stdout, and stderr with `env_clear()`). |
| `M48-5` | Low | `crates/elynix/elynix-hs/src/schema.rs:560` | Used `(*n as usize).min(MAX_PATH_BYTES)` which silently truncates on 32-bit targets (`#6327`). | **Fixed in this PR**: uses `usize::try_from(*n).unwrap_or(MAX_PATH_BYTES).min(MAX_PATH_BYTES)`. |
| `M48-6` | Info (Pass) | `crates/elynix/elynix-rs-dsl` | `ZeroIfd`/`HasIfd` typestate, compile-time `M28.6` PCI denylist (`144d:a80a`, `144d:a80c`), `MAX_DRV_ARGS = 128`, RFC 3762 `const_trait_impl`, zero `generic_const_exprs`. | Verified in `audit_rs_dsl` (note: `Drv::arg()` still pushes before `into_typed_drv()` rejects `> 128` args). |
| `M48-7` | Info (Pass) | All four `M48` crates | Provenance, license, and binary scan across `Cargo.toml` and `src/`. | `license.workspace = true` (`MIT OR Apache-2.0`), `0` `unsafe` hits, `0` GPL/LGPL/AGPL mentions, `0` `.hi`/`.o`/`.a`/`.so`/`.ghc` binaries. |

## Adversarial Coverage (`elynix-typed-audit`)

- **`elynix-typed-ir`**: `M28.6` PCI denylist (`144d:a80a`, `144d:a80c`), IFD
  rejection under default zero-IFD policy, bare `"/"`, traversal (`..`),
  case-insensitive protected paths (`/BOOT`, `/rpool`, `/VAR/LIB/SBCTL`), NUL
  control bytes, double slashes, `> 128` args, and 3-color DFS dependency cycles.
- **`elynix-rs-dsl`**: `ZeroIfd` canonical lowering, `> MAX_DRV_ARGS` rejection,
  and bare `"/"` rejection.
- **`elynix-dep`**: oversized source (`> MAX_SOURCE_BYTES`), deeply nested
  expression depth bomb, `StepBudget` clamping to `MAX_NBE_STEPS`, QTT
  `0`-multiplicity erasure violation, duplicate row-label collision, LSP header
  flood, oversized LSP header line, and malformed `---1` JSON-RPC ID.
- **`elynix-hs`**: oversized wire JSON (`> MAX_WIRE_BYTES`), excessive nesting
  (`> MAX_JSON_DEPTH`), duplicate keys, unknown fields, GHC CLI flag injection
  (`--numeric-version`), protected bridge paths, timeout clamping
  (`1..=MAX_GHC_TIMEOUT_MS`), and byte-identical cross-frontend `.drv` oracle
  verification against `tests/typed-elynix-drv-oracle.json`.

## Residual Scope

- Mode 2 live GHC 9.12+ subprocess execution remains `[toolchain-optional]` in
  default CI environments without GHC 9.12+ installed.
