# Milestones M25/M26 Independent Purple-Team Security Audit (`DAB-1439`..`DAB-1444`)

Independent Purple-Team threat model and formal verification baseline covering
Wave 85 (`85A` through `85F`) under the faulty and malicious hardware threat
model (`DAB-1213`).

## Separation of Duties

Authored strictly independently of Tracks `85A` through `85F`. Paired with the
pure-safe (`#![forbid(unsafe_code)]`) auditor crate
`crates/elysian-pnr-sta-audit/` and the standalone Verus model
`formal/verus/w85g_pnr_sta_audit.rs`.

## Attack Surface Matrix

| Surface | Track | Threat Vectors Audited | Enforcing Guard |
| --- | --- | --- | --- |
| Dual-engine simulator | `85A` (`DAB-1439`) | Malformed `VCD`/`FST`/`SDF` DoS, deep nesting, unbounded tokens, negative/NaN/Inf delays | `format_dos_audit::validate_constraint_or_trace`, `validate_sdf_delay_ps` |
| Formal HW solver & LEC | `85B` (`DAB-1440`) | Unbounded BMC depth/clauses, zero vars, miter input/output port mismatch, empty obligation ID | `solver_audit::validate_bmc_and_miter` / `is_bmc_and_miter_valid` |
| GPU analytical placement | `85C` (`DAB-1441`) | Out-of-bounds/wrapping cell coordinates, site-type mismatch, cell overlap, moved fixed pins, clock-region overflow, NaN/Inf/negative GPU scores | `placement_audit::validate_placement_cell`, `rects_overlap`, `validate_placement_score` |
| RT-Core BVH routing & DRC | `85D` (`DAB-1442`) | Shared-PIP short circuits, self-loops, BVH node index OOB, clock-tree isolation leak, dirty DRC | `routing_audit::validate_route_segment`, `validate_no_pip_short` |
| Multi-corner STA & `SDC`/`XDC` | `85E` (`DAB-1443`) | Unbounded `SDC`/`SDF` DoS, control bytes, Tcl command injection (`exec`, `source`, `eval`, `open`, `file delete`, backticks, `$(...)`) | `format_dos_audit::validate_constraint_or_trace`, `validate_sdf_delay_ps` |
| PR/DFX partial reconfig | `85F` (`DAB-1444`) | Static-region frame write, disabled frame-lock latch, cross-RP write without matching PPLOC, wrapping frame address | `dfx_audit::validate_dfx_frame_write` / `is_dfx_frame_write_allowed` |

## Cross-Track PR Security Review Status

PRs for Tracks `85A` through `85F` were not yet submitted when this audit
baseline was created. Each PR receives an independent Purple-Team review before
merge when its author tags `@browser-qa`.

| Track | Ticket | Status |
| --- | --- | --- |
| `85A` | `DAB-1439` | Pending PR submission |
| `85B` | `DAB-1440` | Pending PR submission |
| `85C` | `DAB-1441` | Pending PR submission |
| `85D` | `DAB-1442` | Pending PR submission |
| `85E` | `DAB-1443` | Pending PR submission |
| `85F` | `DAB-1444` | Pending PR submission |

## Formal & Dynamic Proof Anchors

- **Verus** (`formal/verus/w85g_pnr_sta_audit.rs`, standalone `fn main() {}`, 0 escapes): 20 `proof fn`s covering placement, routing, PR/DFX frame isolation, formal solver bounds, and non-vacuity witnesses.
- **Kani** (`crates/elysian-pnr-sta-audit/src/kani_proofs.rs`, 0 `kani::assume`): 4 symbolic harnesses over all 4 pure scalar kernels.
- **Loom DPOR** (`crates/elysian-pnr-sta-audit/src/loom_tests.rs`): concurrent `AtomicPnrAuditLedger` causal visibility and zero lost updates.
- **Miri** (Tree Borrows, strict provenance, leak detection ON): unit suite across all 5 audit modules.
- **Manifest:** `formal/proof-manifest.d/w85g-pnr-sta-audit.toml` (`binding = "model-bound"`, `unbound = 0`).

## Clean-Room & Safety Boundaries

- Strictly `MIT OR Apache-2.0`; zero GPL/CDDL source code copied from external simulators, solvers, STA, or P&R tools.
- Zero hardcoded drive serials, zero secrets, zero modifications to `/home/luluco/code/*` or `/etc/nixos`.
