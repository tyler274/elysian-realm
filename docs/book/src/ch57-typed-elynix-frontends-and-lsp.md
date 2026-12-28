# Chapter 57. Typed `elynix` Frontends, Dependent Types, and Zed LSP (`M48`)

Milestone M48 adds a multi-frontend typed authoring stack on top of the
clean-room `elynix` derivation engine without introducing GHC runtime
dependencies or copyleft source code into the core toolchain.

## 57.1 Architecture & Shared Lowering Boundary

All four frontends converge on a single deterministic policy boundary:

- **`elynix-typed-ir` (`M48.1`)**: defines `TypedModule`, `TypedDrv`,
  `TargetTriple`, `LicenseTag`, `InputRef` (zero-IFD tagged), and
  `PolicyConstraint`. `lower_module` enforces `M28.6` PCI denials
  (`144d:a80a`, `144d:a80c`), protected host mounts (`/boot`, `/dev`, `/etc`,
  `/proc`, `/sys`, `/rpool`, `/var/lib/sbctl`), path bounds, bare `"/"`
  rejection, `args.len() <= 128`, capability masks, permissive license policy,
  and 3-color DFS cycle freedom before emitting canonical
  `elynix_drv::Derivation` values.
- **`elynix-rs-dsl` (`M48.2`)**: embeds typed derivation authoring in Rust using
  `ZeroIfd`/`HasIfd` typestate markers, compile-time PCI denylist assertions,
  and an opt-in `--features nightly-dsl` module (`adt_const_params` and RFC
  3762 `const_trait_impl`, avoiding `generic_const_exprs`).
- **`elynix-dep` (`M48.3`)**: provides a pure-Rust, Haskell-syntax
  dependent-type configuration frontend with zero GHC RTS dependency:
  layout-sensitive parser, QTT multiplicities (`0`/`1`/`omega`), `Pi`/`Sigma`,
  extensible row-polymorphic records, strict positivity checking, bounded NbE
  with `StepBudget`, and an incremental LSP server (`IncrementalWorkspace`).
- **`elynix-hs` (`M48.4`)**: defines the strict `elynix-typed-module/v1` JSON
  wire schema, an opt-in sandboxed GHC 9.12+ subprocess bridge (`env_clear()`,
  bounded wall time and output capture, reporting `[toolchain-optional]` when
  GHC is absent), and the cross-frontend differential `.drv` hash oracle
  (`tests/typed-elynix-drv-oracle.json`).

## 57.2 Comparing Nightly Rust DSL vs QTT Frontend vs GHC Bridge

| Criterion | `elynix-rs-dsl` | `elynix-dep` (QTT) | `elynix-hs` (GHC 9.12+) |
| --- | --- | --- | --- |
| Toolchain required | Stable Rust (optional nightly DSL) | Stable Rust (zero GHC RTS) | Opt-in GHC 9.12+ (`[toolchain-optional]`) |
| Static guarantees | Typestate `ZeroIfd`, const PCI/path checks | Dependent `Pi`/`Sigma`, QTT erasure/linearity, positivity, rows | Full Haskell type system via schema boundary |
| Measured warm eval (Zen 5) | `2.19 us/iter` (`26.0x` vs Nix eval) | `18.70 us/iter` (`3.0x` vs Nix eval) | `13.92 us/iter` JSON path (`4.1x` vs Nix eval) |
| Primary trade-off | Fastest lowering, Rust syntax | Dependent config types with tiny binary footprint | Maximum expressiveness, optional external compiler |

Full benchmark methodology and cold/warm/RSS measurements are recorded in
`docs/benchmarks/m48-typed-elynix-eval.md`.

## 57.3 Zed LSP Integration (`elynix-dep`)

`elynix-dep` ships a self-contained JSON-RPC 2.0 `Content-Length`-framed LSP
server with incremental FNV-1a document caching, diagnostics, hover (inferred
dependent types and QTT multiplicities), go-to-definition, and row-field
completion. In `M48.5`, `read_lsp_frame` enforces strict header limits
(`MAX_LSP_HEADERS = 64`, `MAX_LSP_HEADER_LINE_BYTES = 4096`) and
`json_get_raw_id` accepts only well-formed numeric IDs (optional single `-`
followed by ASCII digits).

## 57.4 Independent Security Audit (`M48.5`)

`crates/elynix/elynix-typed-audit` verifies all four frontends against
adversarial inputs (IFD bypass, `M28.6` PCI denials, protected paths, bare
`"/"`, argument overflow, cycles, parser bombs, NbE gas exhaustion, QTT
erasure bypass, duplicate row labels, LSP header floods, malformed JSON-RPC IDs,
wire schema bombs, and GHC flag injection) and confirms byte-identical `.drv`
hashes against `tests/typed-elynix-drv-oracle.json`. Detailed findings are
recorded in `docs/security/m48-typed-elynix-security-audit.md`.
