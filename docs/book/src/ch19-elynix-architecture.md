# Chapter 19. ElyNix Clean-Room Architecture

> **Status:** `[Shipped]` (clean-room pure-Rust `elynix` evaluator, store, and CLI).

ElyNix is Elysian-Realm's clean-room, pure-Rust, `#![forbid(unsafe_code)]`
implementation of the published Nix wire formats, derivation model, and
cryptographic cache metadata under `MIT OR Apache-2.0`.

## 19.1. Prior Art and Licensing Rationale

Two notable open-source Rust efforts explore parts of the Nix ecosystem:

- **Snix** (formerly Tvix) uses a modular bytecode evaluator and content-addressed
  store (`castore`) architecture under `GPL-3.0-only`.
- **jdix** explores a minimal `#![forbid(unsafe_code)]` rootless/bubblewrap
  approach under `MIT`.

ElyNix is implemented **clean-room** from published Nix format specifications
and black-box differential testing against host `nix` (zero GPL-3.0 Snix/Tvix
code and zero C++ Nix/Lix code). Dual-licensing under `MIT OR Apache-2.0`
matches the rest of the Elysian-Realm stack and enables full integration into
permissive kernel, bootloader, and tooling crates alongside formal verification.

## 19.2. Workspace Architecture (`crates/elynix/`)

The standalone virtual workspace under `crates/elynix/` contains zero-dependency
`#![forbid(unsafe_code)]` crates spanning wire formats, evaluation, storage, and
sandboxed builds:

| Crate | Responsibility |
| --- | --- |
| `elynix-compat` | Nix-Base32 codec (`0123456789abcdfghijklmnpqrsvwxyz`), Base64/hex codecs, FIPS 180-4 SHA-256, `StorePath` validator, and output hash calculators (`source`, `text`, `fixed`, `fixed:r`, `output:<name>`) |
| `elynix-nar` | Streaming canonical `nix-archive-1` encoder, strict decoder, and SHA-256 hasher enforcing 8-byte zero padding, sorted unique directory entries, traversal rejection, and trailing-byte rejection |
| `elynix-drv` | Lossless ATerm `.drv` parser, serializer, FOD/`__structuredAttrs` helpers, and acyclic sorted DAG validator |
| `elynix-narinfo` | `.narinfo` parser, canonical fingerprint builder, pure-Rust SHA-512, and RFC 8032 Ed25519 verifier enforcing canonical `S < L` scalars and fail-closed trust checks |
| `elynix-lang` / `elynix-eval` (`#105`, `DAB-743`) | Clean-room Nix lexer, parser, bytecode VM, builtins, JSON serializer, and evaluation differential oracle |
| `elynix-store` (`#109`, `DAB-744`) | Store database, ZFS CoW trait, Nix daemon `1.35`/`1.37` wire codec, verified GC, and Loom DPOR checks (`#111`, `DAB-759`) |
| `elynix-build` / `elynix-cache` (`#114`, `DAB-745`) | Sandboxed derivation builder, FOD/planner/queue state machines, binary cache client/server, and Loom checks |

Wave `41R.6` (`elysian-realm#116`) adds unbounded Verus proofs for refcount
bounds, GC root/mark preservation, and evaluator step-budget monotonicity in
`crates/formal/elysian-milestone-audits/proofs/verus/elysian_realm_invariants.rs`
(originally `formal/verus/elysian_realm_invariants.rs`, colocated in `#550`).

## 19.3. Formal Verification & Black-Box Differential Oracle

Every crate ships zero-`kani::assume` Kani harnesses and strict-provenance
Miri tests (with leak detection enabled). Key proven invariants include:

- Nix-Base32 roundtrip bijectivity and rejection of omitted characters
  (`e`, `o`, `u`, `t`).
- `StorePath` and NAR entry name rejection of traversal (`.`, `..`, `/`) and
  NUL bytes.
- NAR encoder/decoder rejection of unsorted/duplicate entries and trailing
  bytes, plus checked 8-byte alignment rounding.
- ATerm `.drv` roundtrip fidelity and self-cycle detection in `validate_dag`.
- Ed25519 canonical scalar (`S < L`) boundary enforcement and fail-closed
  `.narinfo` verification against empty trust sets and unsigned records.

`nix/packages/elynix-diff-oracle/` runs live black-box differential checks
against host `nix-store --dump`, `nix-hash --type sha256 --base32`,
`nix eval builtins.toFile`, and real `/nix/store/*.drv` files, confirming
byte-for-byte wire compatibility.
