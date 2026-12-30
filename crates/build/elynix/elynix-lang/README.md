# elynix-lang

Clean-room Nix language lexer, abstract syntax tree (AST), recursive-descent parser,
and flake metadata helpers (`flake.nix` AST inspection and `flake.lock` parsing).

## Design

- Zero external dependencies.
- `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]`.
- Strict configurable nesting depth guard (`DEFAULT_MAX_DEPTH = 128`) enforced on
  every recursive grammar production.
- Full Nix string interpolation tracking for both double-quoted (`"..."`) and
  indented (`''...''`) strings.
- Handles `let`/`in`, `with`, `inherit` (including `inherit (expr) ...;`),
  regular and `rec` attribute sets, dotted and dynamic keys, lists, simple and
  pattern lambdas (`?`, `...`, `@`), `if`/`then`/`else`, `assert`, paths, search
  paths, URIs, `#` and `/* ... */` comments, and all Nix operators with Nix
  precedence and associativity.
- Pure-Rust `flake.lock` JSON parsing and `flake.nix` metadata extraction with no
  external dependencies.

## License

Dual-licensed under `MIT OR Apache-2.0`.
