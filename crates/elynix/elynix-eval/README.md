# elynix-eval

Clean-room Nix bytecode compiler, lazy-thunk virtual machine (VM) with blackhole
infinite-recursion detection, string-context propagation, pure-Rust JSON codec,
and core `builtins.*` implementations.

## Design

- Zero external runtime dependencies outside sibling crate `elynix-lang`.
- `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]`.
- Arena-indexed heap (`ThunkId`, `EnvId`, `ListId`, `AttrId`) with zero `Rc`
  cycles, ensuring leak-free execution under Miri even on recursive bindings and
  blackholed cycles.
- Explicit thunk lifecycle (`Unevaluated` -> `Blackhole` -> `Evaluated`) with
  structured `InfiniteRecursion` errors and `tryEval` reset handling.
- String-context tracking (`Plain`, `Path`, `Derivation`, `Output`) propagated
  across string interpolation, `+`, `concatStringsSep`, and `toString`.
- Step-budget and call-depth guards prevent runaway evaluation.
- Core builtins: `map`, `filter`, `foldl'`, `attrNames`, `attrValues`,
  `getAttr`, `hasAttr`, `listToAttrs`, `concatStringsSep`, `substring`,
  `stringLength`, `typeOf`, `toJSON`, `fromJSON`, `isNull`, `elem`, `head`,
  `tail`, `length`, `genList`, `sort`, `merge` (attrset update `a // b`; note
  host Nix 2.35 uses `//` rather than `builtins.merge`), plus `tryEval`,
  `throw`, `abort`, `toString`, `mapAttrs`, `removeAttrs`, `intersectAttrs`,
  `concatLists`, `concatMap`, `any`, `all`, `elemAt`, `add`, `sub`, `mul`,
  `div`, `lessThan`, `seq`, `deepSeq`, and type predicates.

## License

Dual-licensed under `MIT OR Apache-2.0`.
