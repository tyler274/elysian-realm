# elysian-release-guard

Pure-safe (`#![forbid(unsafe_code)]`) SemVer 2.0.0, Conventional Commit bump,
workspace metadata/hygiene, topological publish-order, and `cargo-semver-checks`
wrapper CLI for the five Elysian Realm OS Stack repositories.

## Commands

- `check-semver <prev> <next> [--allow-equal]`
- `min-bump <current> <commit-subject...>`
- `check-workspace <manifest-path>`
- `check-tiers <tiers-manifest> <workspace-cargo-toml> [--emit-live]`
- `topo-order <crate:dep1,dep2 ...>`
- `semver-checks-cmd <crate> [--baseline-rev <rev>]`
