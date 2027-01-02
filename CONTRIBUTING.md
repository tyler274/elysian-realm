# Contributing to Elysian Realm

Thank you for contributing to **`elysian-realm`**. All five standalone
repositories in the Elysian Realm OS stack enforce PR-only default branches,
mandatory DCO 1.1 sign-off, Semantic Versioning 2.0.0, and reproducible
verification gates.

## 1. Local Setup & Git Hooks

Enable the repository hooks once per clone:

```sh
git config core.hooksPath .githooks
```

Hooks run:

- `.githooks/commit-msg` — enforces the DCO 1.1 `Signed-off-by:` trailer.
- `.githooks/pre-commit` — checks formatting and compilation.
- `.githooks/pre-push` — runs the local test suite before pushing.

## 2. Developer Certificate of Origin (DCO 1.1)

Every commit submitted in a pull request must certify the
[Developer Certificate of Origin 1.1](https://developercertificate.org/) by
including a `Signed-off-by:` trailer matching your commit identity:

```sh
git commit -s -m "feat(scope): concise summary"
```

Example trailer:

```text
Signed-off-by: Your Name <you@example.com>
```

If an earlier commit is missing sign-off, amend or rebase it with:

```sh
git commit --amend -s --no-edit
# or across a feature branch:
git rebase --signoff origin/main
```

`.github/workflows/dco.yml` fails closed on any non-merge PR commit missing a
valid `Signed-off-by:` trailer.

### Optional: SSH Commit Signing via Bitwarden SSH Agent

Cryptographic commit signing is optional and recommended alongside DCO 1.1.
With the Bitwarden desktop SSH agent enabled, configure Git locally:

```sh
git config --global gpg.format ssh
git config --global user.signingkey "ssh-ed25519 AAAA...your-public-key..."
git config --global commit.gpgsign true
# On Linux with Bitwarden's SSH agent socket:
export SSH_AUTH_SOCK="${HOME}/.bitwarden-ssh-agent.sock"
```

Never commit private keys, certificates, or tokens into any repository.

## 3. Commits, Pull Requests & Traceability

- **Conventional Commits:** Prefix commit subjects and PR titles with a type
  (`feat`, `fix`, `perf`, `refactor`, `docs`, `ci`, `chore`, `test`), optional
  scope, and `!` for breaking changes (`feat!: ...`).
- **Public Issue Linking:** Reference the matching public GitHub issue
  (`Refs #NN` or `Closes #NN`) tracked on
  [Project V2 #1](https://github.com/users/tyler274/projects/1). Internal
  planning keys (`DAB-NNN`) may be included alongside public issue numbers.
- **Canonical 6-Section PR Format:** Fill out `.github/PULL_REQUEST_TEMPLATE.md`
  honestly (`Summary`, `Traceability`, `Verification`, `Unverified`, `Impact`,
  `Safety`). Prefix every bullet in `## Unverified` with `[hardware-blocked]`
  or `[followup-required: DAB-NNN]`.
- **Verification Discipline:** State only commands you actually ran on the PR
  `HEAD`. Never claim bare-metal hardware verification from host unit tests or
  emulators.

## 4. Semantic Versioning 2.0.0 & Releases

- Crates follow [SemVer 2.0.0](https://semver.org/) and stay strictly monotonic
  against prior `v*` tags (`cargo run --locked -p xtask -- check-semver`).
- `.github/workflows/semver-check.yml` validates SemVer grammar, monotonicity,
  and strict `rustdoc` (`-D warnings -D rustdoc::broken_intra_doc_links`) on
  every pull request.
- Publishing to `crates.io` occurs exclusively from tagged GitHub Releases via
  `.github/workflows/release-publish.yml` (OIDC Trusted Publishing with
  `CARGO_REGISTRY_TOKEN` fallback).

## 5. Verification Commands

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
RUSTDOCFLAGS="-D warnings -D rustdoc::broken_intra_doc_links" \
  cargo doc --no-deps --locked
cargo run --locked -p xtask -- check-semver --manifest Cargo.toml --allow-equal
```

## 6. Code of Conduct

Participation in this repository is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
