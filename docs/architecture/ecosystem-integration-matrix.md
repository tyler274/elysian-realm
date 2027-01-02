# Ecosystem Integration Matrix (`DAB-1261`, `DAB-1025`)

This matrix ties together the core ElyOS stack repositories, pure-Rust
developer tooling, and first-party applications/creative pipelines, recording
verified merged SHAs, proof-manifest coverage, and CI/self-host profiles.

Validate offline with:

```sh
python3 -W error -B scripts/verify-ecosystem-matrix.py
python3 -W error -B -m unittest -v scripts/test_verify_ecosystem_matrix.py
```

## Schema

Every row uses exactly 7 pipe-delimited columns:

`| Component | Repository / Crate | Verified SHA | Proof Manifest | CI Profile | Self-Host Profile | Status |`

Allowed `Status` values: `ACTIVE`, `IN-FLIGHT`, `HW-BLOCKED`, `DEFERRED`.
`Proof Manifest` must be either `none`, an existing repository-relative path in
`elysian-realm`, or `external:<repo>/<path>` for sibling repositories.

## Integration Matrix

| Component | Repository / Crate | Verified SHA | Proof Manifest | CI Profile | Self-Host Profile | Status |
| --- | --- | --- | --- | --- | --- | --- |
| Elysia | tyler274/Elysia | cf41de1d | external:Elysia/formal/proof-manifest.toml | tier0-1-2-kvm | root-zfs-primary | ACTIVE |
| PhiLia093 | tyler274/PhiLia093 | 711c413d | external:PhiLia093/formal/proof-manifest.toml | uefi-ovmf-swtpm | secure-boot-chain | ACTIVE |
| ElyLD | tyler274/ElyLD | 50ea8d9c | external:ElyLD/formal/proof-manifest.toml | oidc-release-v1.1.1 | default-linker | ACTIVE |
| ElyMalloc | tyler274/ElyMalloc | 8df66953 | external:ElyMalloc/formal/proof-manifest.toml | oidc-release-v3.8.2 | system-allocator | ACTIVE |
| irontomb | tyler274/irontomb | 63900da7 | external:irontomb/verification/verus/pt4_redteam_irontomb.rs | rust-kani-miri | selfhosted-forge | ACTIVE |
| elygit | crates/build/elygit | 861293e4 | crates/build/elygit/proofs/manifest.toml | zero-c-rust-4tool | pure-rust-vcs | ACTIVE |
| elygit-core | crates/build/elygit-core | 861293e4 | crates/build/elygit-core/proofs/manifest.toml | zero-c-rust-4tool | pure-rust-vcs | ACTIVE |
| elygit-merge | crates/build/elygit-merge | 861293e4 | crates/build/elygit-merge/proofs/manifest.toml | zero-c-rust-4tool | pure-rust-vcs | ACTIVE |
| elygit-transport | crates/build/elygit-transport | 861293e4 | crates/build/elygit-transport/proofs/manifest.toml | zero-c-rust-4tool | pure-rust-vcs | ACTIVE |
| elynix | crates/build/elynix | 861293e4 | formal/proof-manifest.toml | rust-kani-miri | declarative-builder | ACTIVE |
| elysian-forge | crates/build/elysian-forge-ci | 861293e4 | crates/build/elysian-forge-ci/proofs/manifest.toml | rust-kani-miri | selfhosted-ci | ACTIVE |
| calibre-voicebox | crates/desktop/elysian-book-render | 861293e4 | crates/desktop/elysian-book-render/proofs/manifest.toml | rust-kani-miri | sandbox-profile | ACTIVE |
| hsr_by_brando | crates/virt/elysian-hw-profiles | 861293e4 | formal/proof-manifest.toml | rust-kani-miri | elysian-fields-profile | IN-FLIGHT |
| ElysianFields | crates/virt/elysian-hw-profiles | 861293e4 | formal/proof-manifest.toml | lavapipe-default | elysian-fields-profile | IN-FLIGHT |
| elysian-studio | crates/gpu/elysian-firstparty-gpu-conformance | 861293e4 | crates/gpu/elysian-firstparty-gpu-conformance/proofs/manifest.toml | vulkan-hw-lavapipe | sandbox-profile | ACTIVE |
| DabneyMoeWebsite | crates/virt/elysian-hw-profiles | 861293e4 | formal/proof-manifest.toml | sandbox-profile | sandbox-profile | IN-FLIGHT |
| Skydive | crates/desktop/elysian-skydive-overlay | 861293e4 | crates/desktop/elysian-skydive-overlay/proofs/manifest.toml | rust-kani-miri | desktop-overlay | ACTIVE |
| Zed | nix/packages/zed-elyos | 861293e4 | crates/desktop/elysian-acp-agent/proofs/manifest.toml | nix-eval | ide-acp-host | ACTIVE |
| ungate | crates/desktop/elysian-llm-router | 861293e4 | crates/desktop/elysian-llm-router/proofs/manifest.toml | rust-kani-miri | egress-gated-proxy | ACTIVE |
| nixos | tyler274/nixos | f0fee63a | none | cyrene-kde-vm | downstream-host | ACTIVE |
| agent-skills | tyler274/agent-skills | e592c825 | none | unittest-sync | quad-pillar-policy | ACTIVE |

## Cross-Repo Integration Notes

- **Verified SHAs:** Every SHA above matches the live default-branch `HEAD`
  observed via `gh api` when Wave 71G Part 1 was authored (`Elysia` `cf41de1d`,
  `PhiLia093` `711c413d`, `ElyLD` `50ea8d9c` / `v1.1.1`, `ElyMalloc` `8df66953`
  / `v3.8.2`, `irontomb` `63900da7`, `elysian-realm` `861293e4`, `nixos`
  `f0fee63a`, `agent-skills` `e592c825`).
- **In-flight profiles:** `hsr_by_brando`, `ElysianFields`, and
  `DabneyMoeWebsite` are marked `IN-FLIGHT` pending merge of the Wave 67/68
  turnkey sandbox profiles and Wave 69 Track 69B (`elysian-hsrforge-oracle`).
- **Hardware gate:** Bare-metal workstation/laptop execution for Cyrene,
  ThinkPad P16 Gen 2, and Surface Pro 11 (`X1E80100`) remains tracked under
  `DAB-638`.
- **Book sync:** Chapter 31 (`docs/book/src/ch31-ecosystem-and-hardware-readiness.md`)
  is staged as Track 71G Part 2 after Wave 70 Track 70I Part 2 merges.
