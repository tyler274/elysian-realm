# Chapter 30. Proof Narration, Citation Tooltips, and the Ecosystem Matrix

> **Status:** `[Shipped]` (`proof_narration.rs`, `proof_uri.rs`, web reader, and ecosystem matrix); physical targets remain `[hardware-blocked: DAB-638]`.

This chapter documents the proof-narration citation coverage pipeline
(`DAB-1252`, `DAB-586`), the formal proof-URI and Whispersync timing contract
(`DAB-1300`), and the cross-repository ecosystem integration matrix
(`DAB-1261`, `DAB-1025`).

## 30.1. Proof-Narration Citation Coverage (`proof_narration.rs`)

`crates/elysian-book-citations/src/proof_narration.rs` (merged in
`elysian-realm#228`) tracks bibliography, source-reference, and XSS-safe
tooltip coverage for newly narrated book concepts via `ProofNarrationConcept`,
`CANONICAL_CH27_29_CONCEPTS`, and `audit_proof_narration_coverage`:

- **Bounded basis-point coverage:** `coverage_bps(covered, total)` returns a
  value in `0..=10_000` (`MAX_COVERAGE_BPS = 10_000`), yielding `0` when
  `total == 0` and preserving monotonicity for `a <= b`.
- **Canonical concepts:** Covers `cuda_vk_3icd`, `cuda_vk_desc_pool_er1`,
  `zfs_agent_sandbox`, `purple_team_pt1_pt4`, `malicious_hw_dma_bounce`, and
  `desktop_showcase_68l`, each paired with a bibliography `citation_key`,
  pinned source reference flag, and tooltip flag.
- **XSS-safe tooltip rendering:** `render_proof_concept_tooltip` escapes HTML
  metacharacters before emitting hover/focus markup so citation keys and
  concept identifiers cannot break out of attributes or text nodes.

## 30.2. Formal Proof URIs and Whispersync Alignment (`proof_uri.rs` & `elysian-book-web-reader`)

Merged alongside Chapter 31 in `elysian-realm#241`, both
`crates/elysian-book-citations` and `crates/elysian-book-web-reader` enforce
fail-closed checks on interactive Whispersync proof citations:

1. **Formal URI allowlist:** Only lowercase `verus://`, `kani://`, `loom://`,
   and `lean://` URIs pointing to traversal-safe relative POSIX paths (with
   optional validated `#<symbol>` or `#L<line>` fragments) pass validation.
   Control bytes, whitespace, quotes, angle brackets, backslashes, `..`, and
   query strings (`?`) fail closed.
2. **Canonical Verus reporting:** Validators reject legacy slash-zero notation
   and enforce the `N verified (0 errors)` standard documented in
   `docs/verification/proof-totals-guide.md`.
3. **Whispersync timing monotonicity:** Narration segments must be non-empty,
   strictly positive in duration (`start_ms < end_ms`), and non-overlapping
   (`prev.end_ms <= cur.start_ms`).
4. **Interactive web reader:** `crates/elysian-book-web-reader` pairs those
   checks with WCAG 2.2 AA contrast validation (`contrast_ratio_x100 >= 450`),
   strict HTML escaping, and a Loom-verified concurrent
   `WebReaderSessionLedger`.

## 30.3. Ecosystem Integration Matrix (`DAB-1261`)

`docs/architecture/ecosystem-integration-matrix.md` (merged in
`elysian-realm#226`) provides an offline-verifiable 7-column inventory linking
21 components across the five core OS repositories (`Elysia`, `PhiLia093`,
`ElyLD`, `ElyMalloc`, `elysian-realm`), self-hosted forge tooling (`irontomb`,
`elygit*`, `elysian-forge`), creative/companion apps (`calibre-voicebox`,
`hsr_by_brando`, `ElysianFields`, `elysian-studio`, `DabneyMoeWebsite`), and
desktop agent tooling (`Skydive`, `Zed`, `ungate`).

Validate the matrix offline with:

```sh
python3 -W error -B scripts/verify-ecosystem-matrix.py
python3 -W error -B -m unittest -v scripts/test_verify_ecosystem_matrix.py
```

Bare-metal hardware execution across the reference workstations (AMD Zen 5
desktop, ThinkPad P16 Gen 2, and Surface Pro 11 `X1E80100`) remains tracked
under `[hardware-blocked: DAB-638]`.
