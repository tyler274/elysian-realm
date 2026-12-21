Refs #<issue-number>
Refs DAB-<ticket>

## Summary

- Summarize the change, motivation, and scope concisely.

## Traceability

- Public issue: `Refs #<issue-number>` (or `Closes #<issue-number>` only when 100% of acceptance criteria are verified)
- Project board: https://github.com/users/tyler274/projects/1
- Internal tracking key (if applicable): `Refs DAB-<ticket>`

## Verification

- List only commands actually executed on this PR `HEAD` and their exact results.

## Unverified

- Prefix every bullet with `[hardware-blocked]` (referencing `DAB-638` or the relevant hardware issue) or `[followup-required: DAB-NNN]` / `[followup-required: #NN]`.

## Impact

- Affected crates, modules, NixOS modules, workflows, or documentation, plus any breaking API changes (SemVer impact).

## Safety

- Confirm DCO 1.1 sign-off (`git commit -s`), `#![forbid(unsafe_code)]` / `SAFETY:` invariants, zero secrets, zero legacy naming refs, and licensing/attribution hygiene.
