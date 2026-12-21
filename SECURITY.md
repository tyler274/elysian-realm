# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub Issue for undisclosed security
vulnerabilities, credential leaks, or privilege-escalation bugs.

Report vulnerabilities privately using **GitHub Private Vulnerability
Reporting** on this repository:

- Navigate to **Security → Advisories → Report a vulnerability** at
  <https://github.com/tyler274/elysian-realm/security/advisories/new>.

Include as much actionable detail as possible:

- Affected component, commit SHA, or release tag.
- Minimal reproduction steps or proof-of-concept inside an isolated VM/container.
- Expected vs. actual security boundary behavior and impact assessment.

## Response Targets

- **Acknowledgement:** Within 72 hours.
- **Triage & Assessment:** Within 7 days.
- **Fix & Advisory:** Coordinated disclosure once a verified patch and release
  tag are available.

## Supported Versions

Because `elysian-realm` is currently in pre-1.0 development (`0.x.y`), security
fixes are applied to `main` and shipped in the next tagged GitHub Release.

## Scope Notes

- `elysian-realm` enforces `#![forbid(unsafe_code)]`, zero-SUID privilege
  brokering, post-quantum SSH (`mlkem768x25519-sha512`/`sha256`), and fail-closed
  input validation.
- Automated security harnesses and exploit-mitigation probes must be executed
  **only** inside authorized local virtualized sandboxes (never against external
  hosts or bare-metal NVRAM).
- Never commit private keys, certificates, passwords, or access tokens.
