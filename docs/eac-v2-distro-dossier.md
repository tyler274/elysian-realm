# Epic Games Easy Anti-Cheat (EAC) v2 — Linux Distribution Signing Enrollment Dossier

> **Status:** Draft enrollment template (zero real keys, tokens, or vendor
> secrets committed). Every `<REDACTED>` field must be populated strictly
> offline during an approved signing ceremony.
>
> **Maintainer / Contact:** Tyler Port (`<REDACTED>@<REDACTED>`)
> **Distribution:** Elysian Realm OS (`tyler274/elysian-realm` / `tyler274/Elysia` / `tyler274/PhiLia093`)
> **Tracking:** `DAB-639`, `DAB-625`–`DAB-627`, `tyler274/elysian-realm#43`

## 1. Executive Summary

Elysian Realm OS provides an opt-in hardened boot profile (`elysian-eac`)
designed to satisfy integrity and kernel-attestation expectations for Linux
anti-cheat ecosystems, including Epic Games Easy Anti-Cheat (EAC) v2. The
profile combines:

- Enforcing UEFI Secure Boot using a dedicated offline signing hierarchy
  (`PK` / `KEK` / `db`) and measured TPM 2.0 PCR attestation via `PhiLia093`.
- Signed Unified Kernel Images (UKIs) with SBAT metadata and read-only,
  integrity-locked kernel command lines (`e` editor disabled under
  `elysian-eac`).
- Strict kernel lockdown (`lockdown=integrity`), mandatory module signature
  verification (`module.sig_enforce=1`), disabled `kexec`
  (`kexec_load_disabled=1`), strict IOMMU translation (`iommu.passthrough=0`),
  and BPF LSM enforcement invariants.

## 2. Hardened Kernel Profile (`elysian-eac`)

| Control | Required Setting | Enforcement Mechanism |
| --- | --- | --- |
| Kernel Lockdown | `lockdown=integrity` | Rejects unsigned kernel modules, `/dev/mem`, `/dev/kmem`, `/dev/port`, raw MSR writes, and unverified kexec payloads. |
| Module Signing | `module.sig_enforce=1` | Every loadable module requires a valid detached signature chained to the build-pinned kernel CA (`rkmod` PKCS#7/CMS verifier). |
| `kexec` | `kexec_load_disabled=1` | Prevents replacing the running signed kernel image at runtime. |
| IOMMU DMA Isolation | `iommu.passthrough=0` | Enforces AMD-Vi / VT-d DMA translation to block rogue PCIe DMA memory scraping. |
| Bootloader Cmdline Edit | Locked read-only | `PhiLia093` disables interactive `e` command-line editing when `elysian-eac` profile is selected. |
| Measured Boot | TPM 2.0 PCRs `0..7` + `11` | `PhiLia093` records UKI, configuration, and Secure Boot state into TPM 2.0 before handoff. |

## 3. Offline HSM CA Ceremony & Key Hierarchy

All production signing keys are generated and stored exclusively on air-gapped
FIPS 140-3 Level 3 hardware security modules (HSMs). **Private keys never enter
source control, CI runners, or internet-connected hosts.**

1. **Root / Platform Key (`PK`)**:
   - Algorithm: RSA-4096 or ECDSA P-384 (firmware compatibility baseline: RSA-2048/4096 per UEFI 2.10).
   - Fingerprint: `<REDACTED_SHA256_PK>`
   - Validity: 10 years, air-gapped dual-custody M-of-N quorum.
2. **Key Exchange Key (`KEK`)**:
   - Signed by `PK`; used solely to authorize `db` and `dbx` revocation updates.
   - Fingerprint: `<REDACTED_SHA256_KEK>`
3. **Database Signing Key (`db`)**:
   - Signed by `KEK`; signs `PhiLia093` EFI binary and release UKIs.
   - Fingerprint: `<REDACTED_SHA256_DB>`
4. **Kernel Module Signing CA**:
   - Separate subordinate CA embedded strictly in the released `Elysia` kernel keyring.
   - Fingerprint: `<REDACTED_SHA256_KMOD_CA>`
5. **Ceremony Audit Artifacts** (stored offline alongside video/witness logs):
   - Witness roster & timestamps: `<REDACTED>`
   - Public X.509 certificates (`.cer` / `.pem`) and SHA-256 digests: `<REDACTED>`
   - HSM attestation statement & serial number: `<REDACTED>`

## 4. Reproducible Build & SBAT / UKI Supply Chain

- Builds execute from pinned Nix flake inputs (`flake.lock`) with bit-for-bit
  reproducibility checks across two independent builders before signing.
- Every signed `PhiLia093` binary and UKI embeds:
  - `.sbat` section with distro generation (`elysian,1,Elysian Realm OS,elysian-eac,<VERSION>,https://github.com/tyler274/elysian-realm`).
  - Detached SLSA-style build provenance digest and Git commit signature
    (Bitwarden-backed ED25519 SSH signature + DCO 1.1 `Signed-off-by:`).
- Release manifest published per version:
  - `SHA256SUMS` + detached signature
  - Public `db` and `kmod` certificates (never private material)
  - SBAT generation table and minimum supported security version

## 5. Revocation & Incident Response

| Event | SLA Target | Action |
| --- | --- | --- |
| Suspected kernel/module compromise | `< 24h` triage | Issue security advisory, publish new SBAT generation, and prepare `dbx` hash revocation entry. |
| Signing key compromise | `< 4h` containment | Halt release pipeline, rotate `db`/`kmod` CA via offline HSM ceremony, push updated `KEK`-signed `dbx`, and notify Epic Games EAC partner contact (`<REDACTED>`). |
| Vulnerability disclosure | Coordinated embargo | Triage via `SECURITY.md` encrypted contact (`<REDACTED>`); publish CVE and patched UKI once validated. |

## 6. Enrollment Submission Checklist

- [ ] Legal entity / maintainer identity verification completed (`<REDACTED>`).
- [ ] Public `PK` / `KEK` / `db` / `kmod` X.509 certificates attached (zero private keys).
- [ ] Offline HSM ceremony attestation log signed by ceremony witnesses.
- [ ] Reproducible build verification report for initial `elysian-eac` UKI release.
- [ ] SBAT generation entry confirmed and revocation contact email tested (`<REDACTED>`).
- [ ] Kernel hardening matrix verified on live bare-metal hardware (lockdown, `module.sig_enforce`, `kexec_load_disabled`, `iommu.passthrough=0`).
- [ ] Signed submission bundle archived offline; zero secrets or vendor tokens committed to git.
