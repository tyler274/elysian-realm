# Epic Games Easy Anti-Cheat (EAC) v2 Linux Distro Signing & Attestation Packet

> **Status:** Reproducible outreach and attestation specification (`Part of DAB-722`, `Refs #43`).
> Contains **zero** private keys, certificates, hardware serials, recovery phrases,
> email addresses, or partner API tokens. Populate every `<REDACTED>` field strictly
> offline during an approved signing ceremony.
>
> **Companion documents:** [eac-v2-distro-dossier.md](../eac-v2-distro-dossier.md)
> (HSM CA ceremony and revocation SLAs) and
> [eac-v2-enrollment-dossier.md](eac-v2-enrollment-dossier.md)
> (pre-submission checklist).

## 1. Purpose and Scope

This packet specifies the technical evidence, attestation measurements, and
reproducible build checks supplied to Epic Games during Easy Anti-Cheat (EAC) v2
Linux distribution onboarding for **Elysian Realm OS** (`tyler274/elysian-realm`,
`tyler274/Elysia`, and `tyler274/PhiLia093`).

The opt-in hardened boot profile (`elysian-eac`) provides an auditable chain of
trust from UEFI firmware through the `PhiLia093` bootloader into the signed
Unified Kernel Image (UKI) and enforcing kernel policy crates.

## 2. Secure Boot Hierarchy and `PhiLia093` TPM 2.0 Measurement Chain

### 2.1. Key Hierarchy (Public Artifacts Only)

All production signing keys reside in air-gapped FIPS 140-3 Level 3 HSMs and
never enter Git, CI runners, or internet-connected systems.

| Key Role | Authority | Purpose | Fingerprint |
| --- | --- | --- | --- |
| Platform Key (`PK`) | Root of trust (M-of-N quorum) | Signs `KEK` updates and governs Secure Boot ownership | `<REDACTED_SHA256_PK>` |
| Key Exchange Key (`KEK`) | Signed by `PK` | Authorizes `db` allowlist and `dbx` revocation updates | `<REDACTED_SHA256_KEK>` |
| Signature Database (`db`) | Enrolled under `KEK` | Signs `PhiLia093` EFI binaries, NixOS UKIs, rescue UKIs, and `elysia-uefi` | `<REDACTED_SHA256_DB>` |
| Kernel Module CA (`kmod`) | Build-pinned kernel keyring | Signs loadable kernel modules verified by `rkmod` PKCS#7/CMS | `<REDACTED_SHA256_KMOD_CA>` |

### 2.2. TPM 2.0 PCR Measurement Chain (`5`, `11`, `12` + Firmware Baseline)

`PhiLia093` operates under UEFI Secure Boot enforcing mode (`secure_boot=user`,
no unsigned fallback) and extends TPM 2.0 PCRs prior to `ExitBootServices`:

| PCR | Measurer | Measured Content | EAC v2 Relevance |
| --- | --- | --- | --- |
| `0, 2, 4, 7` | Platform firmware (UEFI) | Firmware code, option ROMs, boot manager, and Secure Boot `PK`/`KEK`/`db`/`dbx` policy | Anchors firmware integrity and verifies enforcing Secure Boot state |
| `5` | Platform firmware + `PhiLia093` (`tpm2.stablePcr5`) | GPT/partition-table geometry stabilized across dual-boot menu selections | Prevents unexpected PCR `5` drift during NixOS generation updates while binding disk layout |
| `11` | `PhiLia093` | Unified Kernel Image (UKI) sections: kernel, initrd, `.cmdline`, `.osrel`, `.sbat`, and signing metadata | Binds the exact signed kernel and immutable command line booted |
| `12` | `PhiLia093` | Overridden boot configuration, profile selector (`elysian-eac` vs rescue), and bootloader policy flags | Distinguishes locked `elysian-eac` boots from recovery/diagnostic profiles |
| `14` | `PhiLia093` / kernel | Machine-owner / local keyring and anti-rollback epoch state | Tracks authorized key rotations and `ca-min-epoch` policy |

When `elysian.dualboot.enable = true` (`nix/modules/elysia-dualboot.nix`),
`PhiLia093` enables `bootCounting` (`systemd-bless-boot`), `tpm2.stablePcr5`,
and signed `extraProfiles.elysia` registration.

## 3. `eac-lockdown` Read-Only Cmdline and Module-Signature Enforcement

The `crates/eac-lockdown` policy crate (`#![no_std]`, `#![forbid(unsafe_code)]`)
and the `rkmod` verifier enforce monotonic, fail-closed integrity inside the
`elysian-eac` profile:

| Control | Required Parameter / State | Enforcement Boundary |
| --- | --- | --- |
| Kernel lockdown | `lockdown=integrity` (or `confidentiality`) | Denies `/dev/mem`, `/dev/kmem`, `/dev/port`, raw MSR writes, and unverified kexec |
| Read-only cmdline | Bootloader `e` editor disabled | `PhiLia093` locks `.cmdline` when `[security.eac]` `mode = "enforce"` is active |
| Module signatures | `module.sig_enforce=1` | `rkmod` enforces Ed25519 PKCS#7/CMS detached signature verification chained to the pinned kernel CA |
| `kexec` disable | `kexec_load_disabled=1` | Blocks live kernel replacement after boot |
| DMA isolation | `iommu.passthrough=0` | Enforces AMD-Vi / Intel VT-d DMA remapping against rogue PCIe devices |
| Anti-tamper runtime | `eac-lockdown` + `kcfi_cet` | Monotonic lockdown transitions, protected-game `ptrace` denial, unsigned BPF rejection, and CET/kCFI control-flow enforcement |
| Key Guard bridge | `crates/virt/vbs` (`KeyGuardBridge`) | Denies raw ZFS key export and enforces `SBAT`/`HVCI`/`W^X` invariants |

## 4. Reproducible NixOS / Elysia UKI Build Verification

Two independent builders reproduce the release artifacts from pinned `flake.lock`
revisions with zero network access during compilation:

### 4.1. Build Deterministic Artifacts

```sh
# 1. PhiLia093 UEFI bootloader (x86_64 PE32+ EFI application)
nix build --no-link --no-write-lock-file --print-out-paths \
  github:tyler274/PhiLia093#philia093-efi

# 2. Elysia kernel UEFI stub (x86_64 PE32+ EFI application)
nix build --no-link --no-write-lock-file --print-out-paths \
  github:tyler274/Elysia#elysia-uefi

# 3. NixOS UKI generation + enforcing-OVMF/swtpm rebuild oracle
nix build --no-link --no-write-lock-file --print-out-paths \
  .#philia-rebuild-oracle
```

### 4.2. Verify PE32+, SBAT, Signatures, and Double-Build Equality

```sh
# Confirm bit-for-bit equality between Builder A and Builder B outputs
sha256sum <BUILDER_A_UKI> <BUILDER_B_UKI>

# Inspect embedded .sbat generation section
objdump -s -j .sbat <SIGNED_OR_UNSIGNED_UKI>

# Verify detached UEFI db signature against the public db certificate
sbverify --cert <PUBLIC_DB_CERT.pem> <SIGNED_UKI>

# Verify enforcing OVMF rejects unsigned EFI and boots signed chain with swtpm
philia-rebuild-oracle run --out-dir /tmp/eac-ovmf-check --static-json /tmp/eac-ovmf-check/report.json
```

Expected SBAT CSV entry format:

```text
sbat,1,SBAT Version,sbat,1,https://github.com/boot-security/sbat
elysian,1,Elysian Realm OS,elysian-eac,<VERSION>,https://github.com/tyler274/elysian-realm
```

### 4.3. Automated Evidence Artifacts Attached to Outreach

1. `SHA256SUMS` and detached signature produced by the offline release signer.
2. `philia-rebuild-oracle` JSON report (`schema: "philia-rebuild-oracle/v1"`):
   - Negative tamper check: unsigned `BOOTX64.EFI` rejected by enforcing OVMF
     (`Access Denied`).
   - Positive boot check: `secure_boot=user (enforcing)`, `tpm2_pcr_banks`
     populated, signed `PhiLia093` handoff, and signed UKI boot-counting state.
3. `elysian-eac-oracle` readiness output (`self-test` / host run) and
   `crates/eac-lockdown` Kani/Miri verification summary.
4. SBOM and pinned `flake.lock` / `Cargo.lock` hashes for the release tag.

## 5. Outreach Contact and Submission Checklist

Before transmitting the enrollment packet through the Epic Games partner portal:

- [ ] Partner contact / legal entity details populated offline (`<REDACTED_CONTACT>`).
- [ ] Security disclosure mailbox verified offline (`<REDACTED_SECURITY_EMAIL>`).
- [ ] Public X.509 certificates attached only (`PK`, `KEK`, `db`, `kmod` CA); confirm
      zero `.key`, `.pfx`, `.p12`, or recovery files exist in the bundle.
- [ ] Offline HSM ceremony attestation log signed by quorum witnesses
      (`<REDACTED_WITNESS_ATTESTATION>`).
- [ ] Double-build reproducibility log attached showing identical SHA-256 digests
      across two independent Nix builders for `<RELEASE_TAG>`.
- [ ] Enforcing-OVMF + `swtpm` positive and negative tamper-rejection logs attached
      (`philia-rebuild-oracle/v1`).
- [ ] Bare-metal PCR `0, 2, 4, 5, 7, 11, 12, 14` capture scheduled on target
      hardware (`[hardware-blocked]` until physical switchover verification).
- [ ] Revocation SLA acknowledged (`< 4h` key compromise containment, `< 24h`
      advisory triage, `KEK`-signed `dbx` distribution path tested).
- [ ] Final bundle scanned for secrets, personal serial numbers, and internal
      tokens prior to upload.
