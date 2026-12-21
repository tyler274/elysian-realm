# Chapter 3. Boot Chain, Sprout UEFI & Measured Handoff

A trustworthy operating system begins at power-on. Elysia boots through
**Sprout**, a `no_std` UEFI bootloader supporting `x86_64` and `aarch64`
with Secure Boot policy verification, Unified Kernel Image (UKI) loading,
and TPM2 PCR measurement.

## Stages of Ignition

1. **Firmware & Secure Boot Verification:** Platform firmware validates
   Sprout against enrolled PK/KEK/`db` keys before executing boot code.
2. **Configuration & Kernel Measurement:** Sprout parses signed Boot Loader
   Specification entries, measures kernel, initrd, and command-line digests
   into TPM2 PCR banks, and prepares the typed handoff structure.
3. **Encrypted Root Unlock:** Stage 1 opens the encrypted Elysia-ZFS root
   dataset using either interactive passphrase entry or policy-bound TPM2
   unsealing tied to measured PCR state.
4. **Handoff & Memory Sanitization:** Before entering kernel main, boot
   services exit cleanly, transient key buffers are zeroized, and the kernel
   enforces `W^X` mappings from initial page tables onward.

This measured handoff ensures later security subsystems inherit a verifiable
chain of integrity {{cite:klein2014sel4tocs}}.
