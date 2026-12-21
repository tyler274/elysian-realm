//! Mandatory `module.sig_enforce=1` trailer parsing, ASN.1 DER PKCS#7/CMS
//! `id-signedData` envelope validation, and pure-Rust FIPS 180-4 SHA-256.
//!
//! Layout matches Linux `v7.4` `include/linux/module_signature.h` and
//! `kernel/module/signing.c`.

use crate::rkmod::RkmodError;
use ed25519_dalek::{Signature, VerifyingKey};

/// Exact 28-byte magic trailer appended to signed Linux/Elysia kernel modules.
pub const MODULE_SIG_STRING: &[u8; 28] = b"~Module signature appended~\n";
/// Size of `struct module_signature` preceding [`MODULE_SIG_STRING`].
pub const MODULE_SIG_HEADER_SIZE: usize = 12;
/// `PKEY_ID_PKCS7` (`2`): PKCS#7/CMS SignedData signature payload.
pub const PKEY_ID_PKCS7: u8 = 2;

/// DER OID bytes for PKCS#7 `id-signedData` (`1.2.840.113549.1.7.2`).
pub const OID_PKCS7_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
/// DER OID bytes for `id-sha256` (`2.16.840.1.101.3.4.2.1`).
pub const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
/// DER OID bytes for `id-Ed25519` (`1.3.101.112`).
pub const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];
/// DER OID bytes for PKCS#9 `id-messageDigest` (`1.2.840.113549.1.9.4`).
pub const OID_MESSAGE_DIGEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];

/// Module signature enforcement policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigPolicy {
    /// Mandatory fail-closed verification (`module.sig_enforce=1`).
    Enforce,
    /// Parse and validate structure; allow unsigned modules only when explicitly opted out.
    Permissive,
}

/// Decoded `struct module_signature` (12 bytes before trailer magic).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleSigHeader {
    /// Legacy public-key algorithm field (0 for PKCS#7).
    pub algo: u8,
    /// Legacy hash algorithm field (0 for PKCS#7).
    pub hash: u8,
    /// Key/signature format (`PKEY_ID_PKCS7 == 2`).
    pub id_type: u8,
    /// Legacy signer name length (0 for PKCS#7).
    pub signer_len: u8,
    /// Legacy key ID length (0 for PKCS#7).
    pub key_id_len: u8,
    /// Big-endian byte length of the appended signature payload.
    pub sig_len: u32,
}

/// Result of parsing a module's trailing signature block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedModuleSignature<'a> {
    /// Unsigned ELF payload `[0..payload_end]`.
    pub payload: &'a [u8],
    /// Parsed `struct module_signature` header.
    pub header: ModuleSigHeader,
    /// Raw DER-encoded PKCS#7/CMS SignedData signature bytes.
    pub sig_bytes: &'a [u8],
    /// SHA-256 digest of `payload`.
    pub payload_sha256: [u8; 32],
}

/// Validated structural fields of a DER PKCS#7/CMS `SignedData` envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pkcs7Envelope<'a> {
    /// Raw `SignedData.version` integer byte (must be >= 1).
    pub version: u8,
    /// Raw `digestAlgorithms` SET contents.
    pub digest_algorithms: &'a [u8],
    /// Raw `encapContentInfo` SEQUENCE contents.
    pub encap_content_info: &'a [u8],
    /// Raw `signerInfos` SET contents (non-empty).
    pub signer_infos: &'a [u8],
    /// SHA-256 fingerprint of the DER `SignedData` bytes (for caller keyring lookup).
    pub envelope_sha256: [u8; 32],
}

/// Callback contract for real asymmetric cryptographic PKCS#7 signature verification.
///
/// Production callers bind a trusted keyring / X.509 verifier (`ring`, OpenSSL,
/// or kernel keyring). Under [`SigPolicy::Enforce`], missing or rejecting
/// verifiers fail closed.
pub trait ModuleCryptoVerifier {
    /// Verifies that `pkcs7_der` carries a valid signature over `payload_sha256`
    /// rooted in a trusted keyring certificate, returning the signer's SHA-256
    /// key fingerprint on success.
    fn verify_pkcs7(
        &self,
        payload_sha256: &[u8; 32],
        pkcs7_der: &[u8],
    ) -> Result<[u8; 32], RkmodError>;
}

/// Parses a single ASN.1 DER TLV element, enforcing minimal definite-length encoding.
pub fn parse_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), RkmodError> {
    let &tag = input.first().ok_or(RkmodError::InvalidPkcs7Envelope)?;
    let &len_byte = input.get(1).ok_or(RkmodError::InvalidPkcs7Envelope)?;
    let (content_len, hdr_len) = if (len_byte & 0x80) == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let count = usize::from(len_byte & 0x7F);
        if count == 0 || count > 4 {
            return Err(RkmodError::InvalidPkcs7Envelope);
        }
        let len_end = 2usize.checked_add(count).ok_or(RkmodError::OutOfBounds)?;
        let len_slice = input
            .get(2..len_end)
            .ok_or(RkmodError::InvalidPkcs7Envelope)?;
        // Reject non-minimal DER lengths (leading zero byte).
        if len_slice[0] == 0 {
            return Err(RkmodError::InvalidPkcs7Envelope);
        }
        let mut val = 0usize;
        for &b in len_slice {
            val = (val << 8) | usize::from(b);
        }
        if val < 128 {
            return Err(RkmodError::InvalidPkcs7Envelope);
        }
        (val, len_end)
    };
    let end = hdr_len
        .checked_add(content_len)
        .ok_or(RkmodError::OutOfBounds)?;
    let value = input
        .get(hdr_len..end)
        .ok_or(RkmodError::InvalidPkcs7Envelope)?;
    let rest = input.get(end..).ok_or(RkmodError::InvalidPkcs7Envelope)?;
    Ok((tag, value, rest))
}

/// Parsed RFC 5652 §5.3 `SignerInfo` fields from a PKCS#7/CMS `SignedData`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedSignerInfo<'a> {
    /// `SignerInfo.version` (`1` for `IssuerAndSerialNumber`, `3` for `SubjectKeyIdentifier`).
    pub version: u8,
    /// `digestAlgorithm` OID value bytes.
    pub digest_alg_oid: &'a [u8],
    /// Raw DER `SET OF` encoding (`0x31 || len || value`) when `signedAttrs` is present.
    pub signed_attrs_content: Option<&'a [u8]>,
    /// Extracted `id-messageDigest` attribute value bytes when present inside `signedAttrs`.
    pub message_digest: Option<&'a [u8]>,
    /// `signatureAlgorithm` OID value bytes.
    pub signature_alg_oid: &'a [u8],
    /// Raw `SignatureValue` `OCTET STRING` bytes.
    pub signature: &'a [u8],
}

/// Validates the ASN.1 DER structure of a PKCS#7/CMS `ContentInfo(SignedData)`
/// envelope and returns both the envelope and optional `[0] IMPLICIT`
/// certificates slice.
fn parse_signed_data_sections(
    der: &[u8],
) -> Result<(Pkcs7Envelope<'_>, Option<&[u8]>), RkmodError> {
    let (outer_tag, content_info, trailing) = parse_der_tlv(der)?;
    if outer_tag != 0x30 || !trailing.is_empty() {
        return Err(RkmodError::InvalidPkcs7Envelope);
    }

    let (oid_tag, oid_val, after_oid) = parse_der_tlv(content_info)?;
    if oid_tag != 0x06 || oid_val != OID_PKCS7_SIGNED_DATA {
        return Err(RkmodError::InvalidPkcs7Envelope);
    }

    let (ctx_tag, ctx_body, after_ctx) = parse_der_tlv(after_oid)?;
    if ctx_tag != 0xA0 || !after_ctx.is_empty() {
        return Err(RkmodError::InvalidPkcs7Envelope);
    }

    let (sd_tag, sd_body, after_sd) = parse_der_tlv(ctx_body)?;
    if sd_tag != 0x30 || !after_sd.is_empty() {
        return Err(RkmodError::InvalidPkcs7Envelope);
    }

    let (ver_tag, ver_val, r1) = parse_der_tlv(sd_body)?;
    if ver_tag != 0x02 || ver_val.len() != 1 || ver_val[0] == 0 {
        return Err(RkmodError::InvalidPkcs7Envelope);
    }
    let version = ver_val[0];

    let (da_tag, digest_algorithms, r2) = parse_der_tlv(r1)?;
    if da_tag != 0x31 || digest_algorithms.is_empty() {
        return Err(RkmodError::InvalidPkcs7Envelope);
    }

    let (eci_tag, encap_content_info, mut r3) = parse_der_tlv(r2)?;
    if eci_tag != 0x30 {
        return Err(RkmodError::InvalidPkcs7Envelope);
    }

    // Optional [0] IMPLICIT certificates and [1] IMPLICIT crls sets.
    let mut certificates = None;
    if r3.first().copied() == Some(0xA0) {
        let (tag, certs_val, rest) = parse_der_tlv(r3)?;
        if tag != 0xA0 {
            return Err(RkmodError::InvalidPkcs7Envelope);
        }
        certificates = Some(certs_val);
        r3 = rest;
    }
    if r3.first().copied() == Some(0xA1) {
        let (tag, _, rest) = parse_der_tlv(r3)?;
        if tag != 0xA1 {
            return Err(RkmodError::InvalidPkcs7Envelope);
        }
        r3 = rest;
    }

    let (si_tag, signer_infos, after_si) = parse_der_tlv(r3)?;
    if si_tag != 0x31 || signer_infos.is_empty() || !after_si.is_empty() {
        return Err(RkmodError::InvalidPkcs7Envelope);
    }

    Ok((
        Pkcs7Envelope {
            version,
            digest_algorithms,
            encap_content_info,
            signer_infos,
            envelope_sha256: sha256_digest(der),
        },
        certificates,
    ))
}

/// Validates the ASN.1 DER structure of a PKCS#7/CMS `ContentInfo(SignedData)` envelope.
pub fn verify_pkcs7_signed_data_envelope(der: &[u8]) -> Result<Pkcs7Envelope<'_>, RkmodError> {
    parse_signed_data_sections(der).map(|(env, _)| env)
}

/// Parses an ASN.1 `AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }`.
fn parse_algorithm_id(input: &[u8]) -> Result<(&[u8], &[u8]), RkmodError> {
    let (seq_tag, body, rest) = parse_der_tlv(input)?;
    if seq_tag != 0x30 {
        return Err(RkmodError::InvalidPkcs7Envelope);
    }
    let (oid_tag, oid, params) = parse_der_tlv(body)?;
    if oid_tag != 0x06 || oid.is_empty() {
        return Err(RkmodError::InvalidPkcs7Envelope);
    }
    // Accept absent parameters or DER NULL (0x05 0x00).
    if !params.is_empty() {
        let (ptag, pval, ptail) = parse_der_tlv(params)?;
        if ptag != 0x05 || !pval.is_empty() || !ptail.is_empty() {
            return Err(RkmodError::InvalidPkcs7Envelope);
        }
    }
    Ok((oid, rest))
}

/// Encodes a DER `SET OF` (`0x31`) wrapper around `content` for RFC 5652 §5.4
/// `signedAttrs` signature verification.
fn der_encode_set(content: &[u8]) -> Result<Vec<u8>, RkmodError> {
    let len = content.len();
    let mut out = Vec::with_capacity(len.checked_add(5).ok_or(RkmodError::OutOfBounds)?);
    out.push(0x31);
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else if len <= 0xFF_FFFF {
        out.push(0x83);
        let be = (len as u32).to_be_bytes();
        out.extend_from_slice(&be[1..4]);
    } else {
        let len_u32 = u32::try_from(len).map_err(|_| RkmodError::OutOfBounds)?;
        out.push(0x84);
        out.extend_from_slice(&len_u32.to_be_bytes());
    }
    out.extend_from_slice(content);
    Ok(out)
}

/// Parses the first RFC 5652 §5.3 `SignerInfo` from `SignedData.signerInfos`.
pub fn parse_pkcs7_signer_info(der: &[u8]) -> Result<ParsedSignerInfo<'_>, RkmodError> {
    let (env, _) = parse_signed_data_sections(der)?;
    let (si_tag, si_body, _rest_sis) = parse_der_tlv(env.signer_infos)?;
    if si_tag != 0x30 {
        return Err(RkmodError::InvalidPkcs7Envelope);
    }

    let (ver_tag, ver_val, r1) = parse_der_tlv(si_body)?;
    if ver_tag != 0x02 || ver_val.len() != 1 || (ver_val[0] != 1 && ver_val[0] != 3) {
        return Err(RkmodError::InvalidPkcs7Envelope);
    }
    let version = ver_val[0];

    // SignerIdentifier: SEQUENCE (IssuerAndSerialNumber) or [0] IMPLICIT OCTET STRING (SKI).
    let (sid_tag, sid_val, r2) = parse_der_tlv(r1)?;
    if (sid_tag != 0x30 && sid_tag != 0x80) || sid_val.is_empty() {
        return Err(RkmodError::InvalidPkcs7Envelope);
    }

    let (digest_alg_oid, mut r3) = parse_algorithm_id(r2)?;

    let mut signed_attrs_content = None;
    let mut message_digest = None;
    if r3.first().copied() == Some(0xA0) {
        let (sa_tag, sa_val, after_sa) = parse_der_tlv(r3)?;
        if sa_tag != 0xA0 || sa_val.is_empty() {
            return Err(RkmodError::InvalidPkcs7Envelope);
        }
        let mut cursor = sa_val;
        while !cursor.is_empty() {
            let (attr_tag, attr_body, next) = parse_der_tlv(cursor)?;
            if attr_tag != 0x30 {
                return Err(RkmodError::InvalidPkcs7Envelope);
            }
            let (type_tag, attr_oid, after_type) = parse_der_tlv(attr_body)?;
            if type_tag != 0x06 {
                return Err(RkmodError::InvalidPkcs7Envelope);
            }
            let (set_tag, set_val, attr_tail) = parse_der_tlv(after_type)?;
            if set_tag != 0x31 || set_val.is_empty() || !attr_tail.is_empty() {
                return Err(RkmodError::InvalidPkcs7Envelope);
            }
            if attr_oid == OID_MESSAGE_DIGEST {
                if message_digest.is_some() {
                    return Err(RkmodError::InvalidPkcs7Envelope);
                }
                let (md_tag, md_bytes, md_tail) = parse_der_tlv(set_val)?;
                if md_tag != 0x04 || !md_tail.is_empty() {
                    return Err(RkmodError::InvalidPkcs7Envelope);
                }
                message_digest = Some(md_bytes);
            }
            cursor = next;
        }
        signed_attrs_content = Some(sa_val);
        r3 = after_sa;
    }

    let (signature_alg_oid, r4) = parse_algorithm_id(r3)?;
    let (sig_tag, signature, r5) = parse_der_tlv(r4)?;
    if sig_tag != 0x04 || signature.is_empty() {
        return Err(RkmodError::InvalidPkcs7Envelope);
    }

    // Optional unsignedAttrs [1] IMPLICIT.
    if !r5.is_empty() {
        let (ua_tag, _, ua_tail) = parse_der_tlv(r5)?;
        if ua_tag != 0xA1 || !ua_tail.is_empty() {
            return Err(RkmodError::InvalidPkcs7Envelope);
        }
    }

    Ok(ParsedSignerInfo {
        version,
        digest_alg_oid,
        signed_attrs_content,
        message_digest,
        signature_alg_oid,
        signature,
    })
}

/// Extracts raw 32-byte Ed25519 public keys from any X.509 certificates carried
/// in `SignedData.certificates [0]`.
fn extract_embedded_ed25519_keys(certificates: &[u8]) -> Vec<[u8; 32]> {
    let mut keys = Vec::new();
    let mut cursor = certificates;
    while let Ok((cert_tag, cert_body, rest)) = parse_der_tlv(cursor) {
        cursor = rest;
        if cert_tag != 0x30 {
            continue;
        }
        let Ok((tbs_tag, tbs_body, _)) = parse_der_tlv(cert_body) else {
            continue;
        };
        if tbs_tag != 0x30 {
            continue;
        }
        // TBSCertificate: [0] version?, serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
        let mut t = tbs_body;
        if t.first().copied() == Some(0xA0) {
            let Ok((_, _, next)) = parse_der_tlv(t) else {
                continue;
            };
            t = next;
        }
        let mut ok = true;
        for _ in 0..5 {
            let Ok((_, _, next)) = parse_der_tlv(t) else {
                ok = false;
                break;
            };
            t = next;
        }
        if !ok {
            continue;
        }
        let Ok((spki_tag, spki_body, _)) = parse_der_tlv(t) else {
            continue;
        };
        if spki_tag != 0x30 {
            continue;
        }
        let Ok((alg_oid, after_alg)) = parse_algorithm_id(spki_body) else {
            continue;
        };
        if alg_oid != OID_ED25519 {
            continue;
        }
        let Ok((bs_tag, bs_val, bs_tail)) = parse_der_tlv(after_alg) else {
            continue;
        };
        if bs_tag == 0x03 && bs_tail.is_empty() && bs_val.len() == 33 && bs_val[0] == 0 {
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&bs_val[1..33]);
            keys.push(pk);
        }
    }
    keys
}

/// Pure-Rust Ed25519 PKCS#7/CMS [`ModuleCryptoVerifier`] backed by `ed25519-dalek`.
///
/// Validates:
/// - `SignedData` ASN.1 DER envelope and RFC 5652 `SignerInfo`;
/// - `digestAlgorithm` is `id-sha256` (`2.16.840.1.101.3.4.2.1`);
/// - `signatureAlgorithm` is `id-Ed25519` (`1.3.101.112`) with a 64-byte signature;
/// - when `signedAttrs` is present, `id-messageDigest` matches `payload_sha256`
///   and verifies `Ed25519::verify_strict` over the canonical `SET OF` (`0x31`)
///   re-encoded `signedAttrs` (RFC 5652 §5.4);
/// - when `signedAttrs` is absent (detached mode), verifies `Ed25519::verify_strict`
///   over `payload_sha256`.
///
/// Returns `sha256_digest(&verifying_key_bytes)` as the signer fingerprint so
/// [`verify_module_signature`] enforces the trusted keyring set.
///
/// RSA and ECDSA (P-256/P-384) `signatureAlgorithm` OIDs are rejected cleanly
/// with [`RkmodError::UnsupportedSignatureFormat`].
#[derive(Clone, Debug)]
pub struct Ed25519Pkcs7Verifier {
    trusted_public_keys: Vec<[u8; 32]>,
}

impl Ed25519Pkcs7Verifier {
    /// Constructs a verifier trusting the supplied raw 32-byte Ed25519 public keys.
    #[must_use]
    pub fn new(trusted_public_keys: Vec<[u8; 32]>) -> Self {
        Self {
            trusted_public_keys,
        }
    }

    /// Returns the SHA-256 fingerprint associated with a raw 32-byte Ed25519 public key.
    #[must_use]
    pub fn key_fingerprint(public_key: &[u8; 32]) -> [u8; 32] {
        sha256_digest(public_key)
    }

    /// Returns the SHA-256 fingerprints of all trusted public keys in this verifier.
    #[must_use]
    pub fn trusted_fingerprints(&self) -> Vec<[u8; 32]> {
        self.trusted_public_keys
            .iter()
            .map(Self::key_fingerprint)
            .collect()
    }
}

impl ModuleCryptoVerifier for Ed25519Pkcs7Verifier {
    fn verify_pkcs7(
        &self,
        payload_sha256: &[u8; 32],
        pkcs7_der: &[u8],
    ) -> Result<[u8; 32], RkmodError> {
        let (_env, certs_opt) = parse_signed_data_sections(pkcs7_der)?;
        let si = parse_pkcs7_signer_info(pkcs7_der)?;

        if si.digest_alg_oid != OID_SHA256 {
            return Err(RkmodError::UnsupportedSignatureFormat);
        }
        if si.signature_alg_oid != OID_ED25519 {
            return Err(RkmodError::UnsupportedSignatureFormat);
        }
        let sig_bytes: [u8; 64] = si
            .signature
            .try_into()
            .map_err(|_| RkmodError::SignatureRejected)?;
        let signature = Signature::from_bytes(&sig_bytes);

        let message_buf: Vec<u8>;
        let message: &[u8] = if let Some(sa_content) = si.signed_attrs_content {
            let md = si.message_digest.ok_or(RkmodError::InvalidPkcs7Envelope)?;
            if md != payload_sha256 {
                return Err(RkmodError::SignatureRejected);
            }
            message_buf = der_encode_set(sa_content)?;
            &message_buf
        } else {
            payload_sha256
        };

        // Prefer embedded X.509 Ed25519 keys when present so untrusted embedded
        // certs still propagate their fingerprint to `verify_module_signature`.
        let embedded = certs_opt
            .map(extract_embedded_ed25519_keys)
            .unwrap_or_default();
        let candidates: &[[u8; 32]] = if embedded.is_empty() {
            &self.trusted_public_keys
        } else {
            &embedded
        };

        for pk in candidates {
            let Ok(vk) = VerifyingKey::from_bytes(pk) else {
                continue;
            };
            if vk.verify_strict(message, &signature).is_ok() {
                return Ok(Self::key_fingerprint(pk));
            }
        }
        Err(RkmodError::SignatureRejected)
    }
}

/// Parses and bounds-checks the trailing signature header and payload slices
/// without hashing the payload.
pub fn parse_module_signature_header(
    raw: &[u8],
) -> Result<(&[u8], ModuleSigHeader, &[u8]), RkmodError> {
    let min_len = MODULE_SIG_STRING.len() + MODULE_SIG_HEADER_SIZE;
    if raw.len() < min_len {
        return Err(RkmodError::UnsignedModule);
    }
    let magic_start = raw.len() - MODULE_SIG_STRING.len();
    if &raw[magic_start..] != MODULE_SIG_STRING {
        return Err(RkmodError::UnsignedModule);
    }
    let hdr_start = magic_start - MODULE_SIG_HEADER_SIZE;
    let hdr = &raw[hdr_start..magic_start];
    if hdr[5..8] != [0, 0, 0] {
        return Err(RkmodError::InvalidSignatureHeader);
    }
    let id_type = hdr[2];
    if id_type != PKEY_ID_PKCS7 {
        return Err(RkmodError::UnsupportedSignatureFormat);
    }
    let sig_len = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    if sig_len == 0 {
        return Err(RkmodError::InvalidSignatureHeader);
    }
    let sig_len_usize = usize::try_from(sig_len).map_err(|_| RkmodError::OutOfBounds)?;
    let sig_start = hdr_start
        .checked_sub(sig_len_usize)
        .ok_or(RkmodError::InvalidSignatureHeader)?;
    let payload = &raw[..sig_start];
    let sig_bytes = &raw[sig_start..hdr_start];
    let header = ModuleSigHeader {
        algo: hdr[0],
        hash: hdr[1],
        id_type,
        signer_len: hdr[3],
        key_id_len: hdr[4],
        sig_len,
    };
    Ok((payload, header, sig_bytes))
}

/// Parses the appended `~Module signature appended~\n` trailer and header,
/// computing the SHA-256 digest of the unsigned payload.
pub fn parse_module_signature(raw: &[u8]) -> Result<ParsedModuleSignature<'_>, RkmodError> {
    let (payload, header, sig_bytes) = parse_module_signature_header(raw)?;
    Ok(ParsedModuleSignature {
        payload,
        header,
        sig_bytes,
        payload_sha256: sha256_digest(payload),
    })
}

/// Verifies a module's signature trailer, DER PKCS#7 envelope, cryptographic
/// signature, and trusted signer fingerprint according to `policy`.
///
/// Under [`SigPolicy::Enforce`] (`module.sig_enforce=1`), unsigned modules,
/// malformed envelopes, missing `crypto_verifier`, rejected signatures, and
/// untrusted signers all fail closed.
pub fn verify_module_signature<'a>(
    raw: &'a [u8],
    policy: SigPolicy,
    trusted_fingerprints: &[[u8; 32]],
    crypto_verifier: Option<&dyn ModuleCryptoVerifier>,
) -> Result<&'a [u8], RkmodError> {
    let parsed = match parse_module_signature(raw) {
        Ok(p) => p,
        Err(RkmodError::UnsignedModule) if policy == SigPolicy::Permissive => return Ok(raw),
        Err(e) => return Err(e),
    };
    let _envelope = verify_pkcs7_signed_data_envelope(parsed.sig_bytes)?;

    if policy == SigPolicy::Enforce {
        let verifier = crypto_verifier.ok_or(RkmodError::CryptoVerifierRequired)?;
        let signer_fp = verifier.verify_pkcs7(&parsed.payload_sha256, parsed.sig_bytes)?;
        if !trusted_fingerprints.iter().any(|fp| fp == &signer_fp) {
            return Err(RkmodError::UntrustedSigner);
        }
    }
    Ok(parsed.payload)
}

const SHA256_K: [u32; 64] = [
    0x428A_2F98,
    0x7137_4491,
    0xB5C0_FBCF,
    0xE9B5_DBA5,
    0x3956_C25B,
    0x59F1_11F1,
    0x923F_82A4,
    0xAB1C_5ED5,
    0xD807_AA98,
    0x1283_5B01,
    0x2431_85BE,
    0x550C_7DC3,
    0x72BE_5D74,
    0x80DE_B1FE,
    0x9BDC_06A7,
    0xC19B_F174,
    0xE49B_69C1,
    0xEFBE_4786,
    0x0FC1_9DC6,
    0x240C_A1CC,
    0x2DE9_2C6F,
    0x4A74_84AA,
    0x5CB0_A9DC,
    0x76F9_88DA,
    0x983E_5152,
    0xA831_C66D,
    0xB003_27C8,
    0xBF59_7FC7,
    0xC6E0_0BF3,
    0xD5A7_9147,
    0x06CA_6351,
    0x1429_2967,
    0x27B7_0A85,
    0x2E1B_2138,
    0x4D2C_6DFC,
    0x5338_0D13,
    0x650A_7354,
    0x766A_0ABB,
    0x81C2_C92E,
    0x9272_2C85,
    0xA2BF_E8A1,
    0xA81A_664B,
    0xC24B_8B70,
    0xC76C_51A3,
    0xD192_E819,
    0xD699_0624,
    0xF40E_3585,
    0x106A_A070,
    0x19A4_C116,
    0x1E37_6C08,
    0x2748_774C,
    0x34B0_BCB5,
    0x391C_0CB3,
    0x4ED8_AA4A,
    0x5B9C_CA4F,
    0x682E_6FF3,
    0x748F_82EE,
    0x78A5_636F,
    0x84C8_7814,
    0x8CC7_0208,
    0x90BE_FFFA,
    0xA450_6CEB,
    0xBEF9_A3F7,
    0xC671_78F2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    let mut i = 0usize;
    while i < 16 {
        let j = i * 4;
        w[i] = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
        i += 1;
    }
    while i < 64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
        i += 1;
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    i = 0;
    while i < 64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
        i += 1;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Computes a pure-Rust FIPS 180-4 SHA-256 digest over `data`.
#[must_use]
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut state = [
        0x6A09_E667u32,
        0xBB67_AE85,
        0x3C6E_F372,
        0xA54F_F53A,
        0x510E_527F,
        0x9B05_688C,
        0x1F83_D9AB,
        0x5BE0_CD19,
    ];
    let (chunks, rem) = data.as_chunks::<64>();
    for chunk in chunks {
        sha256_compress(&mut state, chunk);
    }

    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_len = if rem.len() < 56 { 64 } else { 128 };
    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[total_len - 8..total_len].copy_from_slice(&bit_len.to_be_bytes());

    let mut blk0 = [0u8; 64];
    blk0.copy_from_slice(&tail[..64]);
    sha256_compress(&mut state, &blk0);
    if total_len == 128 {
        let mut blk1 = [0u8; 64];
        blk1.copy_from_slice(&tail[64..128]);
        sha256_compress(&mut state, &blk1);
    }

    let mut out = [0u8; 32];
    let mut i = 0usize;
    while i < 8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_be_bytes());
        i += 1;
    }
    out
}
