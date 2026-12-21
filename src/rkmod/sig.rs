//! Mandatory `module.sig_enforce=1` trailer parsing, ASN.1 DER PKCS#7/CMS
//! `id-signedData` envelope validation, and pure-Rust FIPS 180-4 SHA-256.
//!
//! Layout matches Linux `v7.4` `include/linux/module_signature.h` and
//! `kernel/module/signing.c`.

use crate::rkmod::RkmodError;

/// Exact 28-byte magic trailer appended to signed Linux/Elysia kernel modules.
pub const MODULE_SIG_STRING: &[u8; 28] = b"~Module signature appended~\n";
/// Size of `struct module_signature` preceding [`MODULE_SIG_STRING`].
pub const MODULE_SIG_HEADER_SIZE: usize = 12;
/// `PKEY_ID_PKCS7` (`2`): PKCS#7/CMS SignedData signature payload.
pub const PKEY_ID_PKCS7: u8 = 2;

/// DER OID bytes for PKCS#7 `id-signedData` (`1.2.840.113549.1.7.2`).
pub const OID_PKCS7_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];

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

/// Validates the ASN.1 DER structure of a PKCS#7/CMS `ContentInfo(SignedData)` envelope.
pub fn verify_pkcs7_signed_data_envelope(der: &[u8]) -> Result<Pkcs7Envelope<'_>, RkmodError> {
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

    // Skip optional [0] certificates and [1] crls IMPLICIT sets.
    if let Some((tag, _, rest)) = r3.first().copied().and_then(|t| {
        if t == 0xA0 {
            parse_der_tlv(r3).ok()
        } else {
            None
        }
    }) && tag == 0xA0
    {
        r3 = rest;
    }
    if let Some((tag, _, rest)) = r3.first().copied().and_then(|t| {
        if t == 0xA1 {
            parse_der_tlv(r3).ok()
        } else {
            None
        }
    }) && tag == 0xA1
    {
        r3 = rest;
    }

    let (si_tag, signer_infos, after_si) = parse_der_tlv(r3)?;
    if si_tag != 0x31 || signer_infos.is_empty() || !after_si.is_empty() {
        return Err(RkmodError::InvalidPkcs7Envelope);
    }

    Ok(Pkcs7Envelope {
        version,
        digest_algorithms,
        encap_content_info,
        signer_infos,
        envelope_sha256: sha256_digest(der),
    })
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
