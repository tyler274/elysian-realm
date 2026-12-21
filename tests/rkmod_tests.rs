//! Integration tests for `elysian_realm::rkmod` (Wave 23 Track `23J-er`, `DAB-657`).

use ed25519_dalek::{Signer, SigningKey};
use elysian_realm::rkmod::RkmodError;
use elysian_realm::rkmod::depmod::{ModuleDatabase, ModuleMeta, ProbeRequest, build_modprobe_plan};
use elysian_realm::rkmod::elf::{ELF_MACHINE_X86_64, parse_elf64_module};
use elysian_realm::rkmod::sig::{
    Ed25519Pkcs7Verifier, MODULE_SIG_STRING, ModuleCryptoVerifier, OID_ED25519, OID_MESSAGE_DIGEST,
    OID_PKCS7_SIGNED_DATA, OID_SHA256, PKEY_ID_PKCS7, SigPolicy, parse_module_signature,
    parse_pkcs7_signer_info, sha256_digest, verify_module_signature,
    verify_pkcs7_signed_data_envelope,
};
use elysian_realm::rkmod::zstd_codec::{
    ZSTD_FRAME_MAGIC, decode_zstd_bounded, parse_zstd_frame_header,
};
use elysian_realm::rkmod::zstd_compressed::xxh64;

fn build_synthetic_elf64_ko(modinfo: &[u8]) -> Vec<u8> {
    let shstrtab = b"\0.shstrtab\0.modinfo\0";
    let ehdr_size = 64usize;
    let shdr_size = 64usize;
    let shnum = 3usize;
    let shstr_off = ehdr_size;
    let modinfo_off = shstr_off + shstrtab.len();
    let shoff = modinfo_off + modinfo.len();
    let total = shoff + shnum * shdr_size;
    let mut buf = vec![0u8; total];

    // ELF64 header (ET_REL, EM_X86_64, LE)
    buf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    buf[18..20].copy_from_slice(&ELF_MACHINE_X86_64.to_le_bytes());
    buf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    buf[58..60].copy_from_slice(&(shdr_size as u16).to_le_bytes());
    buf[60..62].copy_from_slice(&(shnum as u16).to_le_bytes());
    buf[62..64].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx = 1

    buf[shstr_off..shstr_off + shstrtab.len()].copy_from_slice(shstrtab);
    buf[modinfo_off..modinfo_off + modinfo.len()].copy_from_slice(modinfo);

    // Section 1: .shstrtab (SHT_STRTAB = 3)
    let s1 = shoff + shdr_size;
    buf[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[s1 + 4..s1 + 8].copy_from_slice(&3u32.to_le_bytes());
    buf[s1 + 24..s1 + 32].copy_from_slice(&(shstr_off as u64).to_le_bytes());
    buf[s1 + 32..s1 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());

    // Section 2: .modinfo (SHT_PROGBITS = 1)
    let s2 = shoff + 2 * shdr_size;
    buf[s2..s2 + 4].copy_from_slice(&11u32.to_le_bytes());
    buf[s2 + 4..s2 + 8].copy_from_slice(&1u32.to_le_bytes());
    buf[s2 + 24..s2 + 32].copy_from_slice(&(modinfo_off as u64).to_le_bytes());
    buf[s2 + 32..s2 + 40].copy_from_slice(&(modinfo.len() as u64).to_le_bytes());

    buf
}

fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        assert!(len <= 0xFFFF);
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(content);
    out
}

fn build_der_alg_id(oid: &[u8], with_null: bool) -> Vec<u8> {
    let mut body = der_wrap(0x06, oid);
    if with_null {
        body.extend_from_slice(&[0x05, 0x00]);
    }
    der_wrap(0x30, &body)
}

fn build_synthetic_ed25519_cert(public_key: &[u8; 32]) -> Vec<u8> {
    let version = der_wrap(0xA0, &der_wrap(0x02, &[2])); // v3
    let serial = der_wrap(0x02, &[1]);
    let sig_alg = build_der_alg_id(OID_ED25519, false);
    let issuer = der_wrap(0x30, &[]);
    let validity = der_wrap(0x30, &[]);
    let subject = der_wrap(0x30, &[]);
    let mut bit_string_val = Vec::with_capacity(33);
    bit_string_val.push(0); // 0 unused bits
    bit_string_val.extend_from_slice(public_key);
    let mut spki_body = build_der_alg_id(OID_ED25519, false);
    spki_body.extend_from_slice(&der_wrap(0x03, &bit_string_val));
    let spki = der_wrap(0x30, &spki_body);
    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&version);
    tbs_body.extend_from_slice(&serial);
    tbs_body.extend_from_slice(&sig_alg);
    tbs_body.extend_from_slice(&issuer);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(&subject);
    tbs_body.extend_from_slice(&spki);
    let tbs = der_wrap(0x30, &tbs_body);
    let mut cert_body = tbs;
    cert_body.extend_from_slice(&build_der_alg_id(OID_ED25519, false));
    cert_body.extend_from_slice(&der_wrap(0x03, &[0; 65]));
    der_wrap(0x30, &cert_body)
}

fn build_ed25519_pkcs7_der(
    signing_key: &SigningKey,
    payload_sha256: &[u8; 32],
    use_signed_attrs: bool,
    embed_cert: bool,
    digest_oid: &[u8],
    sig_oid: &[u8],
) -> Vec<u8> {
    let mut sa_body = Vec::new();
    let message_to_sign = if use_signed_attrs {
        // Attribute: id-contentType = id-data (1.2.840.113549.1.7.1)
        let mut ct_attr = der_wrap(
            0x06,
            &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03],
        );
        ct_attr.extend_from_slice(&der_wrap(
            0x31,
            &der_wrap(
                0x06,
                &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01],
            ),
        ));
        // Attribute: id-messageDigest = payload_sha256
        let mut md_attr = der_wrap(0x06, OID_MESSAGE_DIGEST);
        md_attr.extend_from_slice(&der_wrap(0x31, &der_wrap(0x04, payload_sha256)));
        sa_body.extend_from_slice(&der_wrap(0x30, &ct_attr));
        sa_body.extend_from_slice(&der_wrap(0x30, &md_attr));
        // RFC 5652 §5.4: sign canonical SET OF (0x31) encoding of signedAttrs.
        der_wrap(0x31, &sa_body)
    } else {
        payload_sha256.to_vec()
    };

    let sig = signing_key.sign(&message_to_sign);

    let mut si_body = Vec::new();
    si_body.extend_from_slice(&der_wrap(0x02, &[1])); // CMSVersion = 1
    // IssuerAndSerialNumber
    let mut sid_body = der_wrap(0x30, &[]);
    sid_body.extend_from_slice(&der_wrap(0x02, &[1]));
    si_body.extend_from_slice(&der_wrap(0x30, &sid_body));
    si_body.extend_from_slice(&build_der_alg_id(digest_oid, false));
    if use_signed_attrs {
        si_body.extend_from_slice(&der_wrap(0xA0, &sa_body));
    }
    si_body.extend_from_slice(&build_der_alg_id(sig_oid, false));
    si_body.extend_from_slice(&der_wrap(0x04, &sig.to_bytes()));
    let signer_info = der_wrap(0x30, &si_body);

    let mut sd_body = Vec::new();
    sd_body.extend_from_slice(&der_wrap(0x02, &[1])); // SignedData.version = 1
    sd_body.extend_from_slice(&der_wrap(0x31, &build_der_alg_id(digest_oid, false)));
    sd_body.extend_from_slice(&der_wrap(
        0x30,
        &der_wrap(
            0x06,
            &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01],
        ),
    ));
    if embed_cert {
        let cert = build_synthetic_ed25519_cert(&signing_key.verifying_key().to_bytes());
        sd_body.extend_from_slice(&der_wrap(0xA0, &cert));
    }
    sd_body.extend_from_slice(&der_wrap(0x31, &signer_info));

    let sd = der_wrap(0x30, &sd_body);
    let ctx0 = der_wrap(0xA0, &sd);
    let mut ci_body = der_wrap(0x06, OID_PKCS7_SIGNED_DATA);
    ci_body.extend_from_slice(&ctx0);
    der_wrap(0x30, &ci_body)
}

fn build_synthetic_pkcs7_der() -> Vec<u8> {
    let version = der_wrap(0x02, &[1]);
    let digest_algs = der_wrap(0x31, &[0x30, 0x05, 0x06, 0x03, 0x2B, 0x0E, 0x03]);
    let encap_ci = der_wrap(0x30, &[0x06, 0x01, 0x00]);
    let signer_infos = der_wrap(0x31, &[0x30, 0x03, 0x02, 0x01, 0x01]);
    let mut sd_body = Vec::new();
    sd_body.extend_from_slice(&version);
    sd_body.extend_from_slice(&digest_algs);
    sd_body.extend_from_slice(&encap_ci);
    sd_body.extend_from_slice(&signer_infos);
    let sd = der_wrap(0x30, &sd_body);
    let ctx0 = der_wrap(0xA0, &sd);
    let mut ci_body = der_wrap(0x06, OID_PKCS7_SIGNED_DATA);
    ci_body.extend_from_slice(&ctx0);
    der_wrap(0x30, &ci_body)
}

fn sign_with_trailer(payload: &[u8], der_sig: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + der_sig.len() + 40);
    out.extend_from_slice(payload);
    out.extend_from_slice(der_sig);
    let mut hdr = [0u8; 12];
    hdr[2] = PKEY_ID_PKCS7;
    hdr[8..12].copy_from_slice(&(der_sig.len() as u32).to_be_bytes());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(MODULE_SIG_STRING);
    out
}

struct MockTrustedVerifier {
    fingerprint: [u8; 32],
    accept: bool,
}

impl ModuleCryptoVerifier for MockTrustedVerifier {
    fn verify_pkcs7(
        &self,
        _payload_sha256: &[u8; 32],
        _pkcs7_der: &[u8],
    ) -> Result<[u8; 32], RkmodError> {
        if self.accept {
            Ok(self.fingerprint)
        } else {
            Err(RkmodError::SignatureRejected)
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn sha256_matches_fips_180_4_known_answers() {
    assert_eq!(
        hex(&sha256_digest(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex(&sha256_digest(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn elf64_parser_extracts_modinfo_and_rejects_malformed_objects() {
    let modinfo =
        b"name=elysia_nvme\0vermagic=7.4.0-elysia SMP\0license=Dual MIT/Apache-2.0\0depends=nvme_core,pci_core\0alias=pci:v00001234d00005678\0";
    let ko = build_synthetic_elf64_ko(modinfo);
    let parsed = parse_elf64_module(&ko).expect("valid ELF64 ko");
    assert!(parsed.little_endian);
    assert_eq!(parsed.machine, ELF_MACHINE_X86_64);
    assert_eq!(parsed.modinfo.name.as_deref(), Some("elysia_nvme"));
    assert_eq!(parsed.modinfo.vermagic.as_deref(), Some("7.4.0-elysia SMP"));
    assert_eq!(parsed.modinfo.depends, vec!["nvme_core", "pci_core"]);
    assert_eq!(parsed.modinfo.aliases, vec!["pci:v00001234d00005678"]);

    assert_eq!(parse_elf64_module(b"bad"), Err(RkmodError::Truncated));
    let mut bad_type = ko.clone();
    bad_type[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    assert_eq!(
        parse_elf64_module(&bad_type),
        Err(RkmodError::NotRelocatable)
    );
    let mut bad_shoff = ko.clone();
    bad_shoff[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(parse_elf64_module(&bad_shoff), Err(RkmodError::OutOfBounds));
}

#[test]
fn signature_enforcement_validates_trailer_der_verifier_and_keyring() {
    let payload = b"synthetic-elf-payload";
    let der = build_synthetic_pkcs7_der();
    let env = verify_pkcs7_signed_data_envelope(&der).expect("valid DER SignedData");
    assert_eq!(env.version, 1);

    let signed = sign_with_trailer(payload, &der);
    let parsed = parse_module_signature(&signed).expect("parse trailer");
    assert_eq!(parsed.payload, payload);
    assert_eq!(parsed.payload_sha256, sha256_digest(payload));

    let fp = [0xAA; 32];
    let other_fp = [0xBB; 32];
    let ok_verifier = MockTrustedVerifier {
        fingerprint: fp,
        accept: true,
    };
    let reject_verifier = MockTrustedVerifier {
        fingerprint: fp,
        accept: false,
    };

    // Unsigned fails closed under Enforce, passes under Permissive.
    assert_eq!(
        verify_module_signature(payload, SigPolicy::Enforce, &[fp], Some(&ok_verifier)),
        Err(RkmodError::UnsignedModule)
    );
    assert_eq!(
        verify_module_signature(payload, SigPolicy::Permissive, &[], None),
        Ok(&payload[..])
    );
    // Missing crypto verifier under Enforce fails closed.
    assert_eq!(
        verify_module_signature(&signed, SigPolicy::Enforce, &[fp], None),
        Err(RkmodError::CryptoVerifierRequired)
    );
    // Rejected signature & untrusted signer fail closed.
    assert_eq!(
        verify_module_signature(&signed, SigPolicy::Enforce, &[fp], Some(&reject_verifier)),
        Err(RkmodError::SignatureRejected)
    );
    assert_eq!(
        verify_module_signature(&signed, SigPolicy::Enforce, &[other_fp], Some(&ok_verifier)),
        Err(RkmodError::UntrustedSigner)
    );
    // Trusted verified signature succeeds and strips trailer.
    assert_eq!(
        verify_module_signature(&signed, SigPolicy::Enforce, &[fp], Some(&ok_verifier)),
        Ok(&payload[..])
    );

    // Non-zero padding fails closed.
    let mut bad_pad = signed.clone();
    let pad_idx = bad_pad.len() - MODULE_SIG_STRING.len() - 6;
    bad_pad[pad_idx] = 1;
    assert_eq!(
        parse_module_signature(&bad_pad),
        Err(RkmodError::InvalidSignatureHeader)
    );
}

#[test]
fn zstd_raw_and_rle_decode_and_window_limits() {
    let payload = b"hello-elysia";
    let mut raw_frame = Vec::new();
    raw_frame.extend_from_slice(&ZSTD_FRAME_MAGIC.to_le_bytes());
    raw_frame.push(0x20); // single_segment=1, fcs_flag=0 (1-byte FCS)
    raw_frame.push(payload.len() as u8);
    let bh = 1u32 | ((payload.len() as u32) << 3); // last=1, type=0 (Raw)
    raw_frame.extend_from_slice(&bh.to_le_bytes()[..3]);
    raw_frame.extend_from_slice(payload);

    let hdr = parse_zstd_frame_header(&raw_frame, 64).expect("valid header");
    assert_eq!(hdr.content_size, Some(payload.len() as u64));
    assert_eq!(decode_zstd_bounded(&raw_frame, 64).unwrap(), payload);
    assert_eq!(
        decode_zstd_bounded(&raw_frame, 4),
        Err(RkmodError::ZstdLimitExceeded)
    );

    // RLE block (type=1, last=1, size=5, byte=0x5A).
    let mut rle_frame = Vec::new();
    rle_frame.extend_from_slice(&ZSTD_FRAME_MAGIC.to_le_bytes());
    rle_frame.push(0x20);
    rle_frame.push(5);
    let rle_bh = 1u32 | (1u32 << 1) | (5u32 << 3);
    rle_frame.extend_from_slice(&rle_bh.to_le_bytes()[..3]);
    rle_frame.push(0x5A);
    assert_eq!(decode_zstd_bounded(&rle_frame, 64).unwrap(), vec![0x5A; 5]);

    // Truncated compressed block type 2 fails cleanly with Truncated.
    let mut comp_frame = Vec::new();
    comp_frame.extend_from_slice(&ZSTD_FRAME_MAGIC.to_le_bytes());
    comp_frame.push(0x20);
    comp_frame.push(5);
    let comp_bh = 1u32 | (2u32 << 1) | (4u32 << 3);
    comp_frame.extend_from_slice(&comp_bh.to_le_bytes()[..3]);
    assert_eq!(
        decode_zstd_bounded(&comp_frame, 64),
        Err(RkmodError::Truncated)
    );
}

#[test]
fn xxh64_matches_official_known_answers() {
    assert_eq!(xxh64(b"", 0), 0xEF46_DB37_51D8_E999);
    assert_eq!(xxh64(b"a", 0), 0xD24E_C4F1_A98C_6E5B);
    assert_eq!(xxh64(b"abc", 0), 0x44BC_2CF5_AD77_0999);
    // Exercises 32-byte stripe loop + tail.
    let mut buf = [0u8; 41];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31).wrapping_add(7);
    }
    assert_ne!(xxh64(&buf, 0), xxh64(&buf[..40], 0));
}

#[test]
fn zstd_compressed_type2_frame_and_xxh64_checksum() {
    // Real frame produced by `zstd -19 --check` (block_type=2, Huffman literals + FSE sequences).
    const REAL_ZSTD_FRAME: &[u8] = &[
        0x28, 0xb5, 0x2f, 0xfd, 0x64, 0xb7, 0x0a, 0x7d, 0x05, 0x00, 0x02, 0x89, 0x1d, 0x19, 0x70,
        0xcd, 0x03, 0xd4, 0x1d, 0x29, 0xb3, 0x40, 0x89, 0x9a, 0xdc, 0x90, 0xbe, 0x08, 0x0f, 0xe2,
        0x38, 0x8e, 0x3b, 0x1c, 0x16, 0xaa, 0x08, 0x64, 0x01, 0xb6, 0xfa, 0x94, 0x11, 0x3e, 0xd7,
        0xd8, 0xea, 0xb6, 0xfc, 0xb5, 0xd5, 0xa7, 0x8c, 0xf0, 0xb9, 0xc6, 0x56, 0xb3, 0xe5, 0xaf,
        0xad, 0x3e, 0x65, 0x84, 0xcf, 0x35, 0xb6, 0x7a, 0x2d, 0x7f, 0x6d, 0xf5, 0x29, 0x23, 0x7c,
        0xae, 0xb1, 0xbe, 0xb9, 0xa7, 0xbc, 0xfa, 0xba, 0xc6, 0x56, 0x77, 0xf7, 0x44, 0x60, 0x0b,
        0xd1, 0xec, 0xb8, 0x71, 0x20, 0x29, 0x0c, 0xfa, 0xf9, 0x79, 0x8b, 0x1b, 0xe0, 0x30, 0x90,
        0x40, 0xe8, 0xc1, 0x0d, 0x91, 0x5a, 0xcc, 0xb8, 0x13, 0xfd, 0x04, 0x48, 0xf9, 0x25, 0xe5,
        0x4a, 0xb9, 0x52, 0x1c, 0x67, 0xaa, 0x79, 0xfa, 0x8e, 0x3f, 0x01, 0x40, 0xa8, 0x21, 0xe4,
        0x94, 0xfd, 0xdf, 0xf0, 0x99, 0x03, 0x12, 0xb0, 0x50, 0x08, 0x7e, 0x87, 0xe0, 0x19, 0x82,
        0xbf, 0x3f, 0x55, 0x5a, 0xa5, 0x69, 0x58, 0xd5, 0xd6, 0x5a, 0x4d, 0x44, 0x6d, 0xab, 0x55,
        0x53, 0x37, 0xd6, 0x6a, 0xd5, 0xad, 0x0c, 0x6f, 0xd1, 0x08, 0x7c, 0xea, 0xfd, 0x6f, 0x12,
        0xa8, 0x0e, 0x40, 0x52, 0x03, 0x4b, 0xc9, 0xa4, 0x26,
    ];

    let mut expected =
        String::from("name=elysia_zstd_test\nvermagic=7.4.0-elysia SMP\nlicense=MIT\n");
    for i in 1..=60 {
        expected.push_str(&format!(
            "alias=pci:v00001234d0000{i:04x}sv00000000sd00000000\n"
        ));
    }
    // Shell command substitution stripped the final newline when generating the fixture.
    expected.pop();

    let hdr = parse_zstd_frame_header(REAL_ZSTD_FRAME, 16 * 1024).expect("header");
    assert!(hdr.content_checksum);
    assert_eq!(hdr.content_size, Some(expected.len() as u64));

    let decoded = decode_zstd_bounded(REAL_ZSTD_FRAME, 16 * 1024).expect("decode type-2 frame");
    assert_eq!(decoded, expected.as_bytes());

    // Zip-bomb cap rejects frame before decompression.
    assert_eq!(
        decode_zstd_bounded(REAL_ZSTD_FRAME, 512),
        Err(RkmodError::ZstdLimitExceeded)
    );

    // Corrupted trailing XXH64 checksum fails closed.
    let mut bad_cksum = REAL_ZSTD_FRAME.to_vec();
    let last = bad_cksum.len() - 1;
    bad_cksum[last] ^= 0x01;
    assert_eq!(
        decode_zstd_bounded(&bad_cksum, 16 * 1024),
        Err(RkmodError::InvalidZstdFrame)
    );
}

#[test]
fn ed25519_pkcs7_verifier_validates_signed_attrs_embedded_cert_and_rejects_tampering() {
    // Deterministic test-only key material (not a real or vendor secret).
    let signing_key = SigningKey::from_bytes(&[0x5A; 32]);
    let other_key = SigningKey::from_bytes(&[0xA5; 32]);
    let pk = signing_key.verifying_key().to_bytes();
    let fp = Ed25519Pkcs7Verifier::key_fingerprint(&pk);
    let verifier = Ed25519Pkcs7Verifier::new(vec![pk]);

    let modinfo = b"name=elysia_signed\0vermagic=7.4.0-elysia SMP\0license=MIT\0";
    let payload = build_synthetic_elf64_ko(modinfo);
    let digest = sha256_digest(&payload);

    // 1. signedAttrs + embedded X.509 Ed25519 cert.
    let pkcs7_sa =
        build_ed25519_pkcs7_der(&signing_key, &digest, true, true, OID_SHA256, OID_ED25519);
    let si = parse_pkcs7_signer_info(&pkcs7_sa).expect("parse SignerInfo");
    assert_eq!(si.digest_alg_oid, OID_SHA256);
    assert_eq!(si.signature_alg_oid, OID_ED25519);
    assert_eq!(si.message_digest, Some(digest.as_slice()));

    let signed_sa = sign_with_trailer(&payload, &pkcs7_sa);
    assert_eq!(
        verify_module_signature(&signed_sa, SigPolicy::Enforce, &[fp], Some(&verifier)),
        Ok(payload.as_slice())
    );

    // 2. Detached mode (no signedAttrs, no embedded cert).
    let pkcs7_det =
        build_ed25519_pkcs7_der(&signing_key, &digest, false, false, OID_SHA256, OID_ED25519);
    let signed_det = sign_with_trailer(&payload, &pkcs7_det);
    assert_eq!(
        verify_module_signature(&signed_det, SigPolicy::Enforce, &[fp], Some(&verifier)),
        Ok(payload.as_slice())
    );

    // 3. Bit-flipped payload fails closed.
    let mut tampered_payload = signed_sa.clone();
    tampered_payload[40] ^= 0x01;
    assert_eq!(
        verify_module_signature(
            &tampered_payload,
            SigPolicy::Enforce,
            &[fp],
            Some(&verifier)
        ),
        Err(RkmodError::SignatureRejected)
    );

    // 4. Bit-flipped signature byte fails closed.
    let mut tampered_sig = signed_sa.clone();
    let sig_byte_idx = tampered_sig.len() - MODULE_SIG_STRING.len() - 12 - 1;
    tampered_sig[sig_byte_idx] ^= 0x01;
    assert_eq!(
        verify_module_signature(&tampered_sig, SigPolicy::Enforce, &[fp], Some(&verifier)),
        Err(RkmodError::SignatureRejected)
    );

    // 5. Valid signature from untrusted embedded cert fails closed with UntrustedSigner.
    let pkcs7_untrusted =
        build_ed25519_pkcs7_der(&other_key, &digest, true, true, OID_SHA256, OID_ED25519);
    let signed_untrusted = sign_with_trailer(&payload, &pkcs7_untrusted);
    assert_eq!(
        verify_module_signature(
            &signed_untrusted,
            SigPolicy::Enforce,
            &[fp],
            Some(&verifier)
        ),
        Err(RkmodError::UntrustedSigner)
    );

    // 6. Non-Ed25519 signatureAlgorithm OID (RSA sha256WithRSAEncryption) rejected cleanly.
    let rsa_oid = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
    let pkcs7_rsa =
        build_ed25519_pkcs7_der(&signing_key, &digest, true, false, OID_SHA256, rsa_oid);
    let signed_rsa = sign_with_trailer(&payload, &pkcs7_rsa);
    assert_eq!(
        verify_module_signature(&signed_rsa, SigPolicy::Enforce, &[fp], Some(&verifier)),
        Err(RkmodError::UnsupportedSignatureFormat)
    );

    // 7. Non-SHA-256 digestAlgorithm OID (SHA-1) rejected cleanly.
    let sha1_oid = &[0x2B, 0x0E, 0x03, 0x02, 0x1A];
    let pkcs7_sha1 =
        build_ed25519_pkcs7_der(&signing_key, &digest, true, false, sha1_oid, OID_ED25519);
    let signed_sha1 = sign_with_trailer(&payload, &pkcs7_sha1);
    assert_eq!(
        verify_module_signature(&signed_sha1, SigPolicy::Enforce, &[fp], Some(&verifier)),
        Err(RkmodError::UnsupportedSignatureFormat)
    );
}

#[test]
fn depmod_modprobe_topological_order_cycles_blacklist_and_e2e_plan() {
    let mut db = ModuleDatabase::new();
    db.insert(ModuleMeta {
        name: String::from("pci_core"),
        path: String::from("kernel/drivers/pci/pci-core.ko"),
        vermagic: Some(String::from("7.4.0-elysia")),
        depends: vec![],
        aliases: vec![],
        license: Some(String::from("MIT")),
    });
    db.insert(ModuleMeta {
        name: String::from("nvme_core"),
        path: String::from("kernel/drivers/nvme/nvme-core.ko"),
        vermagic: Some(String::from("7.4.0-elysia")),
        depends: vec![String::from("pci_core")],
        aliases: vec![],
        license: Some(String::from("MIT")),
    });
    db.insert(ModuleMeta {
        name: String::from("nvme"),
        path: String::from("kernel/drivers/nvme/nvme.ko"),
        vermagic: Some(String::from("7.4.0-elysia")),
        depends: vec![String::from("nvme_core"), String::from("pci_core")],
        aliases: vec![String::from("pci:nvme-class")],
        license: Some(String::from("MIT")),
    });

    assert_eq!(
        db.resolve_load_order("pci:nvme-class").unwrap(),
        vec!["pci_core", "nvme_core", "nvme"]
    );
    let dep_txt = db.render_modules_dep();
    assert!(dep_txt.contains("kernel/drivers/nvme/nvme.ko: kernel/drivers/nvme/nvme-core.ko kernel/drivers/pci/pci-core.ko"));

    // Cycle detection.
    let mut cyc = ModuleDatabase::new();
    cyc.insert(ModuleMeta {
        name: String::from("a"),
        path: String::from("a.ko"),
        vermagic: None,
        depends: vec![String::from("b")],
        aliases: vec![],
        license: None,
    });
    cyc.insert(ModuleMeta {
        name: String::from("b"),
        path: String::from("b.ko"),
        vermagic: None,
        depends: vec![String::from("a")],
        aliases: vec![],
        license: None,
    });
    assert_eq!(
        cyc.resolve_load_order("a"),
        Err(RkmodError::DependencyCycle)
    );

    // End-to-end signed modprobe plan.
    let modinfo =
        b"name=nvme\0vermagic=7.4.0-elysia SMP\0license=MIT\0depends=nvme_core,pci_core\0";
    let ko = build_synthetic_elf64_ko(modinfo);
    let der = build_synthetic_pkcs7_der();
    let signed_ko = sign_with_trailer(&ko, &der);
    let fp = [0x42; 32];
    let verifier = MockTrustedVerifier {
        fingerprint: fp,
        accept: true,
    };

    let plan = build_modprobe_plan(
        &db,
        &ProbeRequest {
            target: "pci:nvme-class",
            module_bytes: &signed_ko,
            expected_vermagic_prefix: Some("7.4.0-elysia"),
            sig_policy: SigPolicy::Enforce,
            trusted_fingerprints: &[fp],
            crypto_verifier: Some(&verifier),
            max_uncompressed_bytes: 1024 * 1024,
        },
    )
    .expect("valid signed modprobe plan");
    assert_eq!(plan.load_order, vec!["pci_core", "nvme_core", "nvme"]);
    assert!(!plan.was_zstd_compressed);

    // Blacklist enforcement.
    db.blacklist_module("nvme_core");
    assert_eq!(
        db.resolve_load_order("nvme"),
        Err(RkmodError::ModuleBlacklisted)
    );
}
