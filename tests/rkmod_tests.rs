//! Integration tests for `elysian_realm::rkmod` (Wave 23 Track `23J-er`, `DAB-657`).

use elysian_realm::rkmod::RkmodError;
use elysian_realm::rkmod::depmod::{ModuleDatabase, ModuleMeta, ProbeRequest, build_modprobe_plan};
use elysian_realm::rkmod::elf::{ELF_MACHINE_X86_64, parse_elf64_module};
use elysian_realm::rkmod::sig::{
    MODULE_SIG_STRING, ModuleCryptoVerifier, OID_PKCS7_SIGNED_DATA, PKEY_ID_PKCS7, SigPolicy,
    parse_module_signature, sha256_digest, verify_module_signature,
    verify_pkcs7_signed_data_envelope,
};
use elysian_realm::rkmod::zstd_codec::{
    ZSTD_FRAME_MAGIC, decode_zstd_bounded, parse_zstd_frame_header,
};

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
    let mut out = Vec::with_capacity(2 + content.len());
    out.push(tag);
    assert!(content.len() < 128);
    out.push(content.len() as u8);
    out.extend_from_slice(content);
    out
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

    // Compressed block type 2 fails honestly with UnsupportedZstdBlock.
    let mut comp_frame = Vec::new();
    comp_frame.extend_from_slice(&ZSTD_FRAME_MAGIC.to_le_bytes());
    comp_frame.push(0x20);
    comp_frame.push(5);
    let comp_bh = 1u32 | (2u32 << 1) | (4u32 << 3);
    comp_frame.extend_from_slice(&comp_bh.to_le_bytes()[..3]);
    assert_eq!(
        decode_zstd_bounded(&comp_frame, 64),
        Err(RkmodError::UnsupportedZstdBlock)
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
