//! Integration tests for `elysian-openssl-abi` (`M67.3`, `DAB-3672`).

use elysian_openssl_abi::{
    BIO_MAX_BUFFER_BYTES, BackendRoute, BioError, BioMemBuf, BioState, CENSUS_DEPRECATED_SYMBOLS,
    CENSUS_LIBCRYPTO_SYMBOLS, CENSUS_LIBPAM_SYMBOLS, CENSUS_LIBSSL_SYMBOLS, CENSUS_UNIQUE_SYMBOLS,
    CipherSuite, DEPRECATED_LEGACY_SYMBOLS, DeprecationPolicy, ERR_RING_CAPACITY, ErrRing,
    LIBCRYPTO_VERSION_GRAPH, LIBSSL_VERSION_GRAPH, LIVE_CENSUS_FAMILIES, OpensslVersion,
    RegistryError, SslContextConfig, SslSession, SslState, TargetSoname, TlsError, TlsVersion,
    VersionScriptError, VersionedSymbol, encode_alpn_wire, generate_version_script,
    is_deprecated_legacy, lookup_family, pack_error_code, parse_alpn_wire, resolve_symbol_route,
    unpack_error_lib, unpack_error_reason, validate_sni_hostname, validate_version_script,
};

#[test]
fn version_graph_totals_and_script_roundtrip() {
    let ssl_sum: usize = LIBSSL_VERSION_GRAPH.iter().map(|n| n.symbol_count).sum();
    let crypto_sum: usize = LIBCRYPTO_VERSION_GRAPH.iter().map(|n| n.symbol_count).sum();
    assert_eq!(ssl_sum, CENSUS_LIBSSL_SYMBOLS);
    assert_eq!(crypto_sum, CENSUS_LIBCRYPTO_SYMBOLS);
    assert_eq!(
        ssl_sum + crypto_sum + CENSUS_LIBPAM_SYMBOLS,
        CENSUS_UNIQUE_SYMBOLS
    );

    let syms = [
        VersionedSymbol {
            name: "SSL_connect",
            version: OpensslVersion::V3_0_0,
            soname: TargetSoname::LibSsl3,
        },
        VersionedSymbol {
            name: "SSL_get0_group_name",
            version: OpensslVersion::V3_2_0,
            soname: TargetSoname::LibSsl3,
        },
        VersionedSymbol {
            name: "SSL_SESSION_get_time_ex",
            version: OpensslVersion::V3_3_0,
            soname: TargetSoname::LibSsl3,
        },
        VersionedSymbol {
            name: "SSL_set_quic_tls_early_data_enabled",
            version: OpensslVersion::V3_5_0,
            soname: TargetSoname::LibSsl3,
        },
    ];
    let script = generate_version_script(TargetSoname::LibSsl3, &syms).expect("generate script");
    let parsed = validate_version_script(&script, OpensslVersion::V3_5_0).expect("validate script");
    assert_eq!(parsed.len(), 4);
    assert!(parsed.contains(&"SSL_set_quic_tls_early_data_enabled".to_owned()));

    assert_eq!(
        validate_version_script(
            "OPENSSL_3.0.0 {\n    global:\n        SSL_read;\n};\n",
            OpensslVersion::V3_0_0
        ),
        Err(VersionScriptError::MalformedScript)
    );
    let base_only = generate_version_script(TargetSoname::LibSsl3, &syms[..1]).expect("base");
    assert_eq!(
        validate_version_script(&base_only, OpensslVersion::V3_5_0),
        Err(VersionScriptError::MissingRequiredVersion)
    );
}

#[test]
fn version_script_rejects_mismatch_invalid_and_duplicate() {
    let wrong_soname = [VersionedSymbol {
        name: "EVP_DigestInit_ex",
        version: OpensslVersion::V3_0_0,
        soname: TargetSoname::LibCrypto3,
    }];
    assert_eq!(
        generate_version_script(TargetSoname::LibSsl3, &wrong_soname),
        Err(VersionScriptError::SonameMismatch)
    );

    let bad_name = [VersionedSymbol {
        name: "bad;sym",
        version: OpensslVersion::V3_0_0,
        soname: TargetSoname::LibSsl3,
    }];
    assert_eq!(
        generate_version_script(TargetSoname::LibSsl3, &bad_name),
        Err(VersionScriptError::InvalidSymbolName)
    );

    let dup = [
        VersionedSymbol {
            name: "SSL_read",
            version: OpensslVersion::V3_0_0,
            soname: TargetSoname::LibSsl3,
        },
        VersionedSymbol {
            name: "SSL_read",
            version: OpensslVersion::V3_2_0,
            soname: TargetSoname::LibSsl3,
        },
    ];
    assert_eq!(
        generate_version_script(TargetSoname::LibSsl3, &dup),
        Err(VersionScriptError::DuplicateSymbol)
    );
}

#[test]
fn registry_matches_live_census_and_rejects_legacy_symbols() {
    let expected = [
        ("SSL_", 121usize),
        ("TLS_", 3),
        ("EVP_", 84),
        ("X509_", 63),
        ("BIO_", 29),
        ("EC_", 27),
        ("BN_", 20),
        ("UI_", 15),
        ("OSSL_", 14),
        ("ERR_", 12),
        ("OCSP_", 12),
        ("PEM_", 10),
        ("RSA_", 10),
    ];
    assert_eq!(LIVE_CENSUS_FAMILIES.len(), expected.len());
    for (prefix, count) in expected {
        let fam = lookup_family(prefix).expect("family present");
        assert_eq!(fam.census_count, count, "prefix {prefix}");
    }

    assert_eq!(DEPRECATED_LEGACY_SYMBOLS.len(), CENSUS_DEPRECATED_SYMBOLS);
    for sym in DEPRECATED_LEGACY_SYMBOLS {
        assert!(is_deprecated_legacy(sym));
        assert_eq!(
            resolve_symbol_route(sym, DeprecationPolicy::FailClosedReject),
            Err(RegistryError::DeprecatedSymbol)
        );
        assert_eq!(
            resolve_symbol_route(sym, DeprecationPolicy::WarnAuditOnly),
            Ok(BackendRoute::DeprecatedRejected)
        );
    }
    assert_eq!(
        resolve_symbol_route("SSL_connect", DeprecationPolicy::FailClosedReject),
        Ok(BackendRoute::RustlsOpensslCompat)
    );
    assert_eq!(
        resolve_symbol_route(
            "EVP_MD_CTX_get_size_ex",
            DeprecationPolicy::FailClosedReject
        ),
        Ok(BackendRoute::RustySsl)
    );
    assert_eq!(
        resolve_symbol_route("pam_getenv", DeprecationPolicy::FailClosedReject),
        Ok(BackendRoute::HookSeparate)
    );
    assert_eq!(
        resolve_symbol_route("", DeprecationPolicy::FailClosedReject),
        Err(RegistryError::EmptySymbol)
    );
}

#[test]
fn err_ring_fifo_peek_and_eviction() {
    let packed = pack_error_code(20, 0x12_3456);
    assert_eq!(unpack_error_lib(packed), 20);
    assert_eq!(unpack_error_reason(packed), 0x12_3456);

    let mut ring = ErrRing::new();
    assert!(ring.is_empty());
    for i in 0..(ERR_RING_CAPACITY + 3) {
        ring.push_error(7, i as u32, (i + 100) as u32);
    }
    assert!(ring.is_full());
    assert_eq!(ring.dropped_count(), 3);
    assert_eq!(
        unpack_error_reason(ring.peek_error().expect("first").code),
        3
    );
    assert_eq!(
        unpack_error_reason(ring.peek_last_error().expect("last").code),
        (ERR_RING_CAPACITY + 2) as u32
    );
    let popped = ring.pop_error().expect("pop");
    assert_eq!(unpack_error_reason(popped.code), 3);
    ring.clear();
    assert!(ring.is_empty());
    assert_eq!(ring.pop_error(), None);
}

#[test]
fn bio_membuf_lifecycle_and_bounds() {
    assert_eq!(BioMemBuf::new(0).unwrap_err(), BioError::InvalidCapacity);
    assert_eq!(
        BioMemBuf::new(BIO_MAX_BUFFER_BYTES + 1).unwrap_err(),
        BioError::InvalidCapacity
    );

    let mut bio = BioMemBuf::new(8).expect("bio");
    assert_eq!(bio.write(b"hello"), Ok(5));
    assert_eq!(bio.write(b"world"), Err(BioError::CapacityExceeded));
    let mut peek_buf = [0u8; 3];
    assert_eq!(bio.peek(&mut peek_buf), Ok(3));
    assert_eq!(&peek_buf, b"hel");
    assert_eq!(bio.available_read(), 5);

    let mut read_buf = [0u8; 8];
    assert_eq!(bio.read(&mut read_buf), Ok(5));
    assert_eq!(&read_buf[..5], b"hello");
    assert_eq!(bio.read(&mut read_buf), Err(BioError::RetryNeeded));

    bio.set_eof();
    assert_eq!(bio.state(), BioState::Eof);
    assert_eq!(bio.write(b"x"), Err(BioError::Eof));
    assert_eq!(bio.read(&mut read_buf), Ok(0));

    bio.reset().expect("reset");
    assert_eq!(bio.state(), BioState::Open);
    assert_eq!(bio.total_read(), 0);
    assert_eq!(bio.total_written(), 0);

    bio.close();
    assert_eq!(bio.read(&mut read_buf), Err(BioError::Closed));

    let mut ro = BioMemBuf::new_read_only(b"cert").expect("ro");
    assert_eq!(ro.write(b"x"), Err(BioError::Eof));
    assert_eq!(ro.reset(), Err(BioError::ReadOnly));
    let mut out = [0u8; 4];
    assert_eq!(ro.read(&mut out), Ok(4));
    assert_eq!(&out, b"cert");
}

#[test]
fn tls_config_alpn_sni_and_state_machine() {
    let mut cfg = SslContextConfig::new();
    assert!(cfg.verify_peer());
    assert_eq!(
        cfg.set_version_range(TlsVersion::Tls13, TlsVersion::Tls12),
        Err(TlsError::InvalidVersionRange)
    );
    cfg.set_alpn_protocols(&["h2", "http/1.1"]).expect("alpn");
    let wire = encode_alpn_wire(&["h2", "http/1.1"]).expect("encode");
    assert_eq!(
        parse_alpn_wire(&wire).expect("decode"),
        vec!["h2".to_owned(), "http/1.1".to_owned()]
    );
    assert_eq!(
        parse_alpn_wire(&[5, b'h', b'2']),
        Err(TlsError::MalformedAlpnWire)
    );
    assert_eq!(parse_alpn_wire(&[0]), Err(TlsError::MalformedAlpnWire));

    assert!(validate_sni_hostname("elysian.local").is_ok());
    assert_eq!(
        validate_sni_hostname("-bad.local"),
        Err(TlsError::InvalidSni)
    );
    assert_eq!(
        validate_sni_hostname("bad..local"),
        Err(TlsError::InvalidSni)
    );

    let mut sess = SslSession::new(cfg);
    sess.set_sni("elysian.local").expect("sni");
    assert_eq!(sess.state(), SslState::Configured);
    assert_eq!(
        sess.complete_handshake(
            TlsVersion::Tls13,
            CipherSuite::TlsAes256GcmSha384,
            Some("h2")
        ),
        Err(TlsError::InvalidState)
    );
    sess.begin_handshake().expect("handshake");
    assert_eq!(
        sess.complete_handshake(
            TlsVersion::Tls12,
            CipherSuite::TlsAes256GcmSha384,
            Some("h2")
        ),
        Err(TlsError::PolicyMismatch)
    );
    sess.complete_handshake(
        TlsVersion::Tls13,
        CipherSuite::TlsAes256GcmSha384,
        Some("h2"),
    )
    .expect("complete");
    assert_eq!(sess.state(), SslState::Established);
    assert_eq!(sess.negotiated_alpn(), Some("h2"));
    sess.shutdown().expect("shutdown");
    assert_eq!(sess.state(), SslState::ShutdownSent);
    sess.close();
    assert_eq!(sess.state(), SslState::Closed);

    let mut failed = SslSession::new(SslContextConfig::new());
    failed.fail_fatal(40);
    assert_eq!(failed.state(), SslState::AlertFatal);
    assert_eq!(failed.fatal_alert_code(), Some(40));
    failed.close();
    assert_eq!(failed.state(), SslState::AlertFatal);
}
