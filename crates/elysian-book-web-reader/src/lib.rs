//! Pure-safe interactive Whispersync + proof-citation tooltip web reader
//! bundle and JSON/HTML API contract for `calibre-web` and
//! `DabneyMoeWebsite` (`/elysian/book`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod a11y;
pub mod bundle;
pub mod escape;
pub mod session;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

/// Errors returned by `elysian-book-web-reader`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebReaderError {
    /// Route prefix failed slash/traversal/character validation.
    InvalidRouteBase,
    /// Configuration or rendered HTML violated WCAG 2.2 AA requirements.
    AccessibilityViolation,
}

#[cfg(all(test, not(loom)))]
mod tests {
    use elysian_book_audiobook::epub::{ProofBadge, TooltipEntry};
    use elysian_book_render::align::{AnchorTimestamp, ChapterTrack, ReadAlongBundle};

    use crate::WebReaderError;
    use crate::a11y::{AccessibilityConfig, validate_a11y_config, validate_rendered_html_a11y};
    use crate::bundle::{
        WEB_READER_ROUTE_BASE, build_web_reader_bundle, is_valid_route_base,
        render_seek_response_json, render_tooltip_html, seek_bundle_api,
    };
    use crate::escape::{escape_html_strict, is_escaped_html_safe, is_safe_href, sanitize_href};
    use crate::session::WebReaderSessionLedger;

    fn sample_bundle() -> ReadAlongBundle {
        let chapters = vec![ChapterTrack {
            id: "ch1".to_owned(),
            title: "Intro <Safe>".to_owned(),
            start_ms: 0,
            end_ms: 4_000,
        }];
        let anchors = vec![
            AnchorTimestamp {
                anchor_id: "tt-1".to_owned(),
                start_ms: 0,
                end_ms: 1_500,
            },
            AnchorTimestamp {
                anchor_id: "tt-2".to_owned(),
                start_ms: 1_500,
                end_ms: 4_000,
            },
        ];
        ReadAlongBundle::seal("Elysian Book", chapters, anchors, &[0, 1_500]).unwrap()
    }

    #[test]
    fn xss_escaping_and_href_allowlist_fail_closed() {
        let payload = r#"<script>alert("xss")</script>`'&"#;
        let escaped = escape_html_strict(payload);
        assert!(is_escaped_html_safe(&escaped));
        assert!(!escaped.contains("<script"));

        assert!(is_safe_href("https://doi.org/10.1145/3586037"));
        assert!(is_safe_href("http://localhost:8080/elysian/book"));
        assert!(is_safe_href("/elysian/book"));
        assert!(is_safe_href("#tt-1"));

        for bad in [
            "",
            "javascript:alert(1)",
            "JaVaScRiPt:alert(1)",
            "data:text/html,<script>",
            "vbscript:msgbox(1)",
            "//evil.example/x",
            "https://ok.example/\"onclick=bad",
        ] {
            assert!(!is_safe_href(bad), "expected reject for {bad:?}");
            assert_eq!(sanitize_href(bad), "#");
        }
    }

    #[test]
    fn tooltip_neutralizes_injection_and_preserves_badges() {
        let tt = TooltipEntry {
            id: "tt-1".to_owned(),
            kind: "proof".to_owned(),
            key: "verus<img src=x onerror=1>".to_owned(),
            chapter: "ch01.md".to_owned(),
            permalink: "javascript:alert(1)".to_owned(),
            crate_symbol: "crates/foo".to_owned(),
            badges: vec![ProofBadge::Verus, ProofBadge::Kani],
            text: "Proves \"bounds\" <always>".to_owned(),
        };
        let rendered = render_tooltip_html(&tt);
        assert_eq!(rendered.safe_href, "#");
        assert!(!rendered.html_fragment.contains("javascript:"));
        assert!(!rendered.html_fragment.contains("<img"));
        assert!(rendered.html_fragment.contains("role=\"tooltip\""));
        assert!(rendered.html_fragment.contains("verus"));
        assert!(rendered.html_fragment.contains("kani"));
    }

    #[test]
    fn web_reader_bundle_seek_api_and_wcag_gate() {
        let bundle = sample_bundle();
        let seek = seek_bundle_api(&bundle, 2_000);
        assert_eq!(seek.anchor_id.as_deref(), Some("tt-2"));
        let seek_json = render_seek_response_json(&seek);
        assert!(seek_json.contains("\"anchor_id\": \"tt-2\""));
        assert!(seek_bundle_api(&bundle, 9_999).anchor_id.is_none());

        assert!(is_valid_route_base(WEB_READER_ROUTE_BASE));
        assert!(!is_valid_route_base("/elysian/../etc"));
        assert!(!is_valid_route_base("//evil"));
        assert!(!is_valid_route_base("/elysian?admin=1"));
        assert!(!is_valid_route_base("/elysian#frag"));
        assert!(!is_valid_route_base("/elysian/%2e%2e/etc"));
        assert!(!is_valid_route_base("/elysian/%2Fetc"));
        assert!(!is_valid_route_base("/elysian/%5cetc"));

        // Non-compliant contrast must fail closed.
        let low_contrast = AccessibilityConfig {
            contrast_ratio_x100: 300,
            ..AccessibilityConfig::default()
        };
        assert_eq!(
            validate_a11y_config(&low_contrast),
            Err(WebReaderError::AccessibilityViolation)
        );
        assert_eq!(
            build_web_reader_bundle(WEB_READER_ROUTE_BASE, &bundle, &[], &low_contrast),
            Err(WebReaderError::AccessibilityViolation)
        );

        let web = build_web_reader_bundle(
            WEB_READER_ROUTE_BASE,
            &bundle,
            &[],
            &AccessibilityConfig::default(),
        )
        .unwrap();
        assert!(web.api_json.contains("elysian.book_web_reader_api.v1"));
        assert!(web.api_json.contains("/elysian/book/api/seek"));
        assert!(validate_rendered_html_a11y(&web.index_html).is_ok());
        assert!(!web.index_html.contains("<Safe>"));
    }

    #[test]
    fn session_ledger_tracks_metrics() {
        let ledger = WebReaderSessionLedger::new();
        ledger.record_seek();
        ledger.record_tooltip_open();
        ledger.set_active_chapter(3);
        assert_eq!(ledger.snapshot(), (1, 1, 3));
    }
}
