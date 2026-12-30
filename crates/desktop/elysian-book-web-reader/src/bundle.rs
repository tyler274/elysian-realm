//! Interactive Whispersync + proof-tooltip reader bundle and JSON/HTML API
//! contract for `calibre-web` and `DabneyMoeWebsite` (`/elysian/book`).

use std::fmt::Write as _;

use elysian_book_audiobook::epub::TooltipEntry;
use elysian_book_audiobook::json::push_json_str;
use elysian_book_render::align::ReadAlongBundle;
use elysian_book_render::manifest::to_hex_lower;

use crate::WebReaderError;
use crate::a11y::{AccessibilityConfig, validate_a11y_config, validate_rendered_html_a11y};
use crate::escape::{
    escape_html_strict, has_legacy_verus_slash_zero_str, is_safe_proof_uri, sanitize_href,
};

/// Canonical URL route prefix shared by `calibre-web` and `DabneyMoeWebsite`.
pub const WEB_READER_ROUTE_BASE: &str = "/elysian/book";

/// Validates that a reader route prefix starts with a single `'/'`, contains
/// no traversal (`..`, `%2e`, `%2f`, `%5c`), and carries no query/fragment,
/// control, quote, or whitespace characters.
#[must_use]
pub fn is_valid_route_base(route: &str) -> bool {
    let b = route.as_bytes();
    if b.is_empty() || b[0] != b'/' || (b.len() >= 2 && b[1] == b'/') {
        return false;
    }
    let mut i = 0usize;
    while i < b.len() {
        let ch = b[i];
        if ch <= 0x20
            || ch == 0x7F
            || matches!(ch, b'"' | b'\'' | b'<' | b'>' | b'\\' | b'`' | b'?' | b'#')
        {
            return false;
        }
        if i + 1 < b.len() && ch == b'.' && b[i + 1] == b'.' {
            return false;
        }
        if ch == b'%' && i + 2 < b.len() {
            let hi = b[i + 1].to_ascii_lowercase();
            let lo = b[i + 2].to_ascii_lowercase();
            if matches!((hi, lo), (b'2', b'e') | (b'2', b'f') | (b'5', b'c')) {
                return false;
            }
        }
        i += 1;
    }
    true
}

/// JSON API contract descriptor advertised to web frontends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebReaderApiContract {
    /// Mounted base path (default `/elysian/book`).
    pub route_base: String,
    /// Chapters listing endpoint.
    pub chapters_endpoint: String,
    /// `O(log n)` Whispersync seek endpoint.
    pub seek_endpoint: String,
    /// Verified proof-citation tooltip endpoint.
    pub tooltips_endpoint: String,
    /// SHA-256 hex digest of the sealed [`ReadAlongBundle`].
    pub bundle_sha256_hex: String,
}

/// Structured result of an `O(log n)` Whispersync seek lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeekResponse {
    /// Requested playback timestamp in milliseconds.
    pub query_ms: u64,
    /// Matched tooltip anchor ID, if playback sits inside an aligned span.
    pub anchor_id: Option<String>,
    /// Start of matched span in milliseconds.
    pub start_ms: Option<u64>,
    /// End of matched span in milliseconds.
    pub end_ms: Option<u64>,
}

/// Strictly escaped HTML representation of one proof/citation tooltip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedTooltip {
    /// Escaped tooltip identifier.
    pub id: String,
    /// Sanitized link target (`"#"` if unsafe URL was rejected).
    pub safe_href: String,
    /// Self-contained XSS-safe `<aside role="tooltip">` fragment.
    pub html_fragment: String,
}

/// Complete generated interactive reader bundle for web deployment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebReaderBundle {
    /// API endpoint contract.
    pub api: WebReaderApiContract,
    /// Deterministic JSON representation of `api`.
    pub api_json: String,
    /// Escaped proof/citation tooltip fragments.
    pub tooltips: Vec<RenderedTooltip>,
    /// Self-contained WCAG-validated HTML5 reader page.
    pub index_html: String,
}

/// Executes an `O(log n)` Whispersync seek against a sealed [`ReadAlongBundle`].
#[must_use]
pub fn seek_bundle_api(bundle: &ReadAlongBundle, query_ms: u64) -> SeekResponse {
    match bundle.seek_anchor_ms(query_ms) {
        Some(a) => SeekResponse {
            query_ms,
            anchor_id: Some(a.anchor_id.clone()),
            start_ms: Some(a.start_ms),
            end_ms: Some(a.end_ms),
        },
        None => SeekResponse {
            query_ms,
            anchor_id: None,
            start_ms: None,
            end_ms: None,
        },
    }
}

/// Renders one [`TooltipEntry`] into a strictly escaped, WCAG-accessible
/// `<aside role="tooltip">` HTML fragment.
#[must_use]
pub fn render_tooltip_html(tt: &TooltipEntry) -> RenderedTooltip {
    let id = escape_html_strict(&tt.id);
    let key = escape_html_strict(&tt.key);
    let text = escape_html_strict(&tt.text);
    let crate_sym = escape_html_strict(&tt.crate_symbol);
    let safe_href = sanitize_href(&tt.permalink);

    let mut badges_html = String::new();
    for b in &tt.badges {
        let _ = write!(
            badges_html,
            r#"<span class="badge">{}</span> "#,
            escape_html_strict(b.as_str())
        );
    }

    let html_fragment = format!(
        r#"<aside id="{id}" role="tooltip" tabindex="0" aria-label="Tooltip {key}"><p class="badges">{badges_html}</p><p>{text}</p><p class="source">{crate_sym} <a href="{safe_href}">source</a></p></aside>"#
    );

    RenderedTooltip {
        id,
        safe_href,
        html_fragment,
    }
}

/// Renders [`WebReaderApiContract`] as deterministic JSON.
#[must_use]
pub fn render_api_contract_json(api: &WebReaderApiContract) -> String {
    let mut out =
        String::from("{\n  \"schema\": \"elysian.book_web_reader_api.v1\",\n  \"route_base\": ");
    push_json_str(&mut out, &api.route_base);
    out.push_str(",\n  \"chapters_endpoint\": ");
    push_json_str(&mut out, &api.chapters_endpoint);
    out.push_str(",\n  \"seek_endpoint\": ");
    push_json_str(&mut out, &api.seek_endpoint);
    out.push_str(",\n  \"tooltips_endpoint\": ");
    push_json_str(&mut out, &api.tooltips_endpoint);
    out.push_str(",\n  \"bundle_sha256\": ");
    push_json_str(&mut out, &api.bundle_sha256_hex);
    out.push_str("\n}\n");
    out
}

/// Renders [`SeekResponse`] as deterministic JSON.
#[must_use]
pub fn render_seek_response_json(resp: &SeekResponse) -> String {
    let mut out = String::from("{\"query_ms\": ");
    out.push_str(&resp.query_ms.to_string());
    out.push_str(", \"anchor_id\": ");
    match &resp.anchor_id {
        Some(id) => push_json_str(&mut out, id),
        None => out.push_str("null"),
    }
    out.push_str(", \"start_ms\": ");
    match resp.start_ms {
        Some(v) => out.push_str(&v.to_string()),
        None => out.push_str("null"),
    }
    out.push_str(", \"end_ms\": ");
    match resp.end_ms {
        Some(v) => out.push_str(&v.to_string()),
        None => out.push_str("null"),
    }
    out.push('}');
    out
}

/// Validates a proof-citation tooltip anchor URI (`verus://`, `kani://`,
/// `loom://`, `lean://`).
pub fn validate_tooltip_proof_uri(uri: &str) -> Result<(), WebReaderError> {
    if is_safe_proof_uri(uri) {
        Ok(())
    } else {
        Err(WebReaderError::InvalidProofUri)
    }
}

/// Rejects legacy Verus slash-zero notation in tooltip text in favor of
/// `N verified (0 errors)`.
pub fn validate_tooltip_verus_text(text: &str) -> Result<(), WebReaderError> {
    if has_legacy_verus_slash_zero_str(text) {
        Err(WebReaderError::LegacyVerusNotation)
    } else {
        Ok(())
    }
}

/// Validates that Whispersync narration segments `(start_ms, end_ms)` are
/// non-empty, strictly positive in duration, and monotonically non-overlapping.
pub fn validate_narration_timing_monotonic(segments: &[(u64, u64)]) -> Result<(), WebReaderError> {
    if segments.is_empty() {
        return Err(WebReaderError::InvalidNarrationTiming);
    }
    let mut prev_end: Option<u64> = None;
    for &(start_ms, end_ms) in segments {
        if start_ms >= end_ms {
            return Err(WebReaderError::InvalidNarrationTiming);
        }
        if let Some(pe) = prev_end
            && start_ms < pe
        {
            return Err(WebReaderError::InvalidNarrationTiming);
        }
        prev_end = Some(end_ms);
    }
    Ok(())
}

/// Builds the complete interactive Whispersync + proof-tooltip web reader
/// bundle for `calibre-web` and `DabneyMoeWebsite`.
pub fn build_web_reader_bundle(
    route_base: &str,
    bundle: &ReadAlongBundle,
    tooltips: &[TooltipEntry],
    a11y: &AccessibilityConfig,
) -> Result<WebReaderBundle, WebReaderError> {
    if !is_valid_route_base(route_base) {
        return Err(WebReaderError::InvalidRouteBase);
    }
    validate_a11y_config(a11y)?;

    let trimmed = route_base.trim_end_matches('/');
    let api = WebReaderApiContract {
        route_base: route_base.to_owned(),
        chapters_endpoint: format!("{trimmed}/api/chapters"),
        seek_endpoint: format!("{trimmed}/api/seek"),
        tooltips_endpoint: format!("{trimmed}/api/tooltips"),
        bundle_sha256_hex: to_hex_lower(&bundle.manifest_sha256),
    };
    let api_json = render_api_contract_json(&api);

    let rendered_tooltips: Vec<RenderedTooltip> =
        tooltips.iter().map(render_tooltip_html).collect();
    let title_esc = escape_html_strict(&bundle.title);

    let mut chapters_html = String::new();
    for ch in &bundle.chapters {
        let _ = writeln!(
            chapters_html,
            r#"      <li><button type="button" data-start-ms="{}" data-end-ms="{}">{}</button></li>"#,
            ch.start_ms,
            ch.end_ms,
            escape_html_strict(&ch.title)
        );
    }

    let mut anchors_html = String::new();
    for a in &bundle.anchors {
        let id_esc = escape_html_strict(&a.anchor_id);
        let _ = writeln!(
            anchors_html,
            r#"      <span class="anchor" tabindex="0" data-anchor-id="{id_esc}" data-start-ms="{}" data-end-ms="{}" aria-describedby="{id_esc}">{id_esc}</span>"#,
            a.start_ms, a.end_ms
        );
    }

    let mut tooltips_html = String::new();
    for tt in &rendered_tooltips {
        let _ = writeln!(tooltips_html, "      {}", tt.html_fragment);
    }

    let index_html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <title>{title_esc}</title>
  <style>
    :focus-visible {{ outline: 2px solid #0b57d0; outline-offset: 2px; }}
    @media (prefers-reduced-motion: reduce) {{ * {{ animation: none !important; transition: none !important; }} }}
  </style>
</head>
<body>
  <main role="main" aria-label="Elysian Realm Interactive Book Reader" data-seek-endpoint="{seek_ep}" data-bundle-sha256="{sha}">
    <h1>{title_esc}</h1>
    <p aria-live="polite" id="whispersync-status">Ready (keys: Space play/pause, ArrowLeft/ArrowRight seek, Escape close tooltip).</p>
    <nav aria-label="Chapters">
      <ol>
{chapters_html}      </ol>
    </nav>
    <section aria-label="Aligned Text Anchors">
{anchors_html}    </section>
    <section aria-label="Proof and Citation Tooltips">
{tooltips_html}    </section>
  </main>
</body>
</html>
"#,
        seek_ep = escape_html_strict(&api.seek_endpoint),
        sha = escape_html_strict(&api.bundle_sha256_hex),
    );

    validate_rendered_html_a11y(&index_html)?;

    Ok(WebReaderBundle {
        api,
        api_json,
        tooltips: rendered_tooltips,
        index_html,
    })
}
