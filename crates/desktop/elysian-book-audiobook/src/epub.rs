//! Annotated EPUB 3, clean narration EPUB 3, and `tooltips.json` compilation.

use std::fmt::Write as _;

use crate::AudiobookError;
use crate::json::{escape_xml, push_json_str};
use crate::zip::ZipArchiveBuilder;

/// Canonical GitHub repository base URL for source/proof permalinks.
pub const DEFAULT_REPO_BLOB_BASE: &str = "https://github.com/tyler274/elysian-realm/blob/main";

/// Formal verification badge attached to a tooltip anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProofBadge {
    /// Verus SMT proof (`0 errors`).
    Verus,
    /// Kani / CBMC bounded model check (`0` `kani::assume`).
    Kani,
    /// Loom DPOR concurrency schedule verification.
    Loom,
    /// Miri Tree Borrows strict-provenance check.
    Miri,
    /// Lean 4 mechanized certificate check.
    Lean4,
}

impl ProofBadge {
    /// Canonical lowercase badge identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verus => "verus",
            Self::Kani => "kani",
            Self::Loom => "loom",
            Self::Miri => "miri",
            Self::Lean4 => "lean4",
        }
    }
}

/// One parsed citation entry from `docs/book/src/citation-index.md`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CitationRecord {
    /// Bibliography key (e.g. `lattuada2023verus`).
    pub key: String,
    /// Display reference text.
    pub reference: String,
    /// Verified DOI or explicit waiver basis.
    pub doi_or_waiver: String,
    /// `true` for DOI-backed peer-reviewed references, `false` for waivers.
    pub is_doi: bool,
}

/// One structured tooltip entry emitted into `tooltips.json` and EPUB asides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TooltipEntry {
    /// Unique DOM/JSON anchor ID (`tt-<n>`).
    pub id: String,
    /// Anchor category (`"citation"` or `"proof"`).
    pub kind: String,
    /// Citation key or formal-proof identifier.
    pub key: String,
    /// Chapter filename (e.g. `ch01-introduction.md`).
    pub chapter: String,
    /// Canonical source or bibliography permalink.
    pub permalink: String,
    /// Crate/symbol attribution (e.g. `docs/references/references.bib` or `crates/foo`).
    pub crate_symbol: String,
    /// Associated formal verification badges.
    pub badges: Vec<ProofBadge>,
    /// Human-readable tooltip body.
    pub text: String,
}

/// One narration unit preserving quote-splitting and isolation boundaries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NarrationSegmentKind {
    /// Spoken prose paragraph or sentence segment.
    Prose,
    /// Spoken dialogue segment with balanced quotes.
    Dialogue,
    /// Isolated visual figure / diagram moved out of the narration stream.
    Figure,
    /// Isolated GFM table moved out of the narration stream.
    Table,
    /// Isolated fenced code or proof listing moved out of the narration stream.
    CodeListing,
}

/// One extracted segment from a chapter markdown source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NarrationSegment {
    /// Segment identifier (`<chapter-stem>-seg-<n>`).
    pub id: String,
    /// Segment classification.
    pub kind: NarrationSegmentKind,
    /// Raw or stripped content.
    pub text: String,
    /// Whether this segment stays in the spoken narration stream.
    pub spoken: bool,
}

/// One book chapter loaded from `docs/book/src/*.md`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookChapter {
    /// Source filename (e.g. `ch01-introduction.md`).
    pub filename: String,
    /// Display title (first H1 or filename stem).
    pub title: String,
    /// Raw markdown contents.
    pub markdown: String,
}

/// Output of compiling a book into annotated EPUB 3 + `tooltips.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnotatedEpubOutput {
    /// Complete EPUB 3 stored ZIP archive bytes.
    pub epub_bytes: Vec<u8>,
    /// Extracted tooltip anchors.
    pub tooltips: Vec<TooltipEntry>,
    /// Deterministic JSON serialization of `tooltips`.
    pub tooltips_json: String,
}

/// Output of compiling a book into a clean narration EPUB 3.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NarrationEpubOutput {
    /// Complete narration EPUB 3 stored ZIP archive bytes.
    pub epub_bytes: Vec<u8>,
    /// Total spoken prose/dialogue segments retained in linear spine items.
    pub spoken_segments: usize,
    /// Total isolated figure/table/code items placed in companion `linear="no"` spine items.
    pub isolated_items: usize,
    /// Verified narration segments per chapter.
    pub segments: Vec<NarrationSegment>,
}

/// Parses `docs/book/src/citation-index.md` into structured [`CitationRecord`]s.
#[must_use]
pub fn parse_citation_index(md: &str) -> Vec<CitationRecord> {
    let mut records = Vec::new();
    let mut in_waivers = false;
    for line in md.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("## ") && trimmed.to_ascii_lowercase().contains("waiver") {
            in_waivers = true;
            continue;
        }
        if !trimmed.starts_with('|') || !trimmed.ends_with('|') {
            continue;
        }
        let inner = &trimmed[1..trimmed.len() - 1];
        let cols: Vec<&str> = inner.split('|').map(str::trim).collect();
        if cols.len() < 3 {
            continue;
        }
        let key = cols[0].trim_matches('`').trim();
        if key.is_empty() || key == "Key" || key.chars().all(|c| c == '-' || c == ':' || c == ' ') {
            continue;
        }
        let reference = cols[1].replace("{{cite:", "[").replace("}}", "]");
        let doi_or_waiver = cols[2].trim_matches('`').trim().to_owned();
        let is_doi = !in_waivers && doi_or_waiver.starts_with("10.");
        records.push(CitationRecord {
            key: key.to_owned(),
            reference,
            doi_or_waiver,
            is_doi,
        });
    }
    records
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return needle.is_empty();
    }
    let mut i = 0usize;
    let limit = haystack.len() - needle.len();
    while i <= limit {
        let mut matched = true;
        let mut j = 0usize;
        while j < needle.len() {
            if haystack[i + j] != needle[j] {
                matched = false;
                break;
            }
            j += 1;
        }
        if matched {
            return true;
        }
        i += 1;
    }
    false
}

/// Returns `true` iff a narration spine XHTML body contains no inline
/// `<figure>`, `<table>`, or `<pre>` elements.
#[must_use]
pub fn is_narration_item_clean(xhtml: &str) -> bool {
    let b = xhtml.as_bytes();
    !contains_bytes(b, b"<figure") && !contains_bytes(b, b"<table") && !contains_bytes(b, b"<pre")
}

/// Returns `true` iff straight double quotes and curly double quotes in `text`
/// are balanced (`"` count even, `\u{201C}` count equals `\u{201D}` count).
#[must_use]
pub fn has_balanced_quotes(text: &str) -> bool {
    let mut straight = 0usize;
    let mut open_curly = 0usize;
    let mut close_curly = 0usize;
    for ch in text.chars() {
        match ch {
            '"' => straight += 1,
            '\u{201C}' => open_curly += 1,
            '\u{201D}' => close_curly += 1,
            _ => {}
        }
    }
    straight.is_multiple_of(2) && open_curly == close_curly
}

/// Splits a prose paragraph along dialogue/quote boundaries while keeping
/// quoted utterances intact (`calibre-formats` dialogue-splitting invariant).
#[must_use]
pub fn split_dialogue_segments(paragraph: &str) -> Vec<(NarrationSegmentKind, String)> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut in_quote = false;
    let mut expected_close = '"';

    for ch in paragraph.chars() {
        if !in_quote && (ch == '"' || ch == '\u{201C}') {
            let trimmed = buf.trim();
            if !trimmed.is_empty() {
                out.push((NarrationSegmentKind::Prose, trimmed.to_owned()));
            }
            buf.clear();
            in_quote = true;
            expected_close = if ch == '\u{201C}' { '\u{201D}' } else { '"' };
            buf.push(ch);
        } else if in_quote && ch == expected_close {
            buf.push(ch);
            out.push((NarrationSegmentKind::Dialogue, buf.trim().to_owned()));
            buf.clear();
            in_quote = false;
        } else {
            buf.push(ch);
        }
    }

    let rem = buf.trim();
    if !rem.is_empty() {
        // Close an unterminated quote locally so narration never leaks quote
        // state across paragraph boundaries.
        if in_quote {
            let mut closed = rem.to_owned();
            closed.push(expected_close);
            out.push((NarrationSegmentKind::Dialogue, closed));
        } else {
            out.push((NarrationSegmentKind::Prose, rem.to_owned()));
        }
    }
    out
}

/// Detects formal-proof badges referenced inside a paragraph or heading.
#[must_use]
pub fn detect_proof_badges(text: &str) -> Vec<ProofBadge> {
    let lower = text.to_ascii_lowercase();
    let mut badges = Vec::new();
    if lower.contains("verus") {
        badges.push(ProofBadge::Verus);
    }
    if lower.contains("kani") || lower.contains("cbmc") {
        badges.push(ProofBadge::Kani);
    }
    if lower.contains("loom") {
        badges.push(ProofBadge::Loom);
    }
    if lower.contains("miri") || lower.contains("tree borrows") {
        badges.push(ProofBadge::Miri);
    }
    if lower.contains("lean 4") || lower.contains("lean4") {
        badges.push(ProofBadge::Lean4);
    }
    badges
}

/// Extracts all `{{cite:<key>}}` keys occurring in `text` in source order.
#[must_use]
pub fn extract_cite_keys(text: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("{{cite:") {
        let after = &rest[start + 7..];
        if let Some(end) = after.find("}}") {
            let key = after[..end].trim();
            if !key.is_empty() {
                keys.push(key.to_owned());
            }
            rest = &after[end + 2..];
        } else {
            break;
        }
    }
    keys
}

/// Splits a chapter markdown file into narration segments, isolating fenced
/// code blocks, GFM tables, and markdown images/figures.
#[must_use]
pub fn segment_chapter_markdown(chapter: &BookChapter) -> Vec<NarrationSegment> {
    let stem = chapter.filename.trim_end_matches(".md");
    let mut segments = Vec::new();
    let mut lines = chapter.markdown.lines().peekable();
    let mut seq = 0usize;

    let mut push_seg = |kind: NarrationSegmentKind, text: String, spoken: bool| {
        seq += 1;
        segments.push(NarrationSegment {
            id: format!("{stem}-seg-{seq}"),
            kind,
            text,
            spoken,
        });
    };

    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Fenced code / proof / diagram block.
        if trimmed.starts_with("```") {
            let lang = trimmed.trim_start_matches('`').trim().to_ascii_lowercase();
            let mut body = String::from(line);
            body.push('\n');
            for inner in lines.by_ref() {
                body.push_str(inner);
                body.push('\n');
                if inner.trim().starts_with("```") {
                    break;
                }
            }
            let is_figure = lang == "text"
                || lang == "mermaid"
                || body.contains("+---")
                || body.contains("-->");
            let kind = if is_figure {
                NarrationSegmentKind::Figure
            } else {
                NarrationSegmentKind::CodeListing
            };
            push_seg(kind, body, false);
            continue;
        }
        // GFM table block.
        if trimmed.starts_with('|') && trimmed.ends_with('|') {
            let mut tbl = String::from(line);
            tbl.push('\n');
            while let Some(&next) = lines.peek() {
                let nt = next.trim();
                if nt.starts_with('|') && nt.ends_with('|') {
                    tbl.push_str(next);
                    tbl.push('\n');
                    let _ = lines.next();
                } else {
                    break;
                }
            }
            push_seg(NarrationSegmentKind::Table, tbl, false);
            continue;
        }
        // Standalone markdown image or HTML figure tag.
        if (trimmed.starts_with("![") && trimmed.contains("](")) || trimmed.starts_with("<figure") {
            push_seg(NarrationSegmentKind::Figure, line.to_owned(), false);
            continue;
        }
        // Regular prose paragraph (accumulate until blank line or block boundary).
        let mut para = String::from(trimmed);
        while let Some(&next) = lines.peek() {
            let nt = next.trim();
            if nt.is_empty()
                || nt.starts_with("```")
                || (nt.starts_with('|') && nt.ends_with('|'))
                || nt.starts_with('#')
                || nt.starts_with("![")
                || nt.starts_with("<figure")
            {
                break;
            }
            para.push(' ');
            para.push_str(nt);
            let _ = lines.next();
        }
        let cleaned = strip_cite_markers(&para);
        for (kind, text) in split_dialogue_segments(&cleaned) {
            if !text.is_empty() {
                push_seg(kind, text, true);
            }
        }
    }

    segments
}

fn strip_cite_markers(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find("{{cite:") {
        out.push_str(&rest[..start]);
        if let Some(end) = rest[start..].find("}}") {
            rest = &rest[start + end + 2..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn build_container_xml() -> Vec<u8> {
    br#"<?xml version="1.0" encoding="UTF-8"?>
<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
  <rootfiles>
    <rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/>
  </rootfiles>
</container>
"#
    .to_vec()
}

fn build_css() -> Vec<u8> {
    b"body { font-family: serif; line-height: 1.5; margin: 1.2em; }\naside[epub\\:type=\"footnote\"] { font-size: 0.9em; color: #333; }\n"
        .to_vec()
}

fn build_opf(title: &str, items: &[(String, String, String)], spine: &[(String, bool)]) -> Vec<u8> {
    let mut xml = String::new();
    let _ = writeln!(xml, r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    let _ = writeln!(
        xml,
        r#"<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="pub-id">"#
    );
    let _ = writeln!(
        xml,
        r#"  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/">"#
    );
    let _ = writeln!(
        xml,
        r#"    <dc:identifier id="pub-id">urn:elysian-realm:book</dc:identifier>"#
    );
    let _ = writeln!(xml, "    <dc:title>{}</dc:title>", escape_xml(title));
    let _ = writeln!(xml, r#"    <dc:language>en</dc:language>"#);
    let _ = writeln!(xml, r#"  </metadata>"#);
    let _ = writeln!(xml, r#"  <manifest>"#);
    let _ = writeln!(
        xml,
        r#"    <item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/>"#
    );
    let _ = writeln!(
        xml,
        r#"    <item id="css" href="styles.css" media-type="text/css"/>"#
    );
    for (id, href, media) in items {
        let _ = writeln!(
            xml,
            r#"    <item id="{}" href="{}" media-type="{}"/>"#,
            escape_xml(id),
            escape_xml(href),
            escape_xml(media)
        );
    }
    let _ = writeln!(xml, r#"  </manifest>"#);
    let _ = writeln!(xml, r#"  <spine>"#);
    for (idref, linear) in spine {
        if *linear {
            let _ = writeln!(xml, r#"    <itemref idref="{}"/>"#, escape_xml(idref));
        } else {
            let _ = writeln!(
                xml,
                r#"    <itemref idref="{}" linear="no"/>"#,
                escape_xml(idref)
            );
        }
    }
    let _ = writeln!(xml, r#"  </spine>"#);
    let _ = writeln!(xml, r#"</package>"#);
    xml.into_bytes()
}

fn build_nav(title: &str, nav_links: &[(String, String)]) -> Vec<u8> {
    let mut xml = String::new();
    let _ = writeln!(xml, r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    let _ = writeln!(
        xml,
        r#"<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops">"#
    );
    let _ = writeln!(xml, "  <head><title>{}</title></head>", escape_xml(title));
    let _ = writeln!(xml, r#"  <body><nav epub:type="toc" id="toc"><ol>"#);
    for (href, label) in nav_links {
        let _ = writeln!(
            xml,
            r#"    <li><a href="{}">{}</a></li>"#,
            escape_xml(href),
            escape_xml(label)
        );
    }
    let _ = writeln!(xml, r#"  </ol></nav></body></html>"#);
    xml.into_bytes()
}

/// Renders structured tooltip anchors as deterministic `tooltips.json`.
#[must_use]
pub fn render_tooltips_json(tooltips: &[TooltipEntry]) -> String {
    let mut out = String::from("{\n  \"schema\": \"elysian.tooltips.v1\",\n  \"tooltips\": [");
    for (idx, tt) in tooltips.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("\n    {\"id\": ");
        push_json_str(&mut out, &tt.id);
        out.push_str(", \"kind\": ");
        push_json_str(&mut out, &tt.kind);
        out.push_str(", \"key\": ");
        push_json_str(&mut out, &tt.key);
        out.push_str(", \"chapter\": ");
        push_json_str(&mut out, &tt.chapter);
        out.push_str(", \"permalink\": ");
        push_json_str(&mut out, &tt.permalink);
        out.push_str(", \"crate_symbol\": ");
        push_json_str(&mut out, &tt.crate_symbol);
        out.push_str(", \"badges\": [");
        for (bi, badge) in tt.badges.iter().enumerate() {
            if bi > 0 {
                out.push_str(", ");
            }
            push_json_str(&mut out, badge.as_str());
        }
        out.push_str("], \"text\": ");
        push_json_str(&mut out, &tt.text);
        out.push('}');
    }
    if !tooltips.is_empty() {
        out.push('\n');
        out.push_str("  ");
    }
    out.push_str("]\n}\n");
    out
}

/// Compiles chapters and parsed citation records into an annotated EPUB 3
/// archive with popup footnote tooltips plus `tooltips.json`.
pub fn compile_annotated_epub(
    title: &str,
    chapters: &[BookChapter],
    citations: &[CitationRecord],
    repo_blob_base: &str,
) -> Result<AnnotatedEpubOutput, AudiobookError> {
    let mut zip = ZipArchiveBuilder::new();
    zip.add_stored("mimetype", b"application/epub+zip".to_vec())?;
    zip.add_stored("META-INF/container.xml", build_container_xml())?;
    zip.add_stored("OEBPS/styles.css", build_css())?;

    let mut manifest = Vec::new();
    let mut spine = Vec::new();
    let mut nav_links = Vec::new();
    let mut tooltips = Vec::new();
    let mut tt_seq = 0usize;

    for (ci, chapter) in chapters.iter().enumerate() {
        let item_id = format!("ch-{ci}");
        let href = format!("ch-{ci}.xhtml");
        let mut xhtml = String::new();
        let _ = writeln!(xhtml, r#"<?xml version="1.0" encoding="UTF-8"?>"#);
        let _ = writeln!(
            xhtml,
            r#"<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops">"#
        );
        let _ = writeln!(
            xhtml,
            r#"  <head><title>{}</title><link rel="stylesheet" href="styles.css"/></head>"#,
            escape_xml(&chapter.title)
        );
        let _ = writeln!(xhtml, "  <body>");
        let _ = writeln!(xhtml, "    <h1>{}</h1>", escape_xml(&chapter.title));

        let mut chapter_asides = Vec::new();
        for key in extract_cite_keys(&chapter.markdown) {
            tt_seq += 1;
            let id = format!("tt-{tt_seq}");
            let (permalink, crate_symbol, text) =
                if let Some(rec) = citations.iter().find(|c| c.key == key) {
                    let link = if rec.is_doi {
                        format!("https://doi.org/{}", rec.doi_or_waiver)
                    } else {
                        format!("{repo_blob_base}/docs/book/src/citation-index.md")
                    };
                    (
                        link,
                        "docs/references/references.bib".to_owned(),
                        format!("{} ({})", rec.reference, rec.doi_or_waiver),
                    )
                } else {
                    (
                        format!("{repo_blob_base}/docs/book/src/{}", chapter.filename),
                        "unresolved".to_owned(),
                        format!("Citation key '{key}'"),
                    )
                };
            let entry = TooltipEntry {
                id: id.clone(),
                kind: "citation".to_owned(),
                key: key.clone(),
                chapter: chapter.filename.clone(),
                permalink,
                crate_symbol,
                badges: Vec::new(),
                text,
            };
            let _ = writeln!(
                xhtml,
                "    <p><a epub:type=\"noteref\" href=\"#{id}\">[{key}]</a></p>",
                id = escape_xml(&id),
                key = escape_xml(&key)
            );
            chapter_asides.push(entry.clone());
            tooltips.push(entry);
        }

        // Formal proof anchor when chapter references any verification tool.
        let badges = detect_proof_badges(&chapter.markdown);
        if !badges.is_empty() {
            tt_seq += 1;
            let id = format!("tt-{tt_seq}");
            let badge_list: Vec<&str> = badges.iter().map(|b| b.as_str()).collect();
            let entry = TooltipEntry {
                id,
                kind: "proof".to_owned(),
                key: chapter.filename.trim_end_matches(".md").to_owned(),
                chapter: chapter.filename.clone(),
                permalink: format!("{repo_blob_base}/docs/book/src/{}", chapter.filename),
                crate_symbol: format!("docs/book/src/{}", chapter.filename),
                badges,
                text: format!("Formal verification badges: {}", badge_list.join(", ")),
            };
            chapter_asides.push(entry.clone());
            tooltips.push(entry);
        }

        for line in chapter.markdown.lines() {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') {
                let _ = writeln!(xhtml, "    <p>{}</p>", escape_xml(t));
            }
        }

        for aside in chapter_asides {
            let _ = writeln!(
                xhtml,
                r#"    <aside id="{}" epub:type="footnote"><p>{} <a href="{}">source</a></p></aside>"#,
                escape_xml(&aside.id),
                escape_xml(&aside.text),
                escape_xml(&aside.permalink)
            );
        }
        let _ = writeln!(xhtml, "  </body></html>");

        zip.add_stored(format!("OEBPS/{href}"), xhtml.into_bytes())?;
        manifest.push((
            item_id.clone(),
            href.clone(),
            "application/xhtml+xml".to_owned(),
        ));
        spine.push((item_id, true));
        nav_links.push((href, chapter.title.clone()));
    }

    let tooltips_json = render_tooltips_json(&tooltips);
    zip.add_stored("OEBPS/tooltips.json", tooltips_json.as_bytes().to_vec())?;
    manifest.push((
        "tooltips-json".to_owned(),
        "tooltips.json".to_owned(),
        "application/json".to_owned(),
    ));
    zip.add_stored("OEBPS/nav.xhtml", build_nav(title, &nav_links))?;
    zip.add_stored("OEBPS/content.opf", build_opf(title, &manifest, &spine))?;

    Ok(AnnotatedEpubOutput {
        epub_bytes: zip.finish()?,
        tooltips,
        tooltips_json,
    })
}

/// Compiles chapters into a clean narration EPUB 3 where `<figure>`, `<table>`,
/// and raw code/proof listings are isolated into standalone `linear="no"` spine
/// items and spoken prose/dialogue segments preserve balanced quotes.
pub fn compile_narration_epub(
    title: &str,
    chapters: &[BookChapter],
) -> Result<NarrationEpubOutput, AudiobookError> {
    let mut zip = ZipArchiveBuilder::new();
    zip.add_stored("mimetype", b"application/epub+zip".to_vec())?;
    zip.add_stored("META-INF/container.xml", build_container_xml())?;
    zip.add_stored("OEBPS/styles.css", build_css())?;

    let mut manifest = Vec::new();
    let mut spine = Vec::new();
    let mut nav_links = Vec::new();
    let mut all_segments = Vec::new();
    let mut spoken_count = 0usize;
    let mut isolated_count = 0usize;

    for (ci, chapter) in chapters.iter().enumerate() {
        let segs = segment_chapter_markdown(chapter);
        let item_id = format!("narr-{ci}");
        let href = format!("narr-{ci}.xhtml");
        let mut xhtml = String::new();
        let _ = writeln!(xhtml, r#"<?xml version="1.0" encoding="UTF-8"?>"#);
        let _ = writeln!(xhtml, r#"<html xmlns="http://www.w3.org/1999/xhtml">"#);
        let _ = writeln!(
            xhtml,
            r#"  <head><title>{}</title><link rel="stylesheet" href="styles.css"/></head>"#,
            escape_xml(&chapter.title)
        );
        let _ = writeln!(xhtml, "  <body>");
        let _ = writeln!(xhtml, "    <h1>{}</h1>", escape_xml(&chapter.title));

        for seg in &segs {
            if seg.spoken {
                spoken_count += 1;
                let class = match seg.kind {
                    NarrationSegmentKind::Dialogue => "dialogue",
                    _ => "prose",
                };
                let _ = writeln!(
                    xhtml,
                    r#"    <p id="{}" class="{class}">{}</p>"#,
                    escape_xml(&seg.id),
                    escape_xml(&seg.text)
                );
            } else {
                isolated_count += 1;
                let iso_id = format!("iso-{isolated_count}");
                let iso_href = format!("iso-{isolated_count}.xhtml");
                let iso_html = match seg.kind {
                    NarrationSegmentKind::Figure => format!(
                        r#"<?xml version="1.0" encoding="UTF-8"?><html xmlns="http://www.w3.org/1999/xhtml"><head><title>Figure {isolated_count}</title></head><body><figure><pre>{}</pre></figure></body></html>"#,
                        escape_xml(&seg.text)
                    ),
                    NarrationSegmentKind::Table => format!(
                        r#"<?xml version="1.0" encoding="UTF-8"?><html xmlns="http://www.w3.org/1999/xhtml"><head><title>Table {isolated_count}</title></head><body><table><tbody><tr><td>{}</td></tr></tbody></table></body></html>"#,
                        escape_xml(&seg.text)
                    ),
                    _ => format!(
                        r#"<?xml version="1.0" encoding="UTF-8"?><html xmlns="http://www.w3.org/1999/xhtml"><head><title>Listing {isolated_count}</title></head><body><pre><code>{}</code></pre></body></html>"#,
                        escape_xml(&seg.text)
                    ),
                };
                zip.add_stored(format!("OEBPS/{iso_href}"), iso_html.into_bytes())?;
                manifest.push((iso_id.clone(), iso_href, "application/xhtml+xml".to_owned()));
                spine.push((iso_id, false));
            }
        }
        let _ = writeln!(xhtml, "  </body></html>");

        if !is_narration_item_clean(&xhtml) {
            return Err(AudiobookError::InvalidFormat(
                "narration spine item contains inline figure, table, or code block".to_owned(),
            ));
        }

        zip.add_stored(format!("OEBPS/{href}"), xhtml.into_bytes())?;
        manifest.push((
            item_id.clone(),
            href.clone(),
            "application/xhtml+xml".to_owned(),
        ));
        spine.push((item_id, true));
        nav_links.push((href, chapter.title.clone()));
        all_segments.extend(segs);
    }

    zip.add_stored("OEBPS/nav.xhtml", build_nav(title, &nav_links))?;
    zip.add_stored("OEBPS/content.opf", build_opf(title, &manifest, &spine))?;

    Ok(NarrationEpubOutput {
        epub_bytes: zip.finish()?,
        spoken_segments: spoken_count,
        isolated_items: isolated_count,
        segments: all_segments,
    })
}
