//! Clean-room REST/GraphQL protocol adapters for GitHub, GitLab,
//! Gitea/Codeberg, and AtomCode/GitCode (`DAB-1017`, `DAB-1012`).
//!
//! Every outbound request attaches an echo-prevention header and hop marker.
//! Every inbound payload is parsed into [`UntrustedText`] with
//! [`elysian_forge_schema::untrusted::TextOrigin::ExternalImported`] or
//! [`elysian_forge_schema::untrusted::TextOrigin::BotGenerated`] origin.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use elysian_forge_schema::entities::{
    CheckRun, CiStatus, Comment, ContentHash, EntityId, GitRef, Label, Milestone, PrState,
    PullRequest, Release, Review, ReviewVerdict, WorkItem, WorkItemStatus,
};
use elysian_forge_schema::reconcile::{EventEnvelope, MAX_MIRROR_HOPS, MirrorOrigin};
use elysian_forge_schema::untrusted::UntrustedText;

use crate::transport::{HttpMethod, HttpRequest};

/// HTTP header marking requests emitted by this canonical mirror daemon.
pub const ECHO_HEADER: &str = "x-elysian-mirror-origin";
/// Value set on [`ECHO_HEADER`] for canonical outward updates.
pub const ECHO_HEADER_VALUE: &str = "canonical";
/// HTML comment marker prefix appended to mirrored markdown bodies.
pub const ECHO_BODY_PREFIX: &str = "<!-- elysian-mirror-hop:";

/// Supported external forge families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MirrorProvider {
    /// GitHub REST v3 (plus GraphQL query helper).
    GitHub,
    /// GitLab REST v4.
    GitLab,
    /// Gitea or Codeberg REST v1.
    GiteaCodeberg,
    /// AtomCode or GitCode REST v5.
    AtomCodeGitCode,
}

impl MirrorProvider {
    /// Stable lowercase provider key used in watermarks and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::GitLab => "gitlab",
            Self::GiteaCodeberg => "gitea-codeberg",
            Self::AtomCodeGitCode => "atomcode-gitcode",
        }
    }
}

/// Canonical resource payload supported for outward mirroring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MirrorResource<'a> {
    /// Branch or tag ref update.
    GitRef(&'a GitRef),
    /// Issue / work item.
    WorkItem(&'a WorkItem),
    /// Pull request / merge request.
    PullRequest(&'a PullRequest),
    /// Discussion comment.
    Comment(&'a Comment),
    /// Code review / approval.
    Review(&'a Review),
    /// Milestone.
    Milestone(&'a Milestone),
    /// Repository label.
    Label(&'a Label),
    /// CI check run / commit status.
    CheckRun {
        /// Check run metadata.
        check: &'a CheckRun,
        /// Commit SHA associated with this check status.
        commit_oid: &'a str,
    },
    /// Tag-backed release.
    Release(&'a Release),
}

/// Inbound envelope parsed strictly as untrusted display data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundRecord {
    /// Provider that emitted the inbound payload.
    pub provider: MirrorProvider,
    /// Anti-loop reconciliation envelope.
    pub envelope: EventEnvelope,
    /// Untrusted remote title (never canonical-owner).
    pub title: UntrustedText,
    /// Untrusted remote body (never canonical-owner).
    pub body: UntrustedText,
    /// Optional HTTP `ETag` returned by the provider.
    pub etag: Option<String>,
}

/// Error returned when parsing a malformed inbound provider payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdapterError {
    /// Missing required identifier or epoch field.
    MissingField(&'static str),
    /// Numeric field failed to parse cleanly.
    InvalidNumber(&'static str),
}

/// Stateless clean-room protocol adapter bound to one remote forge endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeAdapter {
    /// Remote provider family.
    pub provider: MirrorProvider,
    /// Base HTTPS API URL without trailing slash.
    pub api_base_url: String,
    /// Repository owner namespace.
    pub owner: String,
    /// Repository slug.
    pub repo: String,
}

impl ForgeAdapter {
    /// Creates a new adapter targeting `api_base_url` for `owner/repo`.
    #[must_use]
    pub fn new(
        provider: MirrorProvider,
        api_base_url: impl Into<String>,
        owner: impl Into<String>,
        repo: impl Into<String>,
    ) -> Self {
        let base = api_base_url.into().trim_end_matches('/').to_owned();
        Self {
            provider,
            api_base_url: base,
            owner: owner.into(),
            repo: repo.into(),
        }
    }

    fn write_repo_url(&self, suffix: &str) -> String {
        let mut url = String::with_capacity(
            self.api_base_url.len() + self.owner.len() + self.repo.len() + suffix.len() + 24,
        );
        url.push_str(&self.api_base_url);
        match self.provider {
            MirrorProvider::GitHub => {
                url.push_str("/repos/");
                url.push_str(&self.owner);
                url.push('/');
                url.push_str(&self.repo);
            }
            MirrorProvider::GitLab => {
                url.push_str("/api/v4/projects/");
                url.push_str(&self.owner);
                url.push_str("%2F");
                url.push_str(&self.repo);
            }
            MirrorProvider::GiteaCodeberg => {
                url.push_str("/api/v1/repos/");
                url.push_str(&self.owner);
                url.push('/');
                url.push_str(&self.repo);
            }
            MirrorProvider::AtomCodeGitCode => {
                url.push_str("/api/v5/repos/");
                url.push_str(&self.owner);
                url.push('/');
                url.push_str(&self.repo);
            }
        }
        url.push_str(suffix);
        url
    }

    fn base_headers(hop_count: u8, etag: Option<&str>) -> BTreeMap<String, String> {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        headers.insert("accept".to_owned(), "application/json".to_owned());
        headers.insert(ECHO_HEADER.to_owned(), ECHO_HEADER_VALUE.to_owned());
        headers.insert("x-elysian-mirror-hop".to_owned(), hop_count.to_string());
        if let Some(tag) = etag {
            headers.insert("if-none-match".to_owned(), tag.to_owned());
        }
        headers
    }

    /// Builds a clean-room GraphQL read request for providers supporting GraphQL.
    #[must_use]
    pub fn build_graphql_poll_request(&self, number: u64, etag: Option<&str>) -> HttpRequest {
        let url = match self.provider {
            MirrorProvider::GitHub => format!("{}/graphql", self.api_base_url),
            MirrorProvider::GitLab => format!("{}/api/graphql", self.api_base_url),
            MirrorProvider::GiteaCodeberg => format!("{}/api/v1/graphql", self.api_base_url),
            MirrorProvider::AtomCodeGitCode => format!("{}/api/v5/graphql", self.api_base_url),
        };
        let mut query = String::with_capacity(self.owner.len() + self.repo.len() + 80);
        query.push_str("query { repository(owner:\"");
        json_escape_into(&mut query, &self.owner);
        query.push_str("\", name:\"");
        json_escape_into(&mut query, &self.repo);
        let _ = write!(
            query,
            "\") {{ pullRequest(number:{number}) {{ title state updatedAt }} }} }}"
        );
        let mut body = String::with_capacity(query.len() + 16);
        body.push_str(r#"{"query":""#);
        json_escape_into(&mut body, &query);
        body.push_str(r#""}"#);
        HttpRequest {
            method: HttpMethod::Post,
            url,
            headers: Self::base_headers(0, etag),
            body,
        }
    }

    /// Maps one canonical [`MirrorResource`] to a provider-specific outward HTTP request
    /// using single-buffer JSON escaping (avoiding intermediate allocations).
    #[must_use]
    pub fn build_outward_request(
        &self,
        resource: &MirrorResource<'_>,
        hop_count: u8,
        etag: Option<&str>,
    ) -> HttpRequest {
        let headers = Self::base_headers(hop_count, etag);
        let (url, body) = match resource {
            MirrorResource::GitRef(r) => {
                let suffix = match self.provider {
                    MirrorProvider::GitLab => "/repository/branches",
                    _ => "/git/refs",
                };
                let mut body = String::with_capacity(r.full_name.len() + r.target_oid.len() + 48);
                body.push_str(r#"{"ref":""#);
                json_escape_into(&mut body, &r.full_name);
                body.push_str(r#"","sha":""#);
                json_escape_into(&mut body, &r.target_oid);
                let _ = write!(body, r#"","protected":{}}}"#, r.protected);
                (self.write_repo_url(suffix), body)
            }
            MirrorResource::WorkItem(w) => {
                let state = match w.status {
                    WorkItemStatus::Done | WorkItemStatus::Cancelled => "closed",
                    _ => "open",
                };
                let mut body =
                    String::with_capacity(w.key.len() + w.title.len() + w.body.len() + 96);
                body.push_str(r#"{"key":""#);
                json_escape_into(&mut body, &w.key);
                body.push_str(r#"","title":""#);
                json_escape_into(&mut body, w.title.display_only());
                body.push_str(r#"","body":""#);
                json_escape_marked_body_into(&mut body, w.body.display_only(), hop_count);
                body.push_str(r#"","state":""#);
                body.push_str(state);
                body.push_str(r#""}"#);
                (self.write_repo_url("/issues"), body)
            }
            MirrorResource::PullRequest(pr) => {
                let suffix = match self.provider {
                    MirrorProvider::GitLab => "/merge_requests",
                    _ => "/pulls",
                };
                let state = match pr.state {
                    PrState::Open | PrState::Draft => "open",
                    PrState::Merged => "merged",
                    PrState::Closed => "closed",
                };
                let mut body = String::with_capacity(
                    pr.title.len() + pr.body.len() + pr.head_ref.len() + pr.base_ref.len() + 128,
                );
                let _ = write!(body, r#"{{"number":{},"title":""#, pr.number);
                json_escape_into(&mut body, pr.title.display_only());
                body.push_str(r#"","body":""#);
                json_escape_marked_body_into(&mut body, pr.body.display_only(), hop_count);
                body.push_str(r#"","head":""#);
                json_escape_into(&mut body, &pr.head_ref);
                body.push_str(r#"","base":""#);
                json_escape_into(&mut body, &pr.base_ref);
                let _ = write!(
                    body,
                    r#"","state":"{state}","draft":{}}}"#,
                    pr.state == PrState::Draft
                );
                (self.write_repo_url(suffix), body)
            }
            MirrorResource::Comment(c) => {
                let suffix = match self.provider {
                    MirrorProvider::GitLab => "/notes",
                    _ => "/issues/comments",
                };
                let mut body = String::with_capacity(c.author.len() + c.body.len() + 64);
                body.push_str(r#"{"author":""#);
                json_escape_into(&mut body, &c.author);
                body.push_str(r#"","body":""#);
                json_escape_marked_body_into(&mut body, c.body.display_only(), hop_count);
                body.push_str(r#""}"#);
                (self.write_repo_url(suffix), body)
            }
            MirrorResource::Review(rev) => {
                let suffix = match self.provider {
                    MirrorProvider::GitLab => "/merge_requests/approvals",
                    MirrorProvider::AtomCodeGitCode => "/pulls/comments",
                    _ => "/pulls/reviews",
                };
                let verdict = match rev.verdict {
                    ReviewVerdict::Approved => "APPROVE",
                    ReviewVerdict::ChangesRequested => "REQUEST_CHANGES",
                    ReviewVerdict::Comment => "COMMENT",
                };
                let mut body = String::with_capacity(
                    rev.reviewer.len() + rev.commit_oid.len() + rev.body.len() + 96,
                );
                body.push_str(r#"{"reviewer":""#);
                json_escape_into(&mut body, &rev.reviewer);
                body.push_str(r#"","commit_id":""#);
                json_escape_into(&mut body, &rev.commit_oid);
                body.push_str(r#"","event":""#);
                body.push_str(verdict);
                body.push_str(r#"","body":""#);
                json_escape_marked_body_into(&mut body, rev.body.display_only(), hop_count);
                body.push_str(r#""}"#);
                (self.write_repo_url(suffix), body)
            }
            MirrorResource::Milestone(ms) => {
                let state = if ms.closed { "closed" } else { "open" };
                let mut body = String::with_capacity(ms.title.len() + ms.description.len() + 80);
                body.push_str(r#"{"title":""#);
                json_escape_into(&mut body, ms.title.display_only());
                body.push_str(r#"","description":""#);
                json_escape_marked_body_into(&mut body, ms.description.display_only(), hop_count);
                body.push_str(r#"","state":""#);
                body.push_str(state);
                body.push_str(r#""}"#);
                (self.write_repo_url("/milestones"), body)
            }
            MirrorResource::Label(lbl) => {
                let mut body = String::with_capacity(
                    lbl.name.len() + lbl.color_hex.len() + lbl.description.len() + 48,
                );
                body.push_str(r#"{"name":""#);
                json_escape_into(&mut body, &lbl.name);
                body.push_str(r#"","color":""#);
                json_escape_into(&mut body, &lbl.color_hex);
                body.push_str(r#"","description":""#);
                json_escape_into(&mut body, lbl.description.display_only());
                body.push_str(r#""}"#);
                (self.write_repo_url("/labels"), body)
            }
            MirrorResource::CheckRun { check, commit_oid } => {
                let url = match self.provider {
                    MirrorProvider::GitHub => self.write_repo_url("/check-runs"),
                    _ => {
                        let mut u = self.write_repo_url("/statuses/");
                        u.push_str(commit_oid);
                        u
                    }
                };
                let state = match check.status {
                    CiStatus::Queued => "queued",
                    CiStatus::Running => "in_progress",
                    CiStatus::Success => "success",
                    CiStatus::Failure => "failure",
                    CiStatus::Cancelled => "cancelled",
                    CiStatus::Skipped => "skipped",
                };
                let mut body = String::with_capacity(
                    check.name.len() + commit_oid.len() + check.summary.len() + 64,
                );
                body.push_str(r#"{"name":""#);
                json_escape_into(&mut body, &check.name);
                body.push_str(r#"","head_sha":""#);
                json_escape_into(&mut body, commit_oid);
                body.push_str(r#"","status":""#);
                body.push_str(state);
                body.push_str(r#"","summary":""#);
                json_escape_into(&mut body, check.summary.display_only());
                body.push_str(r#""}"#);
                (url, body)
            }
            MirrorResource::Release(rel) => {
                let mut body = String::with_capacity(
                    rel.tag_name.len() + rel.title.len() + rel.notes.len() + 96,
                );
                body.push_str(r#"{"tag_name":""#);
                json_escape_into(&mut body, &rel.tag_name);
                body.push_str(r#"","name":""#);
                json_escape_into(&mut body, rel.title.display_only());
                body.push_str(r#"","body":""#);
                json_escape_marked_body_into(&mut body, rel.notes.display_only(), hop_count);
                let _ = write!(
                    body,
                    r#"","draft":{},"prerelease":{}}}"#,
                    rel.draft, rel.prerelease
                );
                (self.write_repo_url("/releases"), body)
            }
        };
        HttpRequest {
            method: HttpMethod::Post,
            url,
            headers,
            body,
        }
    }

    /// Parses an inbound provider payload strictly into [`UntrustedText`] and
    /// an anti-loop [`EventEnvelope`], using case-insensitive header lookup so
    /// mixed-case headers cannot bypass echo/hop-limit detection (`CWE-835`).
    ///
    /// Never produces [`elysian_forge_schema::untrusted::TextOrigin::CanonicalOwner`] or
    /// [`MirrorOrigin::Canonical`].
    #[allow(clippy::too_many_arguments)]
    pub fn parse_inbound_envelope(
        &self,
        entity_id: EntityId,
        headers: &BTreeMap<String, String>,
        raw_title: &str,
        raw_body: &str,
        incoming_epoch: u64,
        content_hash: ContentHash,
        sender_is_bot: bool,
    ) -> Result<InboundRecord, AdapterError> {
        let header_echo = find_header_ci(headers, ECHO_HEADER)
            .is_some_and(|v| v.trim().eq_ignore_ascii_case(ECHO_HEADER_VALUE));
        let body_echo = contains_echo_body_marker(raw_body);
        let hop_count = match find_header_ci(headers, "x-elysian-mirror-hop") {
            Some(v) => v
                .trim()
                .parse::<u8>()
                .map_err(|_| AdapterError::InvalidNumber("x-elysian-mirror-hop"))?,
            None => extract_body_hop(raw_body).unwrap_or(0),
        };
        let is_echo_marker = header_echo || body_echo || hop_count > MAX_MIRROR_HOPS;

        let origin = if sender_is_bot {
            MirrorOrigin::MirrorBot
        } else {
            MirrorOrigin::ExternalUser
        };
        let title = if sender_is_bot {
            UntrustedText::from_bot(raw_title)
        } else {
            UntrustedText::from_external(raw_title)
        };
        let body = if sender_is_bot {
            UntrustedText::from_bot(raw_body)
        } else {
            UntrustedText::from_external(raw_body)
        };

        Ok(InboundRecord {
            provider: self.provider,
            envelope: EventEnvelope {
                entity_id,
                origin,
                hop_count,
                incoming_epoch,
                content_hash,
                is_echo_marker,
            },
            title,
            body,
            etag: find_header_ci(headers, "etag").map(str::to_owned),
        })
    }
}

/// Case-insensitive lookup over HTTP headers (`CWE-835` echo-bypass guard).
#[must_use]
pub fn find_header_ci<'a>(headers: &'a BTreeMap<String, String>, target: &str) -> Option<&'a str> {
    if let Some(exact) = headers.get(target) {
        return Some(exact.as_str());
    }
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v.as_str())
}

/// Detects canonical mirror echo comment markers case-insensitively and
/// regardless of whitespace between `<!--` and `elysian-mirror-hop:`.
#[must_use]
pub fn contains_echo_body_marker(body: &str) -> bool {
    let bytes = body.as_bytes();
    let needle = b"elysian-mirror-hop:";
    let mut i = 0usize;
    while i + 4 < bytes.len() {
        if &bytes[i..i + 4] == b"<!--" {
            let mut j = i + 4;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j + needle.len() <= bytes.len()
                && bytes[j..j + needle.len()].eq_ignore_ascii_case(needle)
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Appends the anti-loop mirror hop comment marker to markdown payloads.
#[must_use]
pub fn append_echo_marker(body: &str, hop_count: u8) -> String {
    if contains_echo_body_marker(body) {
        body.to_owned()
    } else if body.is_empty() {
        format!("{ECHO_BODY_PREFIX}{hop_count} -->")
    } else {
        format!("{body}\n\n{ECHO_BODY_PREFIX}{hop_count} -->")
    }
}

fn json_escape_marked_body_into(out: &mut String, body: &str, hop_count: u8) {
    json_escape_into(out, body);
    if !contains_echo_body_marker(body) {
        if !body.is_empty() {
            out.push_str("\\n\\n");
        }
        out.push_str(ECHO_BODY_PREFIX);
        let _ = write!(out, "{hop_count} -->");
    }
}

fn extract_body_hop(body: &str) -> Option<u8> {
    let idx = body.find(ECHO_BODY_PREFIX)?;
    let rest = &body[idx + ECHO_BODY_PREFIX.len()..];
    let end = rest.find("-->")?;
    rest[..end].trim().parse::<u8>().ok()
}

/// Writes RFC 8259 JSON-escaped `input` into `out` using contiguous clean-run
/// slice copies (zero intermediate allocations).
pub fn json_escape_into(out: &mut String, input: &str) {
    let bytes = input.as_bytes();
    let mut last = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let esc = match b {
            b'"' => "\\\"",
            b'\\' => "\\\\",
            b'\n' => "\\n",
            b'\r' => "\\r",
            b'\t' => "\\t",
            0..=0x1f => {
                if last < i {
                    out.push_str(&input[last..i]);
                }
                let _ = write!(out, "\\u{b:04x}");
                i += 1;
                last = i;
                continue;
            }
            _ => {
                i += 1;
                continue;
            }
        };
        if last < i {
            out.push_str(&input[last..i]);
        }
        out.push_str(esc);
        i += 1;
        last = i;
    }
    if last < bytes.len() {
        out.push_str(&input[last..]);
    }
}

/// Minimal RFC 8259 JSON string escaper for clean-room payload serialization.
#[must_use]
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    json_escape_into(&mut out, input);
    out
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use elysian_forge_schema::entities::{GitRefKind, Priority, WorkItemKind};
    use elysian_forge_schema::untrusted::TextOrigin;

    #[test]
    fn builds_provider_specific_urls_for_all_four_forges() {
        let pr = PullRequest {
            id: EntityId(10),
            repo_id: EntityId(1),
            number: 42,
            state: PrState::Open,
            title: UntrustedText::from_canonical_owner("feat: mirror"),
            body: UntrustedText::from_canonical_owner("hello \"world\""),
            author: "tyler274".to_owned(),
            head_ref: "refs/heads/feat".to_owned(),
            head_oid: "abc123".to_owned(),
            base_ref: "refs/heads/main".to_owned(),
            sync_epoch: 2,
            content_hash: ContentHash(0x11),
            work_item_refs: vec!["DAB-1017".to_owned()],
            external_refs: vec![],
        };
        let cases = [
            (
                MirrorProvider::GitHub,
                "https://api.github.com",
                "/repos/tyler274/elysian-realm/pulls",
            ),
            (
                MirrorProvider::GitLab,
                "https://gitlab.example",
                "/api/v4/projects/tyler274%2Felysian-realm/merge_requests",
            ),
            (
                MirrorProvider::GiteaCodeberg,
                "https://codeberg.org",
                "/api/v1/repos/tyler274/elysian-realm/pulls",
            ),
            (
                MirrorProvider::AtomCodeGitCode,
                "https://gitcode.example",
                "/api/v5/repos/tyler274/elysian-realm/pulls",
            ),
        ];
        for (provider, base, suffix) in cases {
            let adapter = ForgeAdapter::new(provider, base, "tyler274", "elysian-realm");
            let req =
                adapter.build_outward_request(&MirrorResource::PullRequest(&pr), 1, Some("\"e1\""));
            assert!(req.url.ends_with(suffix), "unexpected url: {}", req.url);
            assert_eq!(
                req.headers.get(ECHO_HEADER).map(String::as_str),
                Some(ECHO_HEADER_VALUE)
            );
            assert_eq!(
                req.headers.get("if-none-match").map(String::as_str),
                Some("\"e1\"")
            );
            assert!(req.body.contains(ECHO_BODY_PREFIX));
            assert!(req.body.contains("hello \\\"world\\\""));
            let gql = adapter.build_graphql_poll_request(42, None);
            assert!(gql.url.contains("graphql"));
        }
    }

    #[test]
    fn maps_all_entity_types_cleanly() {
        let adapter = ForgeAdapter::new(
            MirrorProvider::GitHub,
            "https://api.github.com",
            "tyler274",
            "elysian-realm",
        );
        let git_ref = GitRef {
            id: EntityId(1),
            repo_id: EntityId(1),
            full_name: "refs/heads/main".to_owned(),
            kind: GitRefKind::Branch,
            target_oid: "deadbeef".to_owned(),
            protected: true,
        };
        let wi = WorkItem {
            id: EntityId(2),
            key: "DAB-1017".to_owned(),
            repo_id: EntityId(1),
            kind: WorkItemKind::Task,
            status: WorkItemStatus::InProgress,
            priority: Priority::High,
            title: UntrustedText::from_canonical_owner("mirror"),
            body: UntrustedText::from_canonical_owner("desc"),
            milestone_id: None,
            label_ids: vec![],
            parent_id: None,
            sync_epoch: 1,
            content_hash: ContentHash(1),
            external_refs: vec![],
        };
        let comment = Comment {
            id: EntityId(3),
            target: elysian_forge_schema::entities::CommentTarget::WorkItem(EntityId(2)),
            author: "tyler274".to_owned(),
            body: UntrustedText::from_canonical_owner("note"),
            created_at_secs: 100,
            external_refs: vec![],
        };
        let review = Review {
            id: EntityId(4),
            pull_request_id: EntityId(10),
            reviewer: "verifier-5".to_owned(),
            commit_oid: "deadbeef".to_owned(),
            verdict: ReviewVerdict::Approved,
            body: UntrustedText::from_canonical_owner("lgtm"),
            created_at_secs: 101,
        };
        let milestone = Milestone {
            id: EntityId(5),
            repo_id: EntityId(1),
            title: UntrustedText::from_canonical_owner("M13"),
            description: UntrustedText::from_canonical_owner("forge"),
            due_at_secs: None,
            closed: false,
        };
        let label = Label {
            id: EntityId(6),
            repo_id: EntityId(1),
            name: "mirror".to_owned(),
            color_hex: "0052cc".to_owned(),
            description: UntrustedText::from_canonical_owner("mirrored"),
        };
        let check = CheckRun {
            id: EntityId(7),
            ci_run_id: EntityId(9),
            name: "verus".to_owned(),
            status: CiStatus::Success,
            summary: UntrustedText::from_canonical_owner("verified"),
            details_url: None,
        };
        let release = Release {
            id: EntityId(8),
            repo_id: EntityId(1),
            tag_name: "v0.1.0".to_owned(),
            title: UntrustedText::from_canonical_owner("v0.1.0"),
            notes: UntrustedText::from_canonical_owner("notes"),
            prerelease: false,
            draft: false,
            external_refs: vec![],
        };
        assert!(
            adapter
                .build_outward_request(&MirrorResource::GitRef(&git_ref), 1, None)
                .url
                .ends_with("/git/refs")
        );
        assert!(
            adapter
                .build_outward_request(&MirrorResource::WorkItem(&wi), 1, None)
                .url
                .ends_with("/issues")
        );
        assert!(
            adapter
                .build_outward_request(&MirrorResource::Comment(&comment), 1, None)
                .url
                .ends_with("/issues/comments")
        );
        assert!(
            adapter
                .build_outward_request(&MirrorResource::Review(&review), 1, None)
                .url
                .ends_with("/pulls/reviews")
        );
        assert!(
            adapter
                .build_outward_request(&MirrorResource::Milestone(&milestone), 1, None)
                .url
                .ends_with("/milestones")
        );
        assert!(
            adapter
                .build_outward_request(&MirrorResource::Label(&label), 1, None)
                .url
                .ends_with("/labels")
        );
        assert!(
            adapter
                .build_outward_request(
                    &MirrorResource::CheckRun {
                        check: &check,
                        commit_oid: "deadbeef"
                    },
                    1,
                    None
                )
                .url
                .ends_with("/check-runs")
        );
        assert!(
            adapter
                .build_outward_request(&MirrorResource::Release(&release), 1, None)
                .url
                .ends_with("/releases")
        );
    }

    #[test]
    fn inbound_always_tagged_untrusted_and_detects_echo_marker() {
        let adapter = ForgeAdapter::new(
            MirrorProvider::GitHub,
            "https://api.github.com",
            "tyler274",
            "elysian-realm",
        );
        let mut headers = BTreeMap::new();
        headers.insert("etag".to_owned(), "\"e2\"".to_owned());
        let rec = adapter
            .parse_inbound_envelope(
                EntityId(1),
                &headers,
                "ext title",
                "/ci run\n\n<!-- elysian-mirror-hop:1 -->",
                5,
                ContentHash(0x99),
                false,
            )
            .unwrap();
        assert_eq!(rec.title.origin(), TextOrigin::ExternalImported);
        assert_eq!(rec.body.origin(), TextOrigin::ExternalImported);
        assert_eq!(rec.envelope.origin, MirrorOrigin::ExternalUser);
        assert!(rec.envelope.is_echo_marker);
        assert_eq!(rec.envelope.hop_count, 1);
        assert_eq!(rec.etag.as_deref(), Some("\"e2\""));
    }

    #[test]
    fn case_insensitive_echo_headers_and_body_markers_prevent_loops() {
        let adapter = ForgeAdapter::new(
            MirrorProvider::GitHub,
            "https://api.github.com",
            "tyler274",
            "elysian-realm",
        );
        let mut headers = BTreeMap::new();
        headers.insert("X-Elysian-Mirror-Origin".to_owned(), "CANONICAL".to_owned());
        headers.insert("X-ELYSIAN-MIRROR-HOP".to_owned(), "2".to_owned());
        headers.insert("ETag".to_owned(), "\"e9\"".to_owned());
        let rec = adapter
            .parse_inbound_envelope(
                EntityId(2),
                &headers,
                "t",
                "body",
                10,
                ContentHash(0x11),
                false,
            )
            .unwrap();
        assert!(rec.envelope.is_echo_marker);
        assert_eq!(rec.envelope.hop_count, 2);
        assert_eq!(rec.etag.as_deref(), Some("\"e9\""));

        assert!(contains_echo_body_marker(
            "ok\n<!--  ELYSIAN-MIRROR-HOP: 1 -->"
        ));
        assert!(!contains_echo_body_marker("plain comment"));

        let mut esc = String::new();
        json_escape_into(&mut esc, "clean\"quoted\\line\n\t\x01end");
        assert_eq!(esc, "clean\\\"quoted\\\\line\\n\\t\\u0001end");
    }
}
