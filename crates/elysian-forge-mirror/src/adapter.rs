//! Clean-room REST/GraphQL protocol adapters for GitHub, GitLab,
//! Gitea/Codeberg, and AtomCode/GitCode (`DAB-1017`, `DAB-1012`).
//!
//! Every outbound request attaches an echo-prevention header and hop marker.
//! Every inbound payload is parsed into [`UntrustedText`] with
//! [`elysian_forge_schema::untrusted::TextOrigin::ExternalImported`] or
//! [`elysian_forge_schema::untrusted::TextOrigin::BotGenerated`] origin.

use std::collections::BTreeMap;

use elysian_forge_schema::entities::{
    CheckRun, CiStatus, Comment, ContentHash, EntityId, GitRef, Label, Milestone, PrState,
    PullRequest, Release, Review, ReviewVerdict, WorkItem, WorkItemStatus,
};
use elysian_forge_schema::reconcile::{EventEnvelope, MirrorOrigin};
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

    fn repo_prefix(&self) -> String {
        match self.provider {
            MirrorProvider::GitHub => {
                format!("{}/repos/{}/{}", self.api_base_url, self.owner, self.repo)
            }
            MirrorProvider::GitLab => {
                format!(
                    "{}/api/v4/projects/{}%2F{}",
                    self.api_base_url, self.owner, self.repo
                )
            }
            MirrorProvider::GiteaCodeberg => {
                format!(
                    "{}/api/v1/repos/{}/{}",
                    self.api_base_url, self.owner, self.repo
                )
            }
            MirrorProvider::AtomCodeGitCode => {
                format!(
                    "{}/api/v5/repos/{}/{}",
                    self.api_base_url, self.owner, self.repo
                )
            }
        }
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
        let query = format!(
            "query {{ repository(owner:\"{}\", name:\"{}\") {{ pullRequest(number:{}) {{ title state updatedAt }} }} }}",
            json_escape(&self.owner),
            json_escape(&self.repo),
            number
        );
        let body = format!(r#"{{"query":"{}"}}"#, json_escape(&query));
        HttpRequest {
            method: HttpMethod::Post,
            url,
            headers: Self::base_headers(0, etag),
            body,
        }
    }

    /// Maps one canonical [`MirrorResource`] to a provider-specific outward HTTP request.
    #[must_use]
    pub fn build_outward_request(
        &self,
        resource: &MirrorResource<'_>,
        hop_count: u8,
        etag: Option<&str>,
    ) -> HttpRequest {
        let base = self.repo_prefix();
        let headers = Self::base_headers(hop_count, etag);
        let (method, url, body) = match resource {
            MirrorResource::GitRef(r) => {
                let path = match self.provider {
                    MirrorProvider::GitLab => format!("{base}/repository/branches"),
                    _ => format!("{base}/git/refs"),
                };
                let body = format!(
                    r#"{{"ref":"{}","sha":"{}","protected":{}}}"#,
                    json_escape(&r.full_name),
                    json_escape(&r.target_oid),
                    r.protected
                );
                (HttpMethod::Post, path, body)
            }
            MirrorResource::WorkItem(w) => {
                let path = format!("{base}/issues");
                let state = match w.status {
                    WorkItemStatus::Done | WorkItemStatus::Cancelled => "closed",
                    _ => "open",
                };
                let marked_body = append_echo_marker(w.body.display_only(), hop_count);
                let body = format!(
                    r#"{{"key":"{}","title":"{}","body":"{}","state":"{}"}}"#,
                    json_escape(&w.key),
                    json_escape(w.title.display_only()),
                    json_escape(&marked_body),
                    state
                );
                (HttpMethod::Post, path, body)
            }
            MirrorResource::PullRequest(pr) => {
                let path = match self.provider {
                    MirrorProvider::GitLab => format!("{base}/merge_requests"),
                    _ => format!("{base}/pulls"),
                };
                let state = match pr.state {
                    PrState::Open | PrState::Draft => "open",
                    PrState::Merged => "merged",
                    PrState::Closed => "closed",
                };
                let marked_body = append_echo_marker(pr.body.display_only(), hop_count);
                let body = format!(
                    r#"{{"number":{},"title":"{}","body":"{}","head":"{}","base":"{}","state":"{}","draft":{}}}"#,
                    pr.number,
                    json_escape(pr.title.display_only()),
                    json_escape(&marked_body),
                    json_escape(&pr.head_ref),
                    json_escape(&pr.base_ref),
                    state,
                    pr.state == PrState::Draft
                );
                (HttpMethod::Post, path, body)
            }
            MirrorResource::Comment(c) => {
                let path = match self.provider {
                    MirrorProvider::GitLab => format!("{base}/notes"),
                    _ => format!("{base}/issues/comments"),
                };
                let marked_body = append_echo_marker(c.body.display_only(), hop_count);
                let body = format!(
                    r#"{{"author":"{}","body":"{}"}}"#,
                    json_escape(&c.author),
                    json_escape(&marked_body)
                );
                (HttpMethod::Post, path, body)
            }
            MirrorResource::Review(rev) => {
                let path = match self.provider {
                    MirrorProvider::GitLab => format!("{base}/merge_requests/approvals"),
                    MirrorProvider::AtomCodeGitCode => format!("{base}/pulls/comments"),
                    _ => format!("{base}/pulls/reviews"),
                };
                let verdict = match rev.verdict {
                    ReviewVerdict::Approved => "APPROVE",
                    ReviewVerdict::ChangesRequested => "REQUEST_CHANGES",
                    ReviewVerdict::Comment => "COMMENT",
                };
                let marked_body = append_echo_marker(rev.body.display_only(), hop_count);
                let body = format!(
                    r#"{{"reviewer":"{}","commit_id":"{}","event":"{}","body":"{}"}}"#,
                    json_escape(&rev.reviewer),
                    json_escape(&rev.commit_oid),
                    verdict,
                    json_escape(&marked_body)
                );
                (HttpMethod::Post, path, body)
            }
            MirrorResource::Milestone(ms) => {
                let path = format!("{base}/milestones");
                let state = if ms.closed { "closed" } else { "open" };
                let marked_desc = append_echo_marker(ms.description.display_only(), hop_count);
                let body = format!(
                    r#"{{"title":"{}","description":"{}","state":"{}"}}"#,
                    json_escape(ms.title.display_only()),
                    json_escape(&marked_desc),
                    state
                );
                (HttpMethod::Post, path, body)
            }
            MirrorResource::Label(lbl) => {
                let path = format!("{base}/labels");
                let body = format!(
                    r#"{{"name":"{}","color":"{}","description":"{}"}}"#,
                    json_escape(&lbl.name),
                    json_escape(&lbl.color_hex),
                    json_escape(lbl.description.display_only())
                );
                (HttpMethod::Post, path, body)
            }
            MirrorResource::CheckRun { check, commit_oid } => {
                let path = match self.provider {
                    MirrorProvider::GitHub => format!("{base}/check-runs"),
                    _ => format!("{base}/statuses/{commit_oid}"),
                };
                let state = match check.status {
                    CiStatus::Queued => "queued",
                    CiStatus::Running => "in_progress",
                    CiStatus::Success => "success",
                    CiStatus::Failure => "failure",
                    CiStatus::Cancelled => "cancelled",
                    CiStatus::Skipped => "skipped",
                };
                let body = format!(
                    r#"{{"name":"{}","head_sha":"{}","status":"{}","summary":"{}"}}"#,
                    json_escape(&check.name),
                    json_escape(commit_oid),
                    state,
                    json_escape(check.summary.display_only())
                );
                (HttpMethod::Post, path, body)
            }
            MirrorResource::Release(rel) => {
                let path = format!("{base}/releases");
                let marked_notes = append_echo_marker(rel.notes.display_only(), hop_count);
                let body = format!(
                    r#"{{"tag_name":"{}","name":"{}","body":"{}","draft":{},"prerelease":{}}}"#,
                    json_escape(&rel.tag_name),
                    json_escape(rel.title.display_only()),
                    json_escape(&marked_notes),
                    rel.draft,
                    rel.prerelease
                );
                (HttpMethod::Post, path, body)
            }
        };
        HttpRequest {
            method,
            url,
            headers,
            body,
        }
    }

    /// Parses an inbound provider payload strictly into [`UntrustedText`] and
    /// an anti-loop [`EventEnvelope`].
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
        let header_echo = headers
            .get(ECHO_HEADER)
            .is_some_and(|v| v.eq_ignore_ascii_case(ECHO_HEADER_VALUE));
        let body_echo = raw_body.contains(ECHO_BODY_PREFIX);
        let is_echo_marker = header_echo || body_echo;
        let hop_count = match headers.get("x-elysian-mirror-hop") {
            Some(v) => v
                .trim()
                .parse::<u8>()
                .map_err(|_| AdapterError::InvalidNumber("x-elysian-mirror-hop"))?,
            None => extract_body_hop(raw_body).unwrap_or(0),
        };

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
            etag: headers.get("etag").cloned(),
        })
    }
}

/// Appends the anti-loop mirror hop comment marker to markdown payloads.
#[must_use]
pub fn append_echo_marker(body: &str, hop_count: u8) -> String {
    if body.contains(ECHO_BODY_PREFIX) {
        body.to_owned()
    } else if body.is_empty() {
        format!("{ECHO_BODY_PREFIX}{hop_count} -->")
    } else {
        format!("{body}\n\n{ECHO_BODY_PREFIX}{hop_count} -->")
    }
}

fn extract_body_hop(body: &str) -> Option<u8> {
    let idx = body.find(ECHO_BODY_PREFIX)?;
    let rest = &body[idx + ECHO_BODY_PREFIX.len()..];
    let end = rest.find("-->")?;
    rest[..end].trim().parse::<u8>().ok()
}

/// Minimal RFC 8259 JSON string escaper for clean-room payload serialization.
#[must_use]
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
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
}
