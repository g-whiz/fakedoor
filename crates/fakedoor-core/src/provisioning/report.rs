//! The report of a run: what the emulator sent, how it reacted, and what
//! became of each object.

use std::collections::BTreeMap;

use serde::Serialize;

use super::json::Json;
use super::target::Dialect;
use super::target_id::TargetId;
use super::{ObjectKey, Resource};
use crate::control::ControlBody;
use crate::id::ObjectId;

const MOST_EXCHANGES: usize = 10_000;
/// The size of the paths and bodies after which the report leaves out bodies
/// and shortens paths.
const MOST_REQUEST_BYTES: usize = 16 * 1024 * 1024;
const SHORT_PATH_CHARACTERS: usize = 256;

/// Why an object failed or a run stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Code {
    AmbiguousMatch,
    ApplicationDeleted,
    Conflict,
    ConnectionError,
    HttpError,
    InvalidResponse,
    MissingId,
    NoMatchingValue,
    RedirectRefused,
    RequestTooLong,
    ResponseTooLarge,
    Timeout,
    TlsError,
    Unauthorized,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Failure {
    pub(super) code: Code,
    pub(super) status: Option<u16>,
    pub(super) retry_after: Option<String>,
}

impl Failure {
    /// Whether the target certainly did nothing. A status such as 503, a
    /// timeout, or a broken connection leaves that open.
    pub(super) const fn is_clear_refusal(&self) -> bool {
        match self.status {
            Some(status) => matches!(status, 400..=499) && !matches!(status, 408 | 429),
            None => matches!(self.code, Code::RequestTooLong),
        }
    }

    /// Whether the next PATCH for the same group can have another result. That
    /// is unlikely for a target that did not answer or asked for a pause.
    pub(super) const fn allows_another_patch(&self) -> bool {
        match self.status {
            Some(status) => status != 429,
            None => self.is_clear_refusal(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum RunKind {
    TestConnection,
    Initial,
    Incremental,
    OnDemand,
}

/// What a request is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Purpose {
    Probe,
    Lookup,
    Read,
    Create,
    Update,
    Delete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ReactionKind {
    Continued,
    Relinked,
    ObjectFailed,
    RunStopped,
}

/// Where the knowledge about a reaction comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Evidence {
    Documented,
    Observed,
    Assumed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(super) struct Reaction {
    pub(super) action: ReactionKind,
    pub(super) code: Option<Code>,
    pub(super) evidence: Evidence,
    pub(super) reason: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Exchange {
    /// The place in the report, from 1.
    pub(super) index: usize,
    pub(super) purpose: Purpose,
    pub(super) method: &'static str,
    /// The path and the query, relative to the address of the target.
    pub(super) path: String,
    pub(super) request_body: Option<Json>,
    pub(super) status: Option<u16>,
    /// The header `Retry-After` of a failure.
    pub(super) retry_after: Option<String>,
    pub(super) reaction: Reaction,
}

/// What a run did to one object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Action {
    Created,
    Updated,
    Disabled,
    Deleted,
    Unchanged,
    Skipped,
    Failed,
}

/// What a run did to a manager or a member of an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ReferenceOutcome {
    Added,
    Removed,
    /// The other object is not linked yet.
    Deferred,
    /// The other object is a group, which is not sent as a member.
    Skipped,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Reference {
    attribute: &'static str,
    object_id: Option<ObjectId>,
    outcome: ReferenceOutcome,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ObjectEntry {
    #[serde(rename = "type")]
    resource: Resource,
    object_id: ObjectId,
    target_id: Option<TargetId>,
    action: Action,
    not_cleared: Vec<String>,
    references: Vec<Reference>,
    error: Option<Failure>,
    exchanges: Vec<usize>,
}

#[derive(Default, Serialize)]
struct Counts {
    created: usize,
    updated: usize,
    disabled: usize,
    deleted: usize,
    unchanged: usize,
    skipped: usize,
    failed: usize,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum RunResult {
    Completed,
    CompletedWithFailures,
    Stopped,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportView<'a> {
    run_id: String,
    kind: RunKind,
    dialect: Dialect,
    result: RunResult,
    stop_reason: Option<Code>,
    counts: Counts,
    objects: &'a [ObjectEntry],
    exchanges: &'a [Exchange],
    exchanges_truncated: bool,
    request_bodies_truncated: bool,
}

/// The report of a run that can still go on.
#[derive(Debug)]
pub(super) struct Report {
    pub(super) kind: RunKind,
    stop_reason: Option<Code>,
    objects: Vec<ObjectEntry>,
    index_of: BTreeMap<ObjectKey, usize>,
    exchanges: Vec<Exchange>,
    is_truncated: bool,
    request_bytes: usize,
    is_shortened: bool,
}

impl Report {
    pub(super) const fn new(kind: RunKind) -> Self {
        Self {
            kind,
            stop_reason: None,
            objects: Vec::new(),
            index_of: BTreeMap::new(),
            exchanges: Vec::new(),
            is_truncated: false,
            request_bytes: 0,
            is_shortened: false,
        }
    }

    /// Adds an exchange, which belongs to `object` unless it is a probe.
    /// `body_bytes` is the size of its request body as JSON.
    pub(super) fn add(
        &mut self,
        mut exchange: Exchange,
        body_bytes: usize,
        object: Option<ObjectKey>,
    ) {
        if self.exchanges.len() >= MOST_EXCHANGES {
            self.is_truncated = true;
            return;
        }
        let index = self.exchanges.len().saturating_add(1);
        exchange.index = index;
        let bytes = self.request_bytes.saturating_add(exchange.path.len());
        if bytes > MOST_REQUEST_BYTES {
            exchange.path = exchange.path.chars().take(SHORT_PATH_CHARACTERS).collect();
            self.is_shortened = true;
        }
        self.request_bytes = self.request_bytes.saturating_add(exchange.path.len());
        let bytes = self.request_bytes.saturating_add(body_bytes);
        if body_bytes > 0 && bytes > MOST_REQUEST_BYTES {
            exchange.request_body = None;
            self.is_shortened = true;
        } else {
            self.request_bytes = bytes;
        }
        self.exchanges.push(exchange);
        if let Some(object) = object {
            self.entry(object).exchanges.push(index);
        }
    }

    /// The entry of an object, which counts as unchanged at first.
    fn entry(&mut self, object: ObjectKey) -> &mut ObjectEntry {
        let (resource, id) = object;
        let next = self.objects.len();
        let index = *self.index_of.entry(object).or_insert(next);
        if index == next {
            self.objects.push(ObjectEntry {
                resource,
                object_id: id,
                target_id: None,
                action: Action::Unchanged,
                not_cleared: Vec::new(),
                references: Vec::new(),
                error: None,
                exchanges: Vec::new(),
            });
        }
        &mut self.objects[index]
    }

    pub(super) fn set_action(&mut self, object: ObjectKey, action: Action) {
        self.entry(object).action = action;
    }

    /// Records that a reference changed, which counts as an update of an object
    /// that was unchanged otherwise.
    pub(super) fn mark_updated(&mut self, object: ObjectKey) {
        let entry = self.entry(object);
        if entry.action == Action::Unchanged {
            entry.action = Action::Updated;
        }
    }

    pub(super) fn set_target(&mut self, object: ObjectKey, target_id: Option<TargetId>) {
        self.entry(object).target_id = target_id;
    }

    pub(super) fn set_not_cleared(&mut self, object: ObjectKey, paths: Vec<String>) {
        self.entry(object).not_cleared = paths;
    }

    /// Adds an outcome for the manager or a member of `object`. A
    /// cleared manager has no `reference`.
    pub(super) fn add_reference(
        &mut self,
        object: ObjectKey,
        reference: Option<ObjectId>,
        outcome: ReferenceOutcome,
    ) {
        self.entry(object).references.push(Reference {
            attribute: match object.0 {
                Resource::User => "manager",
                Resource::Group => "members",
            },
            object_id: reference,
            outcome,
        });
    }

    pub(super) fn fail(&mut self, object: ObjectKey, failure: Failure) {
        let entry = self.entry(object);
        entry.action = Action::Failed;
        entry.error = Some(failure);
    }

    pub(super) fn has_failed(&self, object: ObjectKey) -> bool {
        self.index_of
            .get(&object)
            .and_then(|index| self.objects.get(*index))
            .is_some_and(|entry| entry.action == Action::Failed)
    }

    pub(super) fn stop(&mut self, code: Code) {
        self.stop_reason = Some(code);
    }

    pub(super) const fn is_stopped(&self) -> bool {
        self.stop_reason.is_some()
    }

    pub(super) fn to_json(&self, run: u64, dialect: Dialect) -> ControlBody {
        let mut counts = Counts::default();
        for object in &self.objects {
            let count = match object.action {
                Action::Created => &mut counts.created,
                Action::Updated => &mut counts.updated,
                Action::Disabled => &mut counts.disabled,
                Action::Deleted => &mut counts.deleted,
                Action::Unchanged => &mut counts.unchanged,
                Action::Skipped => &mut counts.skipped,
                Action::Failed => &mut counts.failed,
            };
            *count = count.saturating_add(1);
        }
        let result = if self.is_stopped() {
            RunResult::Stopped
        } else if counts.failed > 0 {
            RunResult::CompletedWithFailures
        } else {
            RunResult::Completed
        };
        ControlBody::new(&ReportView {
            run_id: run.to_string(),
            kind: self.kind,
            dialect,
            result,
            stop_reason: self.stop_reason,
            counts,
            objects: &self.objects,
            exchanges: &self.exchanges,
            exchanges_truncated: self.is_truncated,
            request_bodies_truncated: self.is_shortened,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::{
        Evidence, Exchange, MOST_REQUEST_BYTES, Purpose, Reaction, ReactionKind, Report, RunKind,
    };
    use crate::provisioning::json::Json;
    use crate::provisioning::target::Dialect;

    #[test]
    fn bodies_and_paths_beyond_the_size_are_shortened_and_the_report_says_so() {
        let mut report = Report::new(RunKind::Initial);
        let long = "p".repeat(300);
        for (path, bytes) in [
            ("/a", MOST_REQUEST_BYTES - 200),
            ("/b", 100),
            (&long, 0),
            ("/c", 200),
        ] {
            let exchange = Exchange {
                index: 0,
                purpose: Purpose::Update,
                method: "PATCH",
                path: path.to_owned(),
                request_body: (bytes > 0).then(|| Json::text("body")),
                status: Some(200),
                retry_after: None,
                reaction: Reaction {
                    action: ReactionKind::Continued,
                    code: None,
                    evidence: Evidence::Observed,
                    reason: String::new(),
                },
            };
            report.add(exchange, bytes, None);
        }
        let json = report.to_json(1, Dialect::Default).into_string();
        let json: Value = serde_json::from_str(&json).expect("the report is JSON");
        let exchanges = json["exchanges"].as_array().expect("a list");
        let shown: Vec<_> = exchanges
            .iter()
            .map(|one| {
                (
                    one["path"].as_str().map(str::len),
                    !one["requestBody"].is_null(),
                )
            })
            .collect();
        assert_eq!(
            shown,
            [
                (Some(2), true),
                (Some(2), true),
                (Some(256), false),
                (Some(2), false)
            ]
        );
        assert_eq!(json["requestBodiesTruncated"], true);
        assert_eq!(json["exchangesTruncated"], false);
    }
}
