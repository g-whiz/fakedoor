//! Injected faults: which requests they match, and what happens to those.

use std::collections::{HashSet, VecDeque};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::catalogue::{fill, find};
use crate::control::{ControlError, ControlErrorCode, List, Object};
use crate::entropy::Generator;
use crate::error::{Failure, InjectedError};
use crate::id::Guid;
use crate::token::ON_BEHALF_OF;

/// The code of a user who has to enrol in multi-factor authentication.
const MFA_ENROLMENT: u32 = 50079;
/// Every request compares itself with the faults of its tenant.
const MOST_FAULTS: usize = 1000;
const LONGEST_TEXT_BYTES: usize = 8 * 1024;
const ERROR_STATUS: std::ops::RangeInclusive<u16> = 400..=599;
const DEFAULT_MESSAGE: &str = "Injected outcome.";
const TOO_MANY_REQUESTS: u16 = 429;
const BAD_REQUEST: u16 = 400;
/// The path template of a batch of requests to Microsoft Graph, below the
/// version.
pub const GRAPH_BATCH: &str = "/$batch";

/// An endpoint that a fault can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Endpoint {
    Discovery,
    Keys,
    Token,
    /// The authorize endpoint, and the forms of the pages that it shows.
    Authorize,
    Userinfo,
    Logout,
    /// Microsoft Graph.
    Graph,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FaultSpec {
    id: Option<Guid>,
    #[serde(rename = "match")]
    criteria: Option<Object<Criteria>>,
    count: Option<u32>,
    outcome: Object<OutcomeSpec>,
}

/// The conditions that a request has to meet, all of them at once.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
struct Criteria {
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoint: Option<Endpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    grant_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    app_id: Option<Guid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_id: Option<Guid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    method: Option<GraphMethod>,
    /// The template of the path below the version, such as `/users/{id}`.
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
struct OutcomeSpec {
    #[serde(skip_serializing_if = "Option::is_none")]
    aadsts: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    claims: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delay_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    drop_connection: Option<bool>,
}

/// A checked outcome.
#[derive(Clone, Debug)]
enum Outcome {
    /// An error, whose message can still hold names of values in braces.
    Error {
        error: InjectedError,
        has_template: bool,
        /// Whether On-Behalf-Of has a value of `error` of its own.
        is_mfa_enrolment: bool,
    },
    Status {
        status: u16,
        retry_after: Option<u32>,
    },
    Graph(InjectedGraphError),
    Delay(Duration),
    DropConnection,
}

/// The error that Microsoft Graph usually has for a status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "each error has its own text, so a new one has to break the build of the caller"
)]
pub enum UsualGraphError {
    /// 401, for an expired token.
    ExpiredToken,
    /// 403, for a missing permission.
    MissingPermission,
    /// 404, for an unknown object.
    UnknownObject,
    /// 429.
    TooManyRequests,
}

impl UsualGraphError {
    const fn of(status: u16) -> Option<Self> {
        Some(match status {
            401 => Self::ExpiredToken,
            403 => Self::MissingPermission,
            404 => Self::UnknownObject,
            TOO_MANY_REQUESTS => Self::TooManyRequests,
            _ => return None,
        })
    }
}

/// The `code` of an [`InjectedGraphError`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "there is no third possibility")]
pub enum InjectedGraphCode {
    /// That of the usual error for the status.
    Usual(UsualGraphError),
    /// That of the fault.
    Named(String),
}

/// The error of Microsoft Graph that a fault asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InjectedGraphError {
    status: u16,
    code: InjectedGraphCode,
    message: Option<String>,
    retry_after: Option<u32>,
}

impl InjectedGraphError {
    /// The HTTP status, which is from 400 to 599.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// The `code` of the error.
    #[must_use]
    pub const fn code(&self) -> &InjectedGraphCode {
        &self.code
    }

    /// The usual error for the status, if there is one.
    #[must_use]
    pub const fn usual(&self) -> Option<UsualGraphError> {
        UsualGraphError::of(self.status)
    }

    /// The `message` of the error, if the fault has one.
    #[must_use]
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// The seconds in the header `Retry-After`.
    #[must_use]
    pub const fn retry_after(&self) -> Option<u32> {
        self.retry_after
    }
}

/// A method that Microsoft Graph uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "UPPERCASE")]
#[expect(
    clippy::exhaustive_enums,
    reason = "Microsoft Graph uses only these methods"
)]
pub enum GraphMethod {
    /// `DELETE`
    Delete,
    /// `GET`
    Get,
    /// `PATCH`
    Patch,
    /// `POST`
    Post,
    /// `PUT`
    Put,
}

impl GraphMethod {
    const ALL: [Self; 5] = [Self::Delete, Self::Get, Self::Patch, Self::Post, Self::Put];

    /// Reads the method of a request, whose case matters.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|method| method.as_str() == text)
    }

    /// The method as a request has it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Delete => "DELETE",
            Self::Get => "GET",
            Self::Patch => "PATCH",
            Self::Post => "POST",
            Self::Put => "PUT",
        }
    }
}

/// What a request to Microsoft Graph has to do with a batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "there is no fourth possibility")]
pub enum BatchPlace {
    /// Nothing.
    Outside,
    /// The request is the batch itself.
    Batch,
    /// The request is an item of a batch.
    Item,
}

/// What a fault compares with a request to Microsoft Graph.
#[derive(Clone, Debug)]
#[expect(
    clippy::exhaustive_structs,
    reason = "the caller has to supply every value, and a new one has to break its build"
)]
pub struct GraphCall {
    /// The method, if Microsoft Graph uses it.
    pub method: Option<GraphMethod>,
    /// The template of the path below the version, such as `/users/{id}`, if the
    /// path has one.
    pub path: Option<String>,
    /// What the request has to do with a batch.
    pub place: BatchPlace,
}

/// What the faults of a tenant are compared with.
#[derive(Debug)]
pub(crate) struct Traits {
    pub(crate) endpoint: Endpoint,
    pub(crate) grant_type: Option<String>,
    pub(crate) app_id: Option<Guid>,
    pub(crate) user_id: Option<Guid>,
    pub(crate) scope: Option<String>,
    /// The requested resource, by its client ID or by a URI.
    pub(crate) resource: Option<String>,
    pub(crate) reply_address: Option<String>,
    pub(crate) response_type: Option<String>,
    pub(crate) graph: Option<GraphCall>,
}

impl Traits {
    /// The traits of a request that has nothing but its endpoint.
    pub(crate) fn of(endpoint: Endpoint) -> Self {
        Self {
            endpoint,
            grant_type: None,
            app_id: None,
            user_id: None,
            scope: None,
            resource: None,
            reply_address: None,
            response_type: None,
            graph: None,
        }
    }
}

#[derive(Serialize)]
pub(crate) struct Fault {
    id: Guid,
    #[serde(rename = "match")]
    criteria: Criteria,
    /// The number of requests that the fault still applies to.
    count: u32,
    #[serde(rename = "outcome")]
    spec: OutcomeSpec,
    #[serde(skip)]
    outcome: Outcome,
}

/// A fault that applies to one request, for which its count is already
/// reduced.
#[derive(Clone, Debug)]
pub struct AppliedFault {
    id: Guid,
    effect: Effect,
}

#[derive(Clone, Debug)]
enum Effect {
    Fail(Failure),
    Graph(InjectedGraphError),
    Delay(Duration),
}

impl AppliedFault {
    /// How long the caller has to wait before it lets the emulator answer.
    #[must_use]
    pub const fn delay(&self) -> Option<Duration> {
        match self.effect {
            Effect::Delay(delay) => Some(delay),
            Effect::Fail(_) | Effect::Graph(_) => None,
        }
    }

    /// The error that a request to Microsoft Graph gets.
    #[must_use]
    pub const fn graph_error(&self) -> Option<&InjectedGraphError> {
        match &self.effect {
            Effect::Graph(error) => Some(error),
            Effect::Fail(_) | Effect::Delay(_) => None,
        }
    }

    /// Whether the connection has to close without an answer.
    #[must_use]
    pub const fn drops_connection(&self) -> bool {
        matches!(self.effect, Effect::Fail(Failure::DroppedConnection))
    }

    pub(crate) const fn id(&self) -> Guid {
        self.id
    }

    pub(crate) const fn failure(&self) -> Option<&Failure> {
        match &self.effect {
            Effect::Fail(failure) => Some(failure),
            Effect::Graph(_) | Effect::Delay(_) => None,
        }
    }

    /// The text of `claims` in the response.
    pub(crate) fn claims(&self) -> Option<&str> {
        let Some(Failure::Injected(error)) = self.failure() else {
            return None;
        };
        error.claims.as_deref()
    }
}

/// The faults of one tenant, oldest first.
#[derive(Default)]
pub(crate) struct Faults {
    entries: VecDeque<Fault>,
    longest_delay: Duration,
}

impl Faults {
    pub(crate) const fn new(longest_delay: Duration) -> Self {
        Self {
            entries: VecDeque::new(),
            longest_delay,
        }
    }

    /// Adds a fault, which can name one of `graph_paths`.
    pub(crate) fn add(
        &mut self,
        spec: FaultSpec,
        generator: &mut Generator,
        graph_paths: &HashSet<String>,
    ) -> Result<&Fault, ControlError> {
        let is_taken = |id| self.entries.iter().any(|other| other.id == id);
        let id = spec.id.unwrap_or_else(|| {
            loop {
                let id = generator.guid();
                if !is_taken(id) {
                    break id;
                }
            }
        });
        let fault = Fault::from_spec(id, spec, self.longest_delay, graph_paths)?;
        if self.entries.len() >= MOST_FAULTS {
            return Err(ControlError::new(
                ControlErrorCode::LimitExceeded,
                format!("the tenant holds the limit of {MOST_FAULTS} faults"),
            ));
        }
        if is_taken(fault.id) {
            return Err(ControlError::conflict("id", "another fault has this ID"));
        }
        Ok(self.entries.push_back_mut(fault))
    }

    pub(crate) fn view(&self) -> List<&Fault> {
        List {
            value: self.entries.iter().collect(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }

    /// Takes one application of the oldest fault that matches `traits`.
    ///
    /// `is_same_resource` compares two names of resources, and `values` gives
    /// the values for the message of an error.
    pub(crate) fn take(
        &mut self,
        traits: &Traits,
        is_same_resource: impl Fn(&str, &str) -> bool,
        values: impl FnOnce() -> Vec<(&'static str, String)>,
    ) -> Option<AppliedFault> {
        let index = self
            .entries
            .iter()
            .position(|fault| fault.applies_to(traits, &is_same_resource))?;
        let fault = self.entries.get_mut(index)?;
        fault.count = fault.count.saturating_sub(1);
        let applied = AppliedFault {
            id: fault.id,
            effect: fault.outcome.effect(traits.grant_type.as_deref(), values),
        };
        if fault.count == 0 {
            self.entries.remove(index);
        }
        Some(applied)
    }
}

impl Criteria {
    fn match_traits(&self, traits: &Traits, is_same_resource: impl Fn(&str, &str) -> bool) -> bool {
        self.endpoint.is_none_or(|wanted| wanted == traits.endpoint)
            && (self.grant_type.is_none() || self.grant_type == traits.grant_type)
            && (self.app_id.is_none() || self.app_id == traits.app_id)
            && (self.user_id.is_none() || self.user_id == traits.user_id)
            && self.resource.as_ref().is_none_or(|wanted| {
                traits
                    .resource
                    .as_deref()
                    .is_some_and(|sent| is_same_resource(wanted, sent))
            })
    }

    fn match_call(&self, call: &GraphCall) -> bool {
        (self.method.is_none() || self.method == call.method)
            && (self.path.is_none() || self.path == call.path)
    }

    /// Refuses a criterion that `endpoint` never meets.
    fn check_endpoint(&self, graph_paths: &HashSet<String>) -> Result<(), ControlError> {
        let names_graph = self.endpoint == Some(Endpoint::Graph);
        for (field, is_set) in [
            ("match.resource", self.resource.is_some()),
            ("match.grantType", self.grant_type.is_some()),
        ] {
            if names_graph && is_set {
                return Err(ControlError::invalid(
                    field,
                    "expected none, because a request to Microsoft Graph names no resource and no grant type",
                ));
            }
        }
        for (field, is_set) in [
            ("match.method", self.method.is_some()),
            ("match.path", self.path.is_some()),
        ] {
            if !names_graph && is_set {
                return Err(ControlError::invalid(
                    field,
                    "expected none, because it applies only to the endpoint `graph`",
                ));
            }
        }
        if self
            .path
            .as_ref()
            .is_some_and(|path| !graph_paths.contains(path))
        {
            return Err(ControlError::invalid(
                "match.path",
                "expected a path of Microsoft Graph without its version and with `{id}` for each key, such as `/users/{id}`, `/users/$count`, or `/$batch`",
            ));
        }
        Ok(())
    }
}

impl Fault {
    /// Whether the fault applies to a request. An error of the endpoints for
    /// tokens has no meaning in the format of `UserInfo`.
    fn applies_to(&self, traits: &Traits, is_same_resource: impl Fn(&str, &str) -> bool) -> bool {
        let is_possible = traits.endpoint != Endpoint::Userinfo || self.spec.aadsts.is_none();
        is_possible
            && traits
                .graph
                .as_ref()
                .is_none_or(|call| self.applies_to_graph(call))
            && self.criteria.match_traits(traits, is_same_resource)
    }

    /// Whether the fault can apply to a request to Microsoft Graph. Each item
    /// of a batch meets an error, and only the whole batch can wait or lose its
    /// connection.
    fn applies_to_graph(&self, call: &GraphCall) -> bool {
        let affects_connection =
            matches!(self.outcome, Outcome::Delay(_) | Outcome::DropConnection);
        let is_possible = match call.place {
            BatchPlace::Outside => true,
            BatchPlace::Batch => {
                affects_connection || self.criteria.path.as_deref() == Some(GRAPH_BATCH)
            }
            BatchPlace::Item => !affects_connection,
        };
        is_possible
            && self.criteria.endpoint == Some(Endpoint::Graph)
            && self.criteria.match_call(call)
    }

    fn from_spec(
        id: Guid,
        spec: FaultSpec,
        longest_delay: Duration,
        graph_paths: &HashSet<String>,
    ) -> Result<Self, ControlError> {
        let criteria = spec
            .criteria
            .map_or_else(Criteria::default, |Object(criteria)| criteria);
        for (field, text) in [
            ("match.grantType", &criteria.grant_type),
            ("match.resource", &criteria.resource),
        ] {
            if text.as_ref().is_some_and(|text| !is_text(text)) {
                return Err(unusable_text(field));
            }
        }
        if criteria
            .resource
            .as_ref()
            .is_some_and(|resource| resource.ends_with("/.default"))
        {
            return Err(ControlError::invalid(
                "match.resource",
                "expected the resource alone, because `/.default` belongs to the scope",
            ));
        }
        if criteria.endpoint == Some(Endpoint::Logout) {
            for (field, is_set) in [
                ("match.appId", criteria.app_id.is_some()),
                ("match.resource", criteria.resource.is_some()),
                ("match.grantType", criteria.grant_type.is_some()),
            ] {
                if is_set {
                    return Err(ControlError::invalid(
                        field,
                        "expected none, because a logout names no client, no resource, and no grant type",
                    ));
                }
            }
        }
        criteria.check_endpoint(graph_paths)?;
        let count = spec.count.unwrap_or(1);
        if count == 0 {
            return Err(ControlError::invalid("count", "expected at least 1"));
        }
        let Object(outcome) = spec.outcome;
        let endpoint = criteria.endpoint;
        Ok(Self {
            id,
            criteria,
            count,
            outcome: outcome
                .check(endpoint, longest_delay)
                .map_err(|error| error.within("outcome"))?,
            spec: outcome,
        })
    }
}

/// The seconds of `Retry-After`, which a refusal for too many requests always has.
fn retry_after(status: u16, sent: Option<u32>) -> Option<u32> {
    sent.or((status == TOO_MANY_REQUESTS).then_some(1))
}

fn is_text(text: &str) -> bool {
    (1..=LONGEST_TEXT_BYTES).contains(&text.len())
}

fn unusable_text(field: &str) -> ControlError {
    ControlError::invalid(
        field,
        format!("expected a text of 1 to {LONGEST_TEXT_BYTES} bytes"),
    )
}

impl OutcomeSpec {
    /// Refuses a combination of fields of which one would have no effect.
    fn check(
        &self,
        endpoint: Option<Endpoint>,
        longest_delay: Duration,
    ) -> Result<Outcome, ControlError> {
        if self
            .status
            .is_some_and(|status| !ERROR_STATUS.contains(&status))
        {
            return Err(ControlError::invalid(
                "status",
                "expected a number from 400 to 599",
            ));
        }
        match self {
            Self {
                aadsts: Some(code),
                code: None,
                retry_after: None,
                delay_ms: None,
                drop_connection: None,
                ..
            } => self.error(*code, endpoint),
            Self {
                aadsts: None,
                error: None,
                status: Some(status),
                claims: None,
                delay_ms: None,
                drop_connection: None,
                ..
            } if endpoint == Some(Endpoint::Graph) => self.graph_error(*status),
            Self {
                aadsts: None,
                error: None,
                code: None,
                status: Some(status),
                message: None,
                claims: None,
                retry_after: seconds,
                delay_ms: None,
                drop_connection: None,
            } => Ok(Outcome::Status {
                status: *status,
                retry_after: retry_after(*status, *seconds),
            }),
            Self {
                aadsts: None,
                error: None,
                code: None,
                status: None,
                message: None,
                claims: None,
                retry_after: None,
                delay_ms: Some(delay),
                drop_connection: None,
            } => {
                let longest = u32::try_from(longest_delay.as_millis()).unwrap_or(u32::MAX);
                if (1..=longest).contains(delay) {
                    Ok(Outcome::Delay(Duration::from_millis(u64::from(*delay))))
                } else if longest == 0 {
                    Err(ControlError::invalid(
                        "delayMs",
                        "the server allows no delay",
                    ))
                } else {
                    Err(ControlError::invalid(
                        "delayMs",
                        format!("expected a number from 1 to {longest}"),
                    ))
                }
            }
            Self {
                aadsts: None,
                error: None,
                code: None,
                status: None,
                message: None,
                claims: None,
                retry_after: None,
                delay_ms: None,
                drop_connection: Some(true),
            } => Ok(Outcome::DropConnection),
            _ => Err(ControlError::invalid(
                "",
                "expected `aadsts` with `error`, `status`, `message`, and `claims` as options, `status` with `retryAfter` as an option, and for the endpoint `graph` also with `code` and `message`, `delayMs`, or `dropConnection` with the value true",
            )),
        }
    }

    fn graph_error(&self, status: u16) -> Result<Outcome, ControlError> {
        for (field, text) in [("code", &self.code), ("message", &self.message)] {
            if text.as_ref().is_some_and(|text| !is_text(text)) {
                return Err(unusable_text(field));
            }
        }
        let named = self.code.clone().map(InjectedGraphCode::Named);
        let usual = UsualGraphError::of(status).map(InjectedGraphCode::Usual);
        let code = named.or(usual).ok_or_else(|| {
            ControlError::invalid(
                "code",
                "expected a value, because this status has no default",
            )
        })?;
        Ok(Outcome::Graph(InjectedGraphError {
            status,
            code,
            message: self.message.clone(),
            retry_after: retry_after(status, self.retry_after),
        }))
    }

    fn error(&self, code: u32, endpoint: Option<Endpoint>) -> Result<Outcome, ControlError> {
        if matches!(endpoint, Some(Endpoint::Userinfo | Endpoint::Graph)) {
            return Err(ControlError::invalid(
                "aadsts",
                "expected none, because the errors of this endpoint have no such code",
            ));
        }
        let is_browser_error = matches!(endpoint, Some(Endpoint::Authorize | Endpoint::Logout));
        if is_browser_error {
            for (field, is_set) in [
                ("status", self.status.is_some()),
                ("claims", self.claims.is_some()),
            ] {
                if is_set {
                    return Err(ControlError::invalid(
                        field,
                        "expected none, because this endpoint shows a page or redirects",
                    ));
                }
            }
        }
        for (field, text) in [
            ("error", &self.error),
            ("message", &self.message),
            ("claims", &self.claims),
        ] {
            if text.as_ref().is_some_and(|text| !is_text(text)) {
                return Err(unusable_text(field));
            }
        }
        if self.claims.as_ref().is_some_and(|claims| {
            serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(claims).is_err()
        }) {
            return Err(ControlError::invalid(
                "claims",
                "expected the text of a JSON object",
            ));
        }
        let known = find(code);
        let unrecorded = |field: &str| {
            ControlError::invalid(field, "expected a value, because this code has no default")
        };
        Ok(Outcome::Error {
            error: InjectedError {
                code,
                error: self
                    .error
                    .clone()
                    .or_else(|| known?.error.map(str::to_owned))
                    .ok_or_else(|| unrecorded("error"))?,
                suberror: known.and_then(|known| known.suberror),
                status: self
                    .status
                    .or_else(|| known?.status)
                    .or(is_browser_error.then_some(BAD_REQUEST))
                    .ok_or_else(|| unrecorded("status"))?,
                has_uri: known.is_some_and(|known| known.has_uri),
                message: self.message.clone().unwrap_or_else(|| {
                    known
                        .map_or(DEFAULT_MESSAGE, |known| known.message)
                        .to_owned()
                }),
                claims: self.claims.clone(),
            },
            has_template: self.message.is_none(),
            is_mfa_enrolment: code == MFA_ENROLMENT && self.error.is_none(),
        })
    }
}

impl Outcome {
    fn effect(
        &self,
        grant_type: Option<&str>,
        values: impl FnOnce() -> Vec<(&'static str, String)>,
    ) -> Effect {
        Effect::Fail(match self {
            Self::Delay(delay) => return Effect::Delay(*delay),
            Self::Graph(error) => return Effect::Graph(error.clone()),
            Self::Error {
                error,
                has_template,
                is_mfa_enrolment,
            } => {
                let mut error = error.clone();
                if *is_mfa_enrolment && grant_type == Some(ON_BEHALF_OF) {
                    "interaction_required".clone_into(&mut error.error);
                }
                if *has_template {
                    error.message = fill(&error.message, &values());
                }
                Failure::Injected(error)
            }
            Self::Status {
                status,
                retry_after,
            } => Failure::InjectedStatus {
                status: *status,
                retry_after: *retry_after,
            },
            Self::DropConnection => Failure::DroppedConnection,
        })
    }
}
