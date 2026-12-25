//! Injected faults: which requests they match, and what happens to those.

use std::collections::VecDeque;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::catalogue::{fill, find};
use crate::control::{ControlError, ControlErrorCode, List, Object};
use crate::entropy::Generator;
use crate::error::{Failure, InjectedError};
use crate::id::Guid;

/// Every request compares itself with the faults of its tenant.
const MOST_FAULTS: usize = 1000;
const LONGEST_DELAY_MS: u32 = 30_000;
const LONGEST_TEXT_BYTES: usize = 8 * 1024;
const ERROR_STATUS: std::ops::RangeInclusive<u16> = 400..=599;
const DEFAULT_MESSAGE: &str = "Injected outcome.";
const TOO_MANY_REQUESTS: u16 = 429;

/// An endpoint that a fault can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Endpoint {
    Discovery,
    Keys,
    Token,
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
    },
    Status {
        status: u16,
        retry_after: Option<u32>,
    },
    Delay(Duration),
    DropConnection,
}

/// What the faults of a tenant are compared with.
#[derive(Debug)]
pub(crate) struct Traits<'a> {
    pub(crate) endpoint: Endpoint,
    pub(crate) grant_type: Option<&'a str>,
    pub(crate) app_id: Option<Guid>,
    pub(crate) scope: Option<&'a str>,
    /// The requested resource, by its client ID or by a URI.
    pub(crate) resource: Option<&'a str>,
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
    Delay(Duration),
}

impl AppliedFault {
    /// How long the caller has to wait before it lets the emulator answer.
    #[must_use]
    pub const fn delay(&self) -> Option<Duration> {
        match self.effect {
            Effect::Delay(delay) => Some(delay),
            Effect::Fail(_) => None,
        }
    }

    pub(crate) const fn id(&self) -> Guid {
        self.id
    }

    pub(crate) const fn failure(&self) -> Option<&Failure> {
        match &self.effect {
            Effect::Fail(failure) => Some(failure),
            Effect::Delay(_) => None,
        }
    }

    /// The text of `claims` in the response.
    pub(crate) fn claims(&self) -> Option<&str> {
        match self.failure()? {
            Failure::Injected(error) => error.claims.as_deref(),
            _ => None,
        }
    }
}

/// The faults of one tenant, oldest first.
#[derive(Default)]
pub(crate) struct Faults(VecDeque<Fault>);

impl Faults {
    pub(crate) fn add(
        &mut self,
        spec: FaultSpec,
        is_known_grant: impl Fn(&str) -> bool,
        generator: &mut Generator,
    ) -> Result<&Fault, ControlError> {
        let fault = Fault::from_spec(spec, is_known_grant, generator)?;
        if self.0.len() >= MOST_FAULTS {
            return Err(ControlError::new(
                ControlErrorCode::LimitExceeded,
                format!("the tenant holds the limit of {MOST_FAULTS} faults"),
            ));
        }
        if self.0.iter().any(|other| other.id == fault.id) {
            return Err(ControlError::conflict("id", "another fault has this ID"));
        }
        Ok(self.0.push_back_mut(fault))
    }

    pub(crate) fn view(&self) -> List<&Fault> {
        List {
            value: self.0.iter().collect(),
        }
    }

    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }

    /// Takes one application of the oldest fault that matches `traits`.
    ///
    /// `is_same_resource` compares two names of resources, and `values` gives
    /// the values for the message of an error.
    pub(crate) fn take(
        &mut self,
        traits: &Traits<'_>,
        is_same_resource: impl Fn(&str, &str) -> bool,
        values: impl FnOnce() -> Vec<(&'static str, String)>,
    ) -> Option<AppliedFault> {
        let index = self
            .0
            .iter()
            .position(|fault| fault.criteria.match_traits(traits, &is_same_resource))?;
        let fault = self.0.get_mut(index)?;
        fault.count = fault.count.saturating_sub(1);
        let applied = AppliedFault {
            id: fault.id,
            effect: fault.outcome.effect(values),
        };
        if fault.count == 0 {
            self.0.remove(index);
        }
        Some(applied)
    }
}

impl Criteria {
    /// Compares the conditions with a request. No request belongs to a user yet,
    /// so a condition on the user never holds.
    fn match_traits(
        &self,
        traits: &Traits<'_>,
        is_same_resource: impl Fn(&str, &str) -> bool,
    ) -> bool {
        self.endpoint.is_none_or(|wanted| wanted == traits.endpoint)
            && (self.grant_type.is_none() || self.grant_type.as_deref() == traits.grant_type)
            && (self.app_id.is_none() || self.app_id == traits.app_id)
            && self.user_id.is_none()
            && self.resource.as_ref().is_none_or(|wanted| {
                traits
                    .resource
                    .is_some_and(|sent| is_same_resource(wanted, sent))
            })
    }
}

impl Fault {
    fn from_spec(
        spec: FaultSpec,
        is_known_grant: impl Fn(&str) -> bool,
        generator: &mut Generator,
    ) -> Result<Self, ControlError> {
        let criteria = spec
            .criteria
            .map_or_else(Criteria::default, |Object(criteria)| criteria);
        if criteria
            .grant_type
            .as_ref()
            .is_some_and(|grant| !is_known_grant(grant))
        {
            return Err(ControlError::invalid(
                "match.grantType",
                "expected a grant type of Entra ID",
            ));
        }
        if criteria
            .resource
            .as_ref()
            .is_some_and(|resource| !is_text(resource))
        {
            return Err(unusable_text("match.resource"));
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
        let count = spec.count.unwrap_or(1);
        if count == 0 {
            return Err(ControlError::invalid("count", "expected at least 1"));
        }
        let Object(outcome) = spec.outcome;
        Ok(Self {
            id: spec.id.unwrap_or_else(|| generator.guid()),
            criteria,
            count,
            outcome: outcome.check().map_err(|error| error.within("outcome"))?,
            spec: outcome,
        })
    }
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
    fn check(&self) -> Result<Outcome, ControlError> {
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
                retry_after: None,
                delay_ms: None,
                drop_connection: None,
                ..
            } => self.error(*code),
            Self {
                aadsts: None,
                error: None,
                status: Some(status),
                message: None,
                claims: None,
                retry_after,
                delay_ms: None,
                drop_connection: None,
            } => Ok(Outcome::Status {
                status: *status,
                retry_after: retry_after.or((*status == TOO_MANY_REQUESTS).then_some(1)),
            }),
            Self {
                aadsts: None,
                error: None,
                status: None,
                message: None,
                claims: None,
                retry_after: None,
                delay_ms: Some(delay),
                drop_connection: None,
            } => {
                if (1..=LONGEST_DELAY_MS).contains(delay) {
                    Ok(Outcome::Delay(Duration::from_millis(u64::from(*delay))))
                } else {
                    Err(ControlError::invalid(
                        "delayMs",
                        format!("expected a number from 1 to {LONGEST_DELAY_MS}"),
                    ))
                }
            }
            Self {
                aadsts: None,
                error: None,
                status: None,
                message: None,
                claims: None,
                retry_after: None,
                delay_ms: None,
                drop_connection: Some(true),
            } => Ok(Outcome::DropConnection),
            _ => Err(ControlError::invalid(
                "",
                "expected `aadsts` with `error`, `status`, `message`, and `claims` as options, `status` with `retryAfter` as an option, `delayMs`, or `dropConnection` with the value true",
            )),
        }
    }

    fn error(&self, code: u32) -> Result<Outcome, ControlError> {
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
        })
    }
}

impl Outcome {
    fn effect(&self, values: impl FnOnce() -> Vec<(&'static str, String)>) -> Effect {
        Effect::Fail(match self {
            Self::Delay(delay) => return Effect::Delay(*delay),
            Self::Error {
                error,
                has_template,
            } => {
                let mut error = error.clone();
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
