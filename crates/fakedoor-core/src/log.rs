//! The request log of a tenant.

use std::collections::VecDeque;

use serde::Serialize;

use crate::error::{Failure, Ids};
use crate::fault::AppliedFault;
use crate::form::{Form, FormBody, LoggableName};
use crate::id::Guid;
use crate::reply::{Outcome, Request};
use crate::time::UnixTime;

const MOST_NAMES: usize = 20;
const MOST_SCOPES: usize = 10;
const UNKNOWN_GRANT: &str = "(unrecognized)";
const LONGEST_TEXT: usize = 256;

/// The text that an entry keeps, which ends in `...` if it was longer.
fn shortened(text: &str) -> String {
    if text.len() <= LONGEST_TEXT {
        return text.to_owned();
    }
    let end = text.floor_char_boundary(LONGEST_TEXT);
    format!("{}...", text.get(..end).unwrap_or_default())
}

fn add_one(count: &mut u32) {
    *count = count.saturating_add(1);
}

/// What the log records about the parameters of a request.
#[derive(Default)]
pub(crate) struct Parameters {
    grant_type: Option<String>,
    client_id: Option<Guid>,
    scopes: Vec<String>,
    omitted_scopes: u32,
    recognized: Vec<String>,
    unrecognized: Vec<String>,
    omitted: u32,
    invalid: u32,
}

impl Parameters {
    /// Notes the names in the query of a request that can send its parameters
    /// in `body`, and then those in the body.
    pub(crate) fn of_query_and_body(
        request: &Request<'_>,
        body: Option<&FormBody>,
        known: &[&str],
    ) -> Self {
        let mut parameters = Self::default();
        match body {
            None => parameters.add_names(&request.query, known),
            Some(body) => {
                parameters.add_names(&request.query, &[]);
                parameters.add_names(body.form(&Form::default()), known);
            }
        }
        parameters
    }

    /// Adds the names in `form`, of which the endpoint recognizes those in
    /// `known`.
    pub(crate) fn add_names(&mut self, form: &Form, known: &[&str]) {
        for LoggableName { name, has_value } in form.loggable_names() {
            let names = if known.contains(&name.as_str()) {
                &mut self.recognized
            } else if *has_value {
                &mut self.unrecognized
            } else {
                add_one(&mut self.invalid);
                continue;
            };
            if names.len() < MOST_NAMES {
                names.push(name.clone());
            } else {
                add_one(&mut self.omitted);
            }
        }
        self.invalid = self.invalid.saturating_add(form.invalid_names());
    }

    /// Records the client of a request that names it in no parameter.
    pub(crate) fn set_client(&mut self, client_id: Option<Guid>) {
        self.client_id = client_id;
    }

    /// Records the grant. A grant type is kept only if it is one of `grants`,
    /// and a client ID only as a GUID, because a secret that was sent in their
    /// place has to stay out of the log.
    pub(crate) fn set_grant(
        &mut self,
        form: &Form,
        grants: impl Fn(&str) -> bool,
        client_id: Option<&str>,
    ) {
        self.grant_type = form.get("grant_type").map(|grant| {
            let known = grants(grant);
            if known { grant } else { UNKNOWN_GRANT }.to_owned()
        });
        self.client_id = client_id.and_then(Guid::parse);
        for scope in form.get("scope").unwrap_or_default().split_whitespace() {
            if self.scopes.len() < MOST_SCOPES {
                self.scopes.push(shortened(scope));
            } else {
                add_one(&mut self.omitted_scopes);
            }
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Entry {
    time: String,
    method: String,
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    grant_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id: Option<Guid>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scopes: Vec<String>,
    omitted_scopes: u32,
    correlation_id: Guid,
    parameters: Vec<String>,
    unrecognized_parameters: Vec<String>,
    omitted_parameters: u32,
    invalid_parameters: u32,
    /// Absent when a fault closed the connection.
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    aadsts_code: Option<u32>,
    /// The ID of the fault that applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    fault: Option<Guid>,
}

impl Entry {
    pub(crate) fn new<T: Outcome>(
        request: &Request<'_>,
        parameters: Parameters,
        ids: Ids,
        now: UnixTime,
        outcome: &Result<T, Failure>,
    ) -> Self {
        let failure = outcome.as_ref().err();
        Self {
            time: now.to_rfc3339(),
            method: shortened(request.method),
            path: shortened(request.path),
            grant_type: parameters.grant_type,
            client_id: parameters.client_id,
            scopes: parameters.scopes,
            omitted_scopes: parameters.omitted_scopes,
            correlation_id: ids.correlation,
            parameters: parameters.recognized,
            unrecognized_parameters: parameters.unrecognized,
            omitted_parameters: parameters.omitted,
            invalid_parameters: parameters.invalid,
            status: match outcome {
                Ok(success) => Some(success.status()),
                Err(failure) => failure.status(),
            },
            aadsts_code: failure.and_then(Failure::aadsts_code),
            fault: request.fault.map(AppliedFault::id),
        }
    }
}

/// The newest requests of one tenant, up to a limit.
pub(crate) struct RequestLog {
    entries: VecDeque<Entry>,
    limit: usize,
    dropped: u64,
}

#[derive(Serialize)]
pub(crate) struct RequestLogView<'a> {
    value: &'a VecDeque<Entry>,
    dropped: u64,
}

impl RequestLog {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            limit,
            dropped: 0,
        }
    }

    pub(crate) fn push(&mut self, entry: Entry) {
        self.entries.push_back(entry);
        while self.entries.len() > self.limit {
            self.entries.pop_front();
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.dropped = 0;
    }

    pub(crate) fn view(&self) -> RequestLogView<'_> {
        RequestLogView {
            value: &self.entries,
            dropped: self.dropped,
        }
    }
}
