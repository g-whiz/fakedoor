//! The parameters of the authorize endpoint and their checks, before anyone
//! signs in.

use crate::error::{Aadsts, Failure, Target};
use crate::form::{Form, words};
use crate::id::{ClientId, ObjectId};
use crate::redirect_uri::Platform;
use crate::return_address::{ResponseMode, ReturnAddress};
use crate::scope::ScopeRequest;
use crate::session::{Challenge, ChallengeMethod};
use crate::tenant::Tenant;
use crate::token::asks_for_client_capability;

pub(super) const PARAMETERS: [&str; 24] = [
    "client_id",
    "redirect_uri",
    "response_type",
    "response_mode",
    "scope",
    "state",
    "nonce",
    "prompt",
    "login_hint",
    "max_age",
    "code_challenge",
    "code_challenge_method",
    "claims",
    "client_info",
    "domain_hint",
    "ui_locales",
    "mkt",
    "sid",
    "instance_aware",
    "client-request-id",
    "x-client-SKU",
    "x-client-VER",
    "x-client-OS",
    "x-client-CPU",
];

/// The length that RFC 7636 allows for a code challenge.
const CHALLENGE_LENGTH: std::ops::RangeInclusive<usize> = 43..=128;

/// A code keeps this value until newer codes displace it.
const LONGEST_NONCE_BYTES: usize = 2 * 1024;

/// The value of `prompt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Prompt {
    Login,
    None,
    Consent,
    SelectAccount,
}

impl Prompt {
    pub(super) fn read(form: &Form) -> Result<Option<Self>, Failure> {
        Ok(Some(match form.get("prompt") {
            None => return Ok(None),
            Some("login") => Self::Login,
            Some("none") => Self::None,
            Some("consent") => Self::Consent,
            Some("select_account") => Self::SelectAccount,
            Some("create") => return Err(unmodelled("prompt 'create'")),
            Some(_) => {
                return Err(Aadsts::UnsupportedValue {
                    parameter: "prompt",
                }
                .into());
            }
        }))
    }
}

/// A client whose redirect URI is known to be safe.
pub(super) struct KnownClient {
    pub(super) id: ClientId,
    pub(super) principal: ObjectId,
    pub(super) auto_approve_user: Option<ObjectId>,
    pub(super) platform: Platform,
    pub(super) address: ReturnAddress,
}

/// The checked parameters that decide what a request gets.
pub(super) struct Details {
    pub(super) max_age: Option<u64>,
    pub(super) challenge: Option<Challenge>,
    pub(super) nonce: Option<String>,
    pub(super) has_capability: bool,
    pub(super) scopes: ScopeRequest,
}

/// Finds the client and its redirect URI.
///
/// The outer error ends the request at once. The inner one waits until the
/// user has signed in.
pub(super) fn find_client(
    tenant: &Tenant,
    form: &Form,
    identifier: &str,
) -> Result<Result<KnownClient, Aadsts>, Failure> {
    tenant.refuse_agent_identity(identifier)?;
    let (application, principal) = match tenant.client(identifier) {
        Ok(found) => found,
        Err(error) => return Ok(Err(error)),
    };
    let requested = form.get("redirect_uri");
    let (uri, platform) = match requested {
        None => match application.redirect_uris.first() {
            Some(first) => first,
            None => {
                return Ok(Err(Aadsts::ParameterMissing {
                    parameter: "redirect_uri",
                }));
            }
        },
        Some(uri) => match application.redirect_uris.platform(uri) {
            Some(platform) => (uri, platform),
            None => {
                return Ok(Err(Aadsts::UnregisteredReplyAddress {
                    reply_address: uri.to_owned(),
                    client: application.app_id,
                }));
            }
        },
    };
    if platform == Platform::Spa {
        return Err(unmodelled("the 'spa' platform of redirect_uri"));
    }
    let state = form.get("state");
    if state.is_some_and(|state| state.contains(['<', '>'])) {
        return Err(unmodelled("state with < or >"));
    }
    let mode = form.get("response_mode").and_then(ResponseMode::parse);
    Ok(Ok(KnownClient {
        id: application.app_id,
        principal: principal.id,
        auto_approve_user: application.auto_approve_user,
        platform,
        address: ReturnAddress {
            uri: uri.to_owned(),
            mode: mode.unwrap_or_default(),
            state: state.map(str::to_owned),
        },
    }))
}

fn unmodelled(feature: impl Into<String>) -> Failure {
    Failure::unmodelled("invalid_request", feature)
}

impl KnownClient {
    /// Sends the failure to the client, with `error` in place of the usual
    /// value. A feature that is not emulated and a disabled API are for the
    /// person who reads the page and not for the client.
    pub(super) fn refuse(
        &self,
        failure: impl Into<Failure>,
        error: Option<&'static str>,
    ) -> Failure {
        match failure.into() {
            failure @ Failure::Aadsts(Aadsts::ResourceDisabled { .. }) => failure.on_page(),
            failure @ (Failure::Aadsts(_) | Failure::Injected(_)) => Failure::Browser {
                failure: Box::new(failure),
                target: Target::Client {
                    address: self.address.clone(),
                    error,
                },
            },
            failure => failure.on_page(),
        }
    }
}

impl Details {
    pub(super) fn read(form: &Form, tenant: &Tenant, identifier: &str) -> Result<Self, Failure> {
        check_response_type(form)?;
        let unsupported = |parameter| Aadsts::UnsupportedValue { parameter };
        if form
            .get("response_mode")
            .is_some_and(|mode| ResponseMode::parse(mode).is_none())
        {
            return Err(unsupported("response_mode").into());
        }
        let prompt = Prompt::read(form)?;
        if prompt == Some(Prompt::SelectAccount) && form.get("login_hint").is_some() {
            return Err(unmodelled("login_hint with prompt 'select_account'"));
        }
        let max_age = read_max_age(form)?;
        let challenge = read_challenge(form)?;
        let nonce = form.get("nonce");
        if nonce.is_some_and(|nonce| nonce.len() > LONGEST_NONCE_BYTES) {
            return Err(Failure::LimitReached {
                reason: format!("`nonce` is longer than {LONGEST_NONCE_BYTES} bytes"),
            });
        }
        let has_capability = asks_for_client_capability(form, tenant)?;
        let scope = form
            .get_text("scope")
            .ok_or(Aadsts::ParameterMissing { parameter: "scope" })?;
        let (client, _) = tenant.client(identifier)?;
        Ok(Self {
            max_age,
            challenge,
            nonce: nonce.map(str::to_owned),
            has_capability,
            scopes: ScopeRequest::parse(tenant, client, scope)?,
        })
    }
}

/// Reads the longest time in seconds since the sign-in that the client accepts.
pub(super) fn read_max_age(form: &Form) -> Result<Option<u64>, Aadsts> {
    match form.get("max_age") {
        None => Ok(None),
        Some(text) if text.bytes().all(|byte| byte.is_ascii_digit()) => {
            Ok(Some(text.parse().unwrap_or(u64::MAX)))
        }
        Some(_) => Err(Aadsts::UnsupportedValue {
            parameter: "max_age",
        }),
    }
}

fn check_response_type(form: &Form) -> Result<(), Failure> {
    let response_type = form.get("response_type").ok_or(Aadsts::ParameterMissing {
        parameter: "response_type",
    })?;
    if response_type == "code" {
        return Ok(());
    }
    let mut parts = words(response_type);
    if parts.any(|part| ["id_token", "token"].contains(&part)) {
        return Err(Failure::unmodelled(
            "unsupported_response_type",
            format!("response_type '{response_type}'"),
        ));
    }
    Err(Aadsts::ResponseTypeNotEnabled {
        response_type: response_type.to_owned(),
    }
    .into())
}

fn read_challenge(form: &Form) -> Result<Option<Challenge>, Aadsts> {
    let method = match form.get("code_challenge_method") {
        None => None,
        Some("plain") => Some(ChallengeMethod::Plain),
        Some("S256") => Some(ChallengeMethod::S256),
        Some(_) => return Err(Aadsts::InvalidChallengeMethod),
    };
    match form.get("code_challenge") {
        Some(value) if CHALLENGE_LENGTH.contains(&value.len()) => Ok(Some(Challenge {
            method: method.unwrap_or(ChallengeMethod::Plain),
            value: value.to_owned(),
        })),
        None if method.is_none() => Ok(None),
        Some(_) | None => Err(Aadsts::InvalidChallengeSize),
    }
}
