//! The `UserInfo` endpoint, which describes the user of an access token.

use std::fmt;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::assertion::part;
use crate::emulator::{Emulator, injected_failure};
use crate::error::Failure;
use crate::fault::{Endpoint, Traits};
use crate::graph_token::{GraphClaims, GraphTokenError};
use crate::id::{ClientId, Guid};
use crate::keys::KeyRing;
use crate::log::Parameters;
use crate::reply::{Body, Reply, Request};
use crate::tenant::Tenant;
use crate::time::UnixTime;

/// The access token that a request carries in its header `Authorization`.
#[derive(Default)]
pub struct BearerToken(Option<String>);

impl BearerToken {
    /// Takes the text that follows `Bearer` in the header.
    #[must_use]
    pub const fn new(token: String) -> Self {
        Self(Some(token))
    }

    /// Reads the claims without a check of the signature, only to find the
    /// tenant and the client that they name.
    fn claims(&self) -> Option<Map<String, Value>> {
        part(self.0.as_ref()?.split('.').nth(1)?)
    }

    /// The GUID in the claim `name`, whether or not the token is valid.
    pub(crate) fn named(&self, name: &str) -> Option<Guid> {
        Guid::parse(self.claims()?.get(name)?.as_str()?)
    }

    /// The tenant that the token names, whether or not the token is valid.
    pub(crate) fn tenant(&self) -> Result<Guid, GraphTokenError> {
        let text = self.text().filter(|text| !text.is_empty());
        let text = text.ok_or(GraphTokenError::Missing)?;
        if text.split('.').count() != 3 || self.claims().is_none() {
            return Err(GraphTokenError::Malformed);
        }
        self.named("tid")
            .ok_or(GraphTokenError::InvalidClaim("tid"))
    }

    pub(crate) fn text(&self) -> Option<&str> {
        self.0.as_deref()
    }
}

/// Leaves out the text, because a token is a secret.
impl fmt::Debug for BearerToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BearerToken(..)")
    }
}

impl GraphClaims {
    fn has(&self, wanted: &str) -> bool {
        self.permissions.iter().any(|scope| scope == wanted)
    }

    fn describe(&self, tenant: &Tenant) -> Option<Body> {
        let user = tenant.enabled_user(self.user?).ok()?;
        let profile = self.has("profile").then_some(&user.profile);
        self.has("openid").then(|| {
            Body::json(&Description {
                sub: tenant.subject(user.id, ClientId(self.client)),
                name: profile.and_then(|profile| profile.display_name.as_deref()),
                family_name: profile.and_then(|profile| profile.surname.as_deref()),
                given_name: profile.and_then(|profile| profile.given_name.as_deref()),
                email: user.profile.mail.as_deref().filter(|_| self.has("email")),
            })
        })
    }
}

/// The body of the response. The order of the fields is the order in the JSON,
/// which is that of Entra ID.
#[derive(Serialize)]
struct Description<'a> {
    sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    family_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    given_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<&'a str>,
}

/// The tenant that the token names, or a text that names none.
pub(crate) fn segment(token: &BearerToken) -> String {
    token.tenant().map_or_default(|tenant| tenant.to_string())
}

/// What a fault is compared with.
pub(crate) fn traits(
    tenant: &Tenant,
    keys: &KeyRing,
    token: &BearerToken,
    now: UnixTime,
) -> Traits {
    let claims = GraphClaims::check(tenant, keys, token, now).ok();
    Traits {
        app_id: claims.as_ref().map(|claims| claims.client),
        user_id: claims
            .as_ref()
            .and_then(|claims| claims.user)
            .map(|user| user.0),
        resource: claims.map(|claims| claims.audience),
        ..Traits::of(Endpoint::Userinfo)
    }
}

impl Emulator {
    /// Answers `/oidc/userinfo`, whose path names no tenant.
    pub(crate) fn user_info(&self, request: &Request<'_>, token: &BearerToken) -> Reply {
        let mut parameters = Parameters::default();
        parameters.add_names(&request.query, &["client-request-id"]);
        parameters.set_client(token.named("appid"));
        let client_request_id = request.query.get("client-request-id");
        let segment = segment(token);
        self.exchange_in(
            &segment,
            request,
            parameters,
            client_request_id,
            |tenant, now| {
                if let Some(failure) = injected_failure(request) {
                    return Err(failure);
                }
                tenant
                    .and_then(|tenant| {
                        GraphClaims::check(tenant, self.keys(), token, now)
                            .ok()?
                            .describe(tenant)
                    })
                    .ok_or(Failure::InvalidAccessToken)
            },
        )
        .into_reply(|body| body)
    }
}

#[cfg(test)]
mod tests {
    use super::BearerToken;

    #[test]
    fn debug_output_hides_the_token() {
        let token = BearerToken::new("hunter2".to_owned());
        assert_eq!(format!("{token:?}"), "BearerToken(..)");
    }
}
