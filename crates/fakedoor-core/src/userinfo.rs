//! The `UserInfo` endpoint, which describes the user of an access token.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::assertion::part;
use crate::emulator::{Emulator, injected_failure};
use crate::error::Failure;
use crate::fault::{Endpoint, Traits};
use crate::id::{ClientId, Guid, ObjectId};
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
    fn peek(&self) -> Option<Origin> {
        part(self.0.as_ref()?.split('.').nth(1)?)
    }
}

/// Leaves out the text, because a token is a secret.
impl fmt::Debug for BearerToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BearerToken(..)")
    }
}

/// The claims that say where a token comes from.
#[derive(Deserialize)]
struct Origin {
    tid: Guid,
    appid: Option<Guid>,
}

/// The claims of an access token for Microsoft Graph that the endpoint reads.
#[derive(Deserialize)]
struct GraphClaims {
    aud: String,
    iss: String,
    /// A number of seconds, which can have a fraction, as `nbf` can.
    exp: f64,
    nbf: Option<f64>,
    appid: Guid,
    oid: Guid,
    /// Absent in the token of an application without a user.
    #[serde(default)]
    scp: String,
}

impl GraphClaims {
    /// Reads a token that is valid at `now`.
    fn read(tenant: &Tenant, keys: &KeyRing, token: &BearerToken, now: UnixTime) -> Option<Self> {
        let claims: Self = keys.verify(tenant.active_key, token.0.as_ref()?)?;
        let (resource, _) = tenant.resource(&claims.aud)?;
        let seconds = now.as_seconds_f64();
        let is_valid = tenant.is_graph(resource)
            && claims.iss == tenant.v1_issuer()
            && claims.exp > seconds
            && claims.nbf.is_none_or(|start| start <= seconds);
        is_valid.then_some(claims)
    }

    fn has(&self, wanted: &str) -> bool {
        self.scp.split(' ').any(|scope| scope == wanted)
    }

    fn describe(&self, tenant: &Tenant) -> Option<Body> {
        let user = tenant.enabled_user(ObjectId(self.oid)).ok()?;
        let profile = self.has("profile").then_some(&user.profile);
        self.has("openid").then(|| {
            Body::json(&Description {
                sub: tenant.subject(user.id, ClientId(self.appid)),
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
    token.peek().map_or_default(|origin| origin.tid.to_string())
}

/// What a fault is compared with.
pub(crate) fn traits(
    tenant: &Tenant,
    keys: &KeyRing,
    token: &BearerToken,
    now: UnixTime,
) -> Traits {
    let claims = GraphClaims::read(tenant, keys, token, now);
    Traits {
        app_id: claims.as_ref().map(|claims| claims.appid),
        user_id: claims.as_ref().map(|claims| claims.oid),
        resource: claims.map(|claims| claims.aud),
        ..Traits::of(Endpoint::Userinfo)
    }
}

impl Emulator {
    /// Answers `/oidc/userinfo`, whose path names no tenant.
    pub(crate) fn user_info(&self, request: &Request<'_>, token: &BearerToken) -> Reply {
        let mut parameters = Parameters::default();
        parameters.add_names(&request.query, &["client-request-id"]);
        let client = token.peek().and_then(|origin| origin.appid);
        parameters.set_client(client);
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
                        GraphClaims::read(tenant, self.keys(), token, now)?.describe(tenant)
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
