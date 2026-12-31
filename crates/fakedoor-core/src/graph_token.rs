//! The check of an access token for Microsoft Graph, which its API and
//! `UserInfo` share.

use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::id::{ClientId, Guid, ObjectId};
use crate::keys::KeyRing;
use crate::permission::MICROSOFT_GRAPH;
use crate::tenant::Tenant;
use crate::time::UnixTime;
use crate::userinfo::BearerToken;

/// Why Microsoft Graph does not accept a token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "each reason has its own answer, so a new one has to break the build of the caller"
)]
pub enum GraphTokenError {
    /// The request has no bearer token, or an empty one.
    Missing,
    /// The token is no JSON Web Token.
    Malformed,
    /// No tenant has the ID in the token.
    UnknownTenant,
    /// No published key of the tenant signed the token.
    InvalidSignature,
    /// The token lacks the claim with this name, or its value has another type.
    InvalidClaim(&'static str),
    /// The token is for another resource.
    InvalidAudience,
    /// Another issuer than that of the tenant issued the token.
    InvalidIssuer,
    /// The token is expired or not valid yet.
    OutsideLifetime,
    /// The client has no service principal in the tenant.
    UnknownClient,
    /// The user is deleted or disabled.
    UnknownUser,
}

/// The claims of a valid access token for Microsoft Graph.
pub(crate) struct GraphClaims {
    /// The name of Microsoft Graph that the token was issued for.
    pub(crate) audience: String,
    pub(crate) client: Guid,
    /// The enabled user in the token. The token of an application without a
    /// user has none.
    pub(crate) user: Option<ObjectId>,
    /// The scopes of a token with a user, or else the app roles.
    pub(crate) permissions: Vec<String>,
}

/// The claims of a token whose signature is valid.
struct Signed(Map<String, Value>);

impl Signed {
    /// The claim `name`, which can be absent. A claim that is `null` counts as
    /// malformed.
    fn optional<T: DeserializeOwned>(
        &mut self,
        name: &'static str,
    ) -> Result<Option<T>, GraphTokenError> {
        let Some(value) = self.0.remove(name) else {
            return Ok(None);
        };
        serde_json::from_value(value)
            .ok()
            .map(Some)
            .ok_or(GraphTokenError::InvalidClaim(name))
    }

    fn required<T: DeserializeOwned>(&mut self, name: &'static str) -> Result<T, GraphTokenError> {
        self.optional(name)?
            .ok_or(GraphTokenError::InvalidClaim(name))
    }
}

impl GraphClaims {
    /// Checks a token at the emulated time `now` in the order of Microsoft
    /// Graph, whose first failure decides the answer, and finds its client and
    /// its user.
    pub(crate) fn check(
        tenant: &Tenant,
        keys: &KeyRing,
        token: &BearerToken,
        now: UnixTime,
    ) -> Result<Self, GraphTokenError> {
        let text = token.text().ok_or(GraphTokenError::Missing)?;
        let claims = keys
            .verify(tenant.active_key, text)
            .ok_or(GraphTokenError::InvalidSignature)?;
        let mut claims = Signed(claims);
        let audience: String = claims.required("aud")?;
        let is_for_graph = tenant
            .resource(&audience)
            .is_some_and(|(resource, _)| tenant.is_graph(resource));
        if !is_for_graph {
            return Err(GraphTokenError::InvalidAudience);
        }
        if claims.required::<String>("iss")? != tenant.v1_issuer() {
            return Err(GraphTokenError::InvalidIssuer);
        }
        let seconds = now.as_seconds_f64();
        let end: f64 = claims.required("exp")?;
        let start: Option<f64> = claims.optional("nbf")?;
        if end <= seconds || start.is_some_and(|start| start > seconds) {
            return Err(GraphTokenError::OutsideLifetime);
        }
        let scopes: Option<String> = claims.optional("scp")?;
        let client = claims.required("appid")?;
        let object = claims.optional("oid")?.map(ObjectId);
        let subject: Option<String> = claims.optional("sub")?;
        let roles = claims.optional("roles")?.unwrap_or_default();
        if !tenant.has_client_principal(ClientId(client)) {
            return Err(GraphTokenError::UnknownClient);
        }
        let (user, permissions) = match scopes {
            Some(scopes) => {
                let user = tenant.user_in_token(object, subject.as_deref(), MICROSOFT_GRAPH);
                let user = user.and_then(|id| tenant.enabled_user(id).ok());
                let user = user.ok_or(GraphTokenError::UnknownUser)?;
                let scopes = scopes.split_whitespace().map(str::to_owned).collect();
                (Some(user.id), scopes)
            }
            None => (None, roles),
        };
        Ok(Self {
            audience,
            client,
            user,
            permissions,
        })
    }
}
