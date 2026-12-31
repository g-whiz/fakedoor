//! Tokens that a test asks for, with any claims.

use std::fmt;

use serde::de::{Error, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

use crate::agent::AgentIdentity;
use crate::claims::{Delegator, Grant, Randomness, Subject, Unsigned};
use crate::client_auth::ClientAuthentication;
use crate::control::ControlError;
use crate::id::{ClientId, Guid, ObjectId};
use crate::keys::{KeyRing, SigningKey};
use crate::model::Application;
use crate::permission::MICROSOFT_GRAPH;
use crate::scope::Actors;
use crate::session::{SignIn, USUAL_ACR};
use crate::tenant::Tenant;
use crate::time::UnixTime;
use crate::user::User;

/// The number by which the facet claims name an agent identity.
const AGENT_IDENTITY: &str = "11";
/// The number by which `xms_sub_fct` names the user account of an agent.
const AGENT_USER: &str = "13";

/// The parties of a token and the changes to its claims.
///
/// `appId`, `resource`, and `userId` mean the same as in a fault.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct MintSpec {
    /// The client ID of an application or of an agent identity.
    app_id: Guid,
    /// The client ID or an Application ID URI of the API.
    resource: String,
    /// The user for whom the client acts.
    user_id: Option<Guid>,
    /// The user account that belongs to the agent identity itself.
    agent_user_id: Option<Guid>,
    /// The signing key, which is the active one by default.
    kid: Option<String>,
    /// The claims to replace, or to remove with `null`.
    claims: Option<Claims>,
}

impl MintSpec {
    /// The key that the test chose, if it did.
    pub(crate) fn key<'a>(
        &self,
        keys: &'a KeyRing,
    ) -> Result<Option<&'a SigningKey>, ControlError> {
        self.kid
            .as_deref()
            .map(|id| {
                keys.find(id)
                    .ok_or_else(|| ControlError::invalid("kid", "no signing key has this ID"))
            })
            .transpose()
    }

    /// Finds for whom the client acts: the user in `userId` or `agentUserId`,
    /// or the client itself without either.
    fn subject<'a>(
        &self,
        tenant: &'a Tenant,
        agent: Option<&AgentIdentity>,
    ) -> Result<MintSubject<'a>, ControlError> {
        let user = |field, id| {
            tenant
                .user(ObjectId(id))
                .ok()
                .ok_or_else(|| ControlError::invalid(field, "no user has this object ID"))
        };
        match (self.user_id, self.agent_user_id) {
            (None, None) => Ok(MintSubject::Client),
            (Some(id), None) => user("userId", id).map(MintSubject::User),
            (None, Some(id)) if agent.is_some() => {
                user("agentUserId", id).map(MintSubject::AgentUser)
            }
            (None, Some(_)) => Err(ControlError::invalid(
                "agentUserId",
                "expected an agent identity in appId",
            )),
            (Some(_), Some(_)) => Err(ControlError::invalid(
                "agentUserId",
                "a token has only one user, and userId is present",
            )),
        }
    }
}

/// For whom the client of a minted token acts.
#[derive(Clone, Copy)]
enum MintSubject<'a> {
    /// The client itself.
    Client,
    User(&'a User),
    /// The user account that belongs to the agent identity itself.
    AgentUser(&'a User),
}

impl<'a> MintSubject<'a> {
    const fn user(self) -> Option<&'a User> {
        match self {
            Self::Client => None,
            Self::User(user) | Self::AgentUser(user) => Some(user),
        }
    }

    /// The claims that a token of `agent` has in addition to or in place of the
    /// usual ones.
    fn agent_claims(self, agent: &AgentIdentity) -> Map<String, Value> {
        let (kind, subject, relation) = match self {
            Self::Client => ("app", Some(AGENT_IDENTITY), Some("7")),
            Self::User(_) => ("user", None, Some("1")),
            Self::AgentUser(_) => ("user", Some(AGENT_USER), None),
        };
        [
            ("idtyp", Some(kind.to_owned())),
            ("oid", self.user().map(|user| user.id.0.to_string())),
            ("xms_par_app_azp", Some(agent.blueprint_app_id.to_string())),
            ("xms_act_fct", Some(AGENT_IDENTITY.to_owned())),
            ("xms_sub_fct", subject.map(str::to_owned)),
            ("xms_idrel", relation.map(str::to_owned)),
        ]
        .into_iter()
        .filter_map(|(name, value)| Some((name.to_owned(), Value::String(value?))))
        .collect()
    }
}

/// The claims that a test asks for, each at most once.
struct Claims(Map<String, Value>);

impl<'de> Deserialize<'de> for Claims {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ClaimsVisitor;

        impl<'de> Visitor<'de> for ClaimsVisitor {
            type Value = Claims;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Claims, A::Error> {
                let mut claims = Map::new();
                while let Some((name, value)) = map.next_entry::<String, Value>()? {
                    if claims.contains_key(&name) {
                        return Err(A::Error::custom(format_args!("duplicate field `{name}`")));
                    }
                    claims.insert(name, value);
                }
                Ok(Claims(claims))
            }
        }

        deserializer.deserialize_map(ClaimsVisitor)
    }
}

/// The object ID of the client, and how it authenticates.
fn client(
    tenant: &Tenant,
    app_id: ClientId,
    agent: Option<&AgentIdentity>,
) -> Result<(ObjectId, ClientAuthentication), ControlError> {
    if let Some(agent) = agent {
        if tenant.application(agent.blueprint_app_id).is_err() {
            return Err(ControlError::invalid(
                "appId",
                "the blueprint of the agent identity is deleted",
            ));
        }
        return Ok((agent.id, ClientAuthentication::Assertion));
    }
    let unknown = || {
        ControlError::invalid(
            "appId",
            "no application with a service principal and no agent identity has this client ID",
        )
    };
    let application = tenant.application(app_id).ok().ok_or_else(unknown)?;
    let principal = tenant.service_principal(app_id).ok().ok_or_else(unknown)?;
    Ok((principal.id, application.usual_authentication()))
}

/// The user of a token, with what a sign-in and grants would add.
struct Delegation<'a> {
    user: &'a User,
    sign_in: SignIn,
    graph_scopes: Vec<&'a str>,
    /// The granted scopes of the resource.
    scopes: Vec<&'a str>,
}

impl<'a> Delegation<'a> {
    fn new(
        tenant: &'a Tenant,
        actors: Actors,
        user: &'a User,
        sign_in: SignIn,
        resource: &Application,
    ) -> Self {
        Self {
            user,
            sign_in,
            graph_scopes: tenant.granted_scopes(actors, MICROSOFT_GRAPH),
            scopes: tenant.access_token_scopes(actors, resource),
        }
    }

    fn subject(&self) -> Subject<'_> {
        Subject::User {
            delegator: Delegator {
                user: self.user,
                sign_in: &self.sign_in,
                graph_scopes: &self.graph_scopes,
                always_has_oid: false,
            },
            scopes: self.scopes.join(" "),
        }
    }
}

/// Makes the token that `spec` describes, with `v2_issuer` as the issuer of
/// version 2.0.
///
/// A token for a user has the scopes that the user granted, and a session that
/// starts now. Without a grant it has no `scp`, which Microsoft Graph would take
/// for a token without a user, so there the test has to choose the claim.
pub(crate) fn mint(
    tenant: &mut Tenant,
    v2_issuer: &str,
    now: UnixTime,
    spec: MintSpec,
) -> Result<Unsigned<Map<String, Value>>, ControlError> {
    let randomness = Randomness::draw(&mut tenant.generator);
    let session_id = tenant.generator.guid();
    let tenant = &*tenant;
    let app_id = ClientId(spec.app_id);
    let agent = tenant.agent_identity(app_id).ok();
    let (principal, client_auth) = client(tenant, app_id, agent)?;
    let (resource, resource_principal) = tenant.resource(&spec.resource).ok_or_else(|| {
        ControlError::invalid(
            "resource",
            "no application with a service principal has this client ID or URI",
        )
    })?;
    let subject = spec.subject(tenant, agent)?;
    let delegation = subject.user().map(|user| {
        let actors = Actors {
            client: app_id,
            principal,
            user: user.id,
        };
        let sign_in = SignIn {
            user: user.id,
            session_id,
            time: now,
            address: None,
            acr: USUAL_ACR,
            methods: user.amr.clone(),
            revocations: user.revocations,
        };
        Delegation::new(tenant, actors, user, sign_in, resource)
    });
    let mut changes = agent.map_or_default(|agent| subject.agent_claims(agent));
    if let Some(Claims(claims)) = spec.claims {
        changes.extend(claims);
    }
    let lacks_scopes = tenant.is_graph(resource)
        && !changes.contains_key("scp")
        && delegation
            .as_ref()
            .is_some_and(|delegation| delegation.scopes.is_empty());
    if lacks_scopes {
        return Err(ControlError::invalid(
            "resource",
            "no scope of Microsoft Graph is granted to the client for this user, and `claims` has no `scp`",
        ));
    }
    let holder = delegation
        .as_ref()
        .map_or(principal, |delegation| delegation.user.id);
    let grant = Grant {
        client: app_id,
        client_auth,
        subject: delegation
            .as_ref()
            .map_or(Subject::Client(principal), Delegation::subject),
        resource,
        identifier: &spec.resource,
        roles: tenant.assigned_roles(holder, resource, resource_principal.id),
        has_capability: false,
        most_seconds: None,
    };
    let token = grant.issue(tenant, v2_issuer, now, randomness);
    Ok(token.with_changes(changes))
}
