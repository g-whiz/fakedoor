//! The token endpoint: its checks before the grant, its response, and the
//! client credentials grant.

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use serde::Serialize;
use serde_json::{Map, Value};

use crate::claims::{AccessToken, Grant, IdToken, Randomness, Subject};
use crate::client_auth::{BasicCredentials, Circumstances, Client};
use crate::code_grant::{self, requesting_client};
use crate::emulator::{Emulator, require_tenant};
use crate::error::{Aadsts, Failure};
use crate::fault::{Endpoint, Traits};
use crate::form::{Form, FormBody, words};
use crate::id::{ClientId, Guid};
use crate::keys::{ActiveKey, KeyRing};
use crate::log::Parameters;
use crate::model::GRAPH_URI;
use crate::on_behalf_of::{self, Trusted, user_in};
use crate::refresh_grant;
use crate::reply::{Body, Outcome, Reply, Request};
use crate::scope::{first_resource, oidc_scope};
use crate::tenant::Tenant;

const PARAMETERS: [&str; 22] = [
    "grant_type",
    "client_id",
    "client_secret",
    "client_assertion",
    "client_assertion_type",
    "code",
    "redirect_uri",
    "code_verifier",
    "refresh_token",
    "assertion",
    "requested_token_use",
    "scope",
    "resource",
    "claims",
    "client_info",
    "requested_token_type",
    "fmi_path",
    "client-request-id",
    "x-client-SKU",
    "x-client-VER",
    "x-client-OS",
    "x-client-CPU",
];

const CLIENT_CREDENTIALS: &str = "client_credentials";
const AUTHORIZATION_CODE: &str = "authorization_code";
const REFRESH_TOKEN: &str = "refresh_token";
pub(crate) const ON_BEHALF_OF: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// The grants that Entra ID has and the emulator does not.
const UNMODELLED_GRANTS: [&str; 3] = [
    "password",
    "device_code",
    "urn:ietf:params:oauth:grant-type:device_code",
];

/// What a request to the token endpoint gets, without the signatures.
pub(crate) struct Issued {
    pub(crate) access_token: AccessToken,
    /// The parts that only a grant for a user has.
    pub(crate) for_user: Option<IssuedForUser>,
}

pub(crate) struct IssuedForUser {
    /// The granted scopes in the form that the client expects.
    pub(crate) scope: String,
    pub(crate) refresh_token: Option<String>,
    pub(crate) id_token: Option<IdToken>,
    pub(crate) client_info: Option<String>,
}

/// The answer of a grant, with the key that was active at the decision.
struct Decided {
    issued: Issued,
    active_key: ActiveKey,
}

impl Outcome for Decided {}

#[derive(Serialize)]
struct TokenResponse {
    token_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    expires_in: u32,
    ext_expires_in: u32,
    access_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_info: Option<String>,
}

/// What the checks of a grant need beside the tenant.
pub(crate) struct TokenRequest<'a> {
    pub(crate) form: &'a Form,
    pub(crate) client: Client<'a>,
    /// The header `Origin`, which a browser sends.
    pub(crate) origin: Option<&'a str>,
    pub(crate) keys: &'a KeyRing,
    pub(crate) v2_issuer: String,
    pub(crate) circumstances: Circumstances,
}

/// Whether Entra ID has the grant, also if the emulator does not.
pub(crate) fn is_known_grant(grant: &str) -> bool {
    [
        CLIENT_CREDENTIALS,
        AUTHORIZATION_CODE,
        REFRESH_TOKEN,
        ON_BEHALF_OF,
    ]
    .contains(&grant)
        || UNMODELLED_GRANTS.contains(&grant)
}

impl<'a> TokenRequest<'a> {
    pub(crate) fn client_id(&self) -> Result<&'a str, Aadsts> {
        self.client.id.ok_or(Aadsts::ParameterMissing {
            parameter: "client_id",
        })
    }
}

/// What a fault is compared with.
pub(crate) fn traits(trusted: Trusted<'_>, body: &FormBody, basic: &BasicCredentials) -> Traits {
    let tenant = trusted.tenant;
    let empty = Form::default();
    let form = body.form(&empty);
    let scope = form.get_text("scope");
    let grant = match form.get("grant_type") {
        Some(AUTHORIZATION_CODE) => form
            .get("code")
            .and_then(|code| tenant.codes.get(code))
            .map(|code| &code.origin().grant),
        Some(REFRESH_TOKEN) => form
            .get("refresh_token")
            .and_then(|text| tenant.refresh_tokens.get(text))
            .map(|token| &token.grant),
        Some(_) | None => None,
    };
    let client = basic.client_id(form).and_then(Guid::parse);
    let is_on_behalf_of = form.get("grant_type") == Some(ON_BEHALF_OF);
    let user = if is_on_behalf_of {
        form.get("assertion")
            .and_then(|assertion| user_in(trusted, client.map(ClientId), assertion))
    } else {
        grant.map(|grant| grant.sign_in.user)
    };
    let resource = match (scope, grant) {
        (Some(scope), _) if is_on_behalf_of || grant.is_some() => {
            Some(first_resource(tenant, scope).to_owned())
        }
        (Some(scope), _) => requested_resource(tenant, scope).ok().map(str::to_owned),
        (None, Some(grant)) => {
            let resource = grant.scopes.resources.first();
            Some(resource.map_or(GRAPH_URI.to_owned(), |resource| resource.app_id.to_string()))
        }
        (None, None) => None,
    };
    Traits {
        grant_type: form.get("grant_type").map(str::to_owned),
        app_id: client,
        user_id: user.map(|user| user.0),
        scope: scope.map(str::to_owned),
        resource,
        ..Traits::of(Endpoint::Token)
    }
}

impl Emulator {
    /// Answers `POST /{tenant}/oauth2/v2.0/token`.
    pub(crate) fn token(
        &self,
        request: &Request<'_>,
        body: &FormBody,
        basic: &BasicCredentials,
        origin: Option<&str>,
    ) -> Reply {
        let empty = Form::default();
        let form = body.form(&empty);
        let mut parameters = Parameters::default();
        parameters.add_names(&request.query, &[]);
        parameters.add_names(form, &PARAMETERS);
        parameters.set_grant(form, is_known_grant, basic.client_id(form));
        self.exchange(
            request,
            parameters,
            form.get("client-request-id"),
            |tenant, now| {
                let tenant = require_tenant(tenant, request)?;
                body.check_received()?;
                if form.is_malformed(&PARAMETERS) || basic.is_malformed() {
                    return Err(Aadsts::MalformedRequest.into());
                }
                let grant = check_grant_type(form)?;
                let request = TokenRequest {
                    form,
                    client: Client::read(form, basic)?,
                    origin,
                    keys: self.keys(),
                    v2_issuer: self.issuer(tenant.id),
                    circumstances: Circumstances {
                        base_url: self.base_url().to_string(),
                        now,
                        real: request.now,
                    },
                };
                tenant.refuse_agent_identity(request.client.id.unwrap_or_default())?;
                let issued = match grant {
                    ModelledGrant::ClientCredentials => client_credentials(tenant, &request),
                    ModelledGrant::AuthorizationCode => code_grant::redeem(tenant, &request),
                    ModelledGrant::RefreshToken => refresh_grant::refresh(tenant, &request),
                    ModelledGrant::OnBehalfOf => on_behalf_of::exchange(tenant, &request),
                }?;
                Ok(Decided {
                    issued,
                    active_key: tenant.active_key,
                })
            },
        )
        .into_reply(|Decided { issued, active_key }| {
            let key = self.keys().signing(active_key);
            let expires_in = issued.access_token.expires_in;
            let mut response = TokenResponse {
                token_type: "Bearer",
                scope: None,
                expires_in,
                ext_expires_in: expires_in,
                access_token: issued.access_token.sign(key),
                refresh_token: None,
                id_token: None,
                client_info: None,
            };
            if let Some(for_user) = issued.for_user {
                response.scope = Some(for_user.scope);
                response.refresh_token = for_user.refresh_token;
                response.id_token = for_user.id_token.map(|token| token.sign(key));
                response.client_info = for_user.client_info;
            }
            Body::json(&response)
        })
    }
}

/// The text of `client_info`, from which MSAL reads who signed in.
pub(crate) fn client_info(tenant: &Tenant, user: Guid) -> String {
    let json = serde_json::json!({"uid": user, "utid": tenant.id}).to_string();
    BASE64_URL_SAFE_NO_PAD.encode(json)
}

#[derive(Clone, Copy)]
enum ModelledGrant {
    ClientCredentials,
    AuthorizationCode,
    RefreshToken,
    OnBehalfOf,
}

fn check_grant_type(form: &Form) -> Result<ModelledGrant, Failure> {
    let grant_type = form.get("grant_type").ok_or(Aadsts::ParameterMissing {
        parameter: "grant_type",
    })?;
    if UNMODELLED_GRANTS.contains(&grant_type) {
        return Err(Failure::unmodelled(
            "unsupported_grant_type",
            format!("grant_type '{grant_type}'"),
        ));
    }
    let grant = match grant_type {
        CLIENT_CREDENTIALS => ModelledGrant::ClientCredentials,
        AUTHORIZATION_CODE => ModelledGrant::AuthorizationCode,
        REFRESH_TOKEN => ModelledGrant::RefreshToken,
        ON_BEHALF_OF => ModelledGrant::OnBehalfOf,
        _ => {
            return Err(Aadsts::UnsupportedGrantType {
                grant_type: grant_type.to_owned(),
            }
            .into());
        }
    };
    if let Some(requested) = form
        .get("requested_token_type")
        .filter(|requested| requested.starts_with("urn:ietf:params:oauth:token-type:saml"))
    {
        return Err(Failure::unmodelled(
            "invalid_request",
            format!("requested_token_type '{requested}'"),
        ));
    }
    if form.get("fmi_path").is_some() {
        return Err(Failure::unmodelled("invalid_request", "fmi_path"));
    }
    Ok(grant)
}

fn client_credentials(tenant: &mut Tenant, request: &TokenRequest<'_>) -> Result<Issued, Failure> {
    let randomness = Randomness::draw(&mut tenant.generator);
    let tenant = &*tenant;
    let form = request.form;
    let identifier = request.client_id()?;
    let credential = request
        .client
        .credential
        .as_ref()
        .ok_or(Aadsts::CredentialMissing)?;
    let scope = form
        .get_text("scope")
        .ok_or(Aadsts::FieldMissing { name: "scope" })?;
    let (client, principal) = requesting_client(tenant, request, identifier)?;
    let client_auth = credential.check((identifier, client), tenant, &request.circumstances)?;
    let has_capability = asks_for_client_capability(form, tenant)?;
    let identifier = requested_resource(tenant, scope)?;
    let (resource, resource_principal) = tenant.known_resource(identifier)?;
    if resource_principal.app_role_assignment_required
        && !tenant.is_assigned(principal.id, resource, resource_principal.id)
    {
        return Err(Aadsts::ClientNotAssigned {
            client: client.app_id,
            client_name: client.display_name.clone(),
            resource: resource.app_id,
            resource_name: resource.display_name.clone(),
        }
        .into());
    }
    tenant.check_claims_mapping(resource, &resource.audience(identifier))?;
    let grant = Grant {
        client: client.app_id,
        client_auth,
        subject: Subject::Client(principal.id),
        resource,
        identifier,
        roles: tenant.assigned_roles(principal.id, resource, resource_principal.id),
        has_capability,
        most_seconds: None,
    };
    Ok(Issued {
        access_token: grant.issue(
            tenant,
            &request.v2_issuer,
            request.circumstances.now,
            randomness,
        ),
        for_user: None,
    })
}

/// Refuses the parameter by which version 1.0 of the endpoint names a resource.
pub(crate) fn refuse_resource_parameter(form: &Form) -> Result<(), Aadsts> {
    match form.get("resource") {
        Some(_) => Err(Aadsts::UnsupportedParameter { name: "resource" }),
        None => Ok(()),
    }
}

/// Whether the parameter `claims` asks for the claim `xms_cc` with the
/// capability `cp1`.
///
/// The only other content that is modelled is a value that a fault returned.
/// It has no effect, so that the retry succeeds. A client library adds its
/// capability to that value and can change the order and the spaces.
pub(crate) fn asks_for_client_capability(form: &Form, tenant: &Tenant) -> Result<bool, Failure> {
    let Some(text) = form.get("claims") else {
        return Ok(false);
    };
    let claims = serde_json::from_str(text)
        .ok()
        .ok_or(Aadsts::MalformedRequest)?;
    let nothing = Value::Object(Map::new());
    let asks = without_client_capability(&claims).is_some_and(|rests| {
        rests
            .iter()
            .any(|rest| *rest == nothing || tenant.has_returned(rest))
    });
    if asks || tenant.has_returned(&claims) {
        Ok(asks)
    } else {
        Err(Failure::unmodelled("invalid_request", "claims"))
    }
}

/// The two values from which a client library can have made `claims` by adding
/// its capability, with and without an empty object for access tokens. The
/// names and the capability match in any case.
fn without_client_capability(claims: &Value) -> Option<[Value; 2]> {
    let find = |object: &Map<String, Value>, wanted: &str| {
        let mut names = object.keys();
        names
            .find(|name| name.eq_ignore_ascii_case(wanted))
            .cloned()
    };
    let mut rest = claims.as_object()?.clone();
    let token_name = find(&rest, "access_token")?;
    let access_token = rest.get_mut(&token_name)?.as_object_mut()?;
    let capability = access_token.remove(&find(access_token, "xms_cc")?)?;
    let capability = capability.to_string().to_ascii_lowercase();
    if capability != r#"{"values":["cp1"]}"# {
        return None;
    }
    let was_alone = access_token.is_empty();
    let with_empty = Value::Object(rest.clone());
    if was_alone {
        rest.remove(&token_name);
    }
    Some([with_empty, Value::Object(rest)])
}

/// The resource of the one `{resource}/.default` in `scope`.
///
/// The OIDC scopes have no effect, because MSAL Go adds them to every request.
fn requested_resource<'a>(tenant: &Tenant, scope: &'a str) -> Result<&'a str, Aadsts> {
    let mut scopes = words(scope).filter(|scope| oidc_scope(tenant, scope).is_none());
    let first = scopes.next().unwrap_or_default();
    if scopes.next().is_some() {
        return Err(Aadsts::InvalidScope {
            scope: scope.to_owned(),
        });
    }
    first
        .strip_suffix("/.default")
        .ok_or_else(|| Aadsts::ScopeWithoutDefault {
            scope: scope.to_owned(),
        })
}
