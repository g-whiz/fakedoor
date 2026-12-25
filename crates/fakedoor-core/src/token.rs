//! The token endpoint: the client credentials grant and its access tokens.

use std::fmt;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use serde::Serialize;
use serde_json::Value;

use crate::assertion::{Assertion, Expected};
use crate::emulator::{Emulator, require_tenant};
use crate::error::{Aadsts, Failure};
use crate::fault::{Endpoint, Traits};
use crate::form::{Form, decode};
use crate::id::{ClientId, Guid, ObjectId, TenantId};
use crate::log::Parameters;
use crate::metadata::OIDC_SCOPES;
use crate::model::{Application, OptionalClaimName, SecretCheck, ServicePrincipal, TokenVersion};
use crate::reply::{Body, Reply, Request};
use crate::tenant::Tenant;
use crate::time::UnixTime;

/// Entra ID dates a token this many seconds before it issues it.
const BACKDATED_SECONDS: u64 = 300;
const RANDOM_LIFETIME_SECONDS: std::ops::RangeInclusive<u32> = 3600..=5400;

const PARAMETERS: [&str; 16] = [
    "grant_type",
    "client_id",
    "client_secret",
    "client_assertion",
    "client_assertion_type",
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

const MODELLED_GRANT: &str = "client_credentials";

/// The grants that Entra ID has and the emulator does not.
const UNMODELLED_GRANTS: [&str; 6] = [
    "authorization_code",
    "refresh_token",
    "password",
    "device_code",
    "urn:ietf:params:oauth:grant-type:device_code",
    "urn:ietf:params:oauth:grant-type:jwt-bearer",
];

/// The body of a request to the token endpoint.
#[derive(Debug)]
#[expect(
    clippy::exhaustive_enums,
    reason = "these are all outcomes of reading a body with a limit"
)]
pub enum TokenBody {
    /// A body with the content type `application/x-www-form-urlencoded`.
    Form(Form),
    /// No body, or one with another content type.
    Other,
    /// A body that exceeds the limit of the server.
    TooLarge,
    /// A body that did not arrive in time.
    TimedOut,
    /// A body that the client cut off or framed wrongly.
    Interrupted,
}

/// Client credentials in the form of HTTP Basic authentication.
#[derive(Default)]
pub struct BasicCredentials(Basic);

#[derive(Default)]
enum Basic {
    #[default]
    Absent,
    Malformed,
    Present {
        client_id: String,
        secret: String,
    },
}

impl BasicCredentials {
    /// Decodes the base64 text that follows `Basic` in the header
    /// `Authorization`, whose two halves are form-encoded.
    #[must_use]
    pub fn parse(encoded: &str) -> Self {
        let pair = BASE64_STANDARD.decode(encoded).ok().and_then(|decoded| {
            let colon = decoded.iter().position(|byte| *byte == b':')?;
            let (client_id, secret) = decoded.split_at_checked(colon)?;
            Some((decode(client_id)?, decode(secret.strip_prefix(b":")?)?))
        });
        Self(match pair {
            Some((client_id, secret)) => Basic::Present { client_id, secret },
            None => Basic::Malformed,
        })
    }
}

impl fmt::Debug for BasicCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self.0 {
            Basic::Absent => "BasicCredentials(absent)",
            Basic::Malformed => "BasicCredentials(malformed)",
            Basic::Present { .. } => "BasicCredentials(..)",
        })
    }
}

/// The one credential of a request.
enum Credential<'a> {
    Secret(&'a str),
    Assertion(Assertion<'a>),
}

/// The client ID and the credential of a request.
struct Client<'a> {
    id: Option<&'a str>,
    credential: Option<Credential<'a>>,
}

/// The addresses and the times that decide a request.
struct Context {
    base_url: String,
    v2_issuer: String,
    /// The emulated time of the tenant.
    now: UnixTime,
    /// The real time.
    real: UnixTime,
}

/// A checked request for client credentials.
struct Grant {
    claims: AccessTokenClaims,
    expires_in: u32,
    version: TokenVersion,
    nonce: Option<String>,
}

#[derive(Serialize)]
struct TokenResponse {
    token_type: &'static str,
    expires_in: u32,
    ext_expires_in: u32,
    access_token: String,
}

/// The claims of an app-only access token, of which each version has its own
/// subset.
#[derive(Serialize)]
struct AccessTokenClaims {
    aud: String,
    iss: String,
    iat: u64,
    nbf: u64,
    exp: u64,
    aio: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    appid: Option<ClientId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    appidacr: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    azp: Option<ClientId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    azpacr: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idtyp: Option<&'static str>,
    oid: ObjectId,
    rh: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    roles: Vec<String>,
    sub: ObjectId,
    tid: TenantId,
    uti: String,
    ver: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    xms_cc: Option<[&'static str; 1]>,
}

/// Whether Entra ID has the grant, also if the emulator does not.
pub(crate) fn is_known_grant(grant: &str) -> bool {
    grant == MODELLED_GRANT || UNMODELLED_GRANTS.contains(&grant)
}

impl TokenBody {
    /// The parameters, or `empty` for a body that holds none.
    fn form<'a>(&'a self, empty: &'a Form) -> &'a Form {
        match self {
            Self::Form(form) => form,
            Self::Other | Self::TooLarge | Self::TimedOut | Self::Interrupted => empty,
        }
    }

    /// What a fault is compared with.
    pub(crate) fn traits<'a>(&'a self, basic: &'a BasicCredentials, empty: &'a Form) -> Traits<'a> {
        let form = self.form(empty);
        let scope = form.get("scope");
        Traits {
            endpoint: Endpoint::Token,
            grant_type: form.get("grant_type"),
            app_id: basic.client_id(form).and_then(Guid::parse),
            scope,
            resource: scope.and_then(|scope| requested_resource(scope).ok()),
        }
    }
}

impl BasicCredentials {
    /// The client ID in the body, or else the one in the header.
    fn client_id<'a>(&'a self, form: &'a Form) -> Option<&'a str> {
        form.get("client_id").or(match &self.0 {
            Basic::Present { client_id, .. } => Some(client_id),
            Basic::Absent | Basic::Malformed => None,
        })
    }
}

impl Emulator {
    /// Answers `POST /{tenant}/oauth2/v2.0/token`.
    pub(crate) fn token(
        &self,
        request: &Request<'_>,
        body: &TokenBody,
        basic: &BasicCredentials,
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
                match body {
                    TokenBody::Form(_) | TokenBody::Other => {}
                    TokenBody::TooLarge => return Err(Failure::BodyTooLarge),
                    TokenBody::TimedOut => return Err(Failure::BodyTimedOut),
                    TokenBody::Interrupted => return Err(Failure::BodyInterrupted),
                }
                if form.is_malformed(&PARAMETERS) || matches!(basic.0, Basic::Malformed) {
                    return Err(Aadsts::MalformedRequest.into());
                }
                check_grant_type(form)?;
                let client = read_client(form, &basic.0)?;
                let context = Context {
                    base_url: self.base_url().to_string(),
                    v2_issuer: self.issuer(tenant.id),
                    now,
                    real: request.now,
                };
                client_credentials(tenant, form, &client, context)
            },
        )
        .into_reply(|grant| {
            let access_token = self.keys().active().sign(
                &grant.claims,
                grant.version == TokenVersion::V1,
                grant.nonce.as_deref(),
            );
            Body::json(&TokenResponse {
                token_type: "Bearer",
                expires_in: grant.expires_in,
                ext_expires_in: grant.expires_in,
                access_token,
            })
        })
    }
}

fn check_grant_type(form: &Form) -> Result<(), Failure> {
    let grant_type = form.get("grant_type").ok_or(Aadsts::ParameterMissing {
        parameter: "grant_type",
    })?;
    if UNMODELLED_GRANTS.contains(&grant_type) {
        return Err(Failure::unmodelled(
            "unsupported_grant_type",
            format!("grant_type '{grant_type}'"),
        ));
    }
    if grant_type != MODELLED_GRANT {
        return Err(Aadsts::UnsupportedGrantType {
            grant_type: grant_type.to_owned(),
        }
        .into());
    }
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
    Ok(())
}

/// Reads the client ID and the one credential of a request.
fn read_client<'a>(form: &'a Form, basic: &'a Basic) -> Result<Client<'a>, Failure> {
    let mut id = form.get("client_id");
    let mut secret = form.get("client_secret");
    if let Basic::Present {
        client_id,
        secret: basic_secret,
    } = basic
    {
        let present = |text: &'a str| (!text.is_empty()).then_some(text);
        let basic_id = present(client_id);
        if id.is_some() && basic_id.is_some() && id != basic_id {
            return Err(Failure::unmodelled(
                "invalid_request",
                "client_id with another value than HTTP Basic",
            ));
        }
        let basic_secret = present(basic_secret);
        if basic_secret.is_some() && secret.is_some() {
            return Err(two_methods());
        }
        id = id.or(basic_id);
        secret = secret.or(basic_secret);
    }
    let assertion = form.get("client_assertion").map(|token| Assertion {
        token,
        kind: form.get("client_assertion_type"),
    });
    let credential = match (secret, assertion) {
        (Some(_), Some(_)) => return Err(two_methods()),
        (Some(secret), None) => Some(Credential::Secret(secret)),
        (None, assertion) => assertion.map(Credential::Assertion),
    };
    Ok(Client { id, credential })
}

fn two_methods() -> Failure {
    Failure::unmodelled(
        "invalid_request",
        "two methods of client authentication in one request",
    )
}

fn client_credentials(
    tenant: &mut Tenant,
    form: &Form,
    client: &Client<'_>,
    context: Context,
) -> Result<Grant, Failure> {
    let identifier = client.id.ok_or(Aadsts::ParameterMissing {
        parameter: "client_id",
    })?;
    let credential = client
        .credential
        .as_ref()
        .ok_or(Aadsts::CredentialMissing)?;
    let scope = form
        .get("scope")
        .ok_or(Aadsts::FieldMissing { name: "scope" })?;
    let application = Guid::parse(identifier)
        .and_then(|id| tenant.application(ClientId(id)).ok())
        .ok_or_else(|| Aadsts::ApplicationNotFound {
            identifier: identifier.to_owned(),
            tenant: tenant.id,
        })?;
    let principal = tenant.service_principal(application.app_id).ok().ok_or(
        Aadsts::ServicePrincipalMissing {
            client: application.app_id,
            tenant: tenant.id,
        },
    )?;
    if form.get("resource").is_some() {
        return Err(Aadsts::UnsupportedParameter { name: "resource" }.into());
    }
    let client_auth = match credential {
        Credential::Secret(secret) => {
            check_secret(application, secret, context.now)?;
            "1"
        }
        Credential::Assertion(assertion) => {
            assertion.check(&Expected {
                application,
                is_audience: &|audience| is_token_endpoint(audience, &context.base_url, tenant),
                real: context.real,
            })?;
            "2"
        }
    };
    let wants_capability = asks_for_client_capability(form, tenant)?;
    let identifier = requested_resource(scope)?;
    let (resource, resource_principal) =
        tenant
            .resource(identifier)
            .ok_or_else(|| Aadsts::ResourceNotFound {
                name: identifier.to_owned(),
                tenant: tenant.id,
            })?;
    let roles = tenant.assigned_roles(principal.id, resource, resource_principal.id);
    if roles.is_empty() && resource_principal.app_role_assignment_required {
        return Err(Aadsts::ClientNotAssigned {
            client: application.app_id,
            client_name: application.display_name.clone(),
            resource: resource.app_id,
            resource_name: resource.display_name.clone(),
        }
        .into());
    }
    let token = Token {
        client: application.app_id,
        client_auth,
        principal: *principal,
        audience: match resource.token_version {
            TokenVersion::V1 => identifier.to_owned(),
            TokenVersion::V2 => resource.app_id.to_string(),
        },
        version: resource.token_version,
        idtyp: resource.wants_claim(OptionalClaimName::Idtyp),
        xms_cc: wants_capability && resource.wants_claim(OptionalClaimName::XmsCc),
        roles,
        lifetime: resource.token_lifetime_seconds,
        for_graph: tenant.is_graph(resource),
    };
    Ok(token.into_grant(tenant, context.v2_issuer, context.now))
}

fn check_secret(application: &Application, secret: &str, now: UnixTime) -> Result<(), Aadsts> {
    let client = application.app_id;
    match application.check_secret(secret, now) {
        SecretCheck::Valid => Ok(()),
        SecretCheck::Expired => Err(Aadsts::SecretExpired { client }),
        SecretCheck::Wrong => Err(Aadsts::WrongSecret { client }),
        SecretCheck::NothingConfigured => Err(Aadsts::NoConfiguredKeys),
    }
}

/// Whether `audience` is the address of the token endpoint under the GUID or a
/// domain of `tenant`.
fn is_token_endpoint(audience: &str, base_url: &str, tenant: &Tenant) -> bool {
    audience
        .strip_prefix(base_url)
        .and_then(|path| path.strip_prefix('/'))
        .and_then(|path| path.strip_suffix("/oauth2/v2.0/token"))
        .is_some_and(|segment| tenant.is_named(segment))
}

/// Whether the parameter `claims` asks for the claim `xms_cc` with the
/// capability `cp1`.
///
/// The only other content that is modelled is a value that a fault returned.
/// It has no effect, so that the retry succeeds. A client library adds its
/// capability to that value and can change the order and the spaces.
fn asks_for_client_capability(form: &Form, tenant: &Tenant) -> Result<bool, Failure> {
    let Some(text) = form.get("claims") else {
        return Ok(false);
    };
    let lowercase = |text: &str| serde_json::from_str::<Value>(&text.to_ascii_lowercase()).ok();
    let capability = serde_json::json!({"values": ["cp1"]});
    let mut claims: Value = serde_json::from_str(text)
        .ok()
        .ok_or(Aadsts::MalformedRequest)?;
    if lowercase(text) == Some(serde_json::json!({"access_token": {"xms_cc": capability}})) {
        return Ok(true);
    }
    if tenant.has_returned(&claims) {
        return Ok(false);
    }
    let unmodelled = || Failure::unmodelled("invalid_request", "claims");
    let access_token = claims
        .get_mut("access_token")
        .and_then(Value::as_object_mut)
        .ok_or_else(unmodelled)?;
    let added = access_token.remove("xms_cc").ok_or_else(unmodelled)?;
    let was_alone = access_token.is_empty();
    let mut is_known = tenant.has_returned(&claims);
    if was_alone && let Some(claims) = claims.as_object_mut() {
        claims.remove("access_token");
        is_known = is_known || tenant.has_returned(&Value::Object(claims.clone()));
    }
    if lowercase(&added.to_string()) == Some(capability) && is_known {
        Ok(true)
    } else {
        Err(unmodelled())
    }
}

/// The resource of the one `{resource}/.default` in `scope`.
///
/// The OIDC scopes have no effect, because MSAL Go adds them to every request.
fn requested_resource(scope: &str) -> Result<&str, Aadsts> {
    let mut scopes = scope
        .split_whitespace()
        .filter(|name| !OIDC_SCOPES.contains(name));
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

/// The decisions about an app-only access token, without its random values.
struct Token {
    client: ClientId,
    /// The value of `appidacr` and `azpacr`.
    client_auth: &'static str,
    principal: ServicePrincipal,
    audience: String,
    version: TokenVersion,
    idtyp: bool,
    xms_cc: bool,
    roles: Vec<String>,
    lifetime: Option<u32>,
    for_graph: bool,
}

impl Token {
    fn into_grant(self, tenant: &mut Tenant, v2_issuer: String, now: UnixTime) -> Grant {
        let v1 = self.version == TokenVersion::V1;
        let iss = match self.version {
            TokenVersion::V1 => tenant
                .settings
                .v1_issuer
                .clone()
                .unwrap_or_else(|| format!("https://sts.windows.net/{}/", tenant.id)),
            TokenVersion::V2 => v2_issuer,
        };
        let expires_in = self
            .lifetime
            .unwrap_or_else(|| tenant.generator.number(&RANDOM_LIFETIME_SECONDS));
        let issued = now.as_seconds().saturating_sub(BACKDATED_SECONDS);
        Grant {
            claims: AccessTokenClaims {
                aud: self.audience,
                idp: v1.then(|| iss.clone()),
                iss,
                iat: issued,
                nbf: issued,
                exp: now.as_seconds().saturating_add(u64::from(expires_in)),
                aio: tenant.generator.text::<32>(),
                appid: v1.then_some(self.client),
                appidacr: v1.then_some(self.client_auth),
                azp: (!v1).then_some(self.client),
                azpacr: (!v1).then_some(self.client_auth),
                idtyp: self.idtyp.then_some("app"),
                oid: self.principal.id,
                rh: tenant.generator.text::<32>(),
                roles: self.roles,
                sub: self.principal.id,
                tid: tenant.id,
                uti: tenant.generator.text::<16>(),
                ver: if v1 { "1.0" } else { "2.0" },
                xms_cc: self.xms_cc.then_some(["cp1"]),
            },
            expires_in,
            version: self.version,
            nonce: self.for_graph.then(|| tenant.generator.text::<32>()),
        }
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use base64::prelude::BASE64_STANDARD;
    use proptest::prelude::*;

    use super::{Basic, BasicCredentials};

    #[test]
    fn debug_output_hides_basic_credentials() {
        let basic = BasicCredentials::parse(&BASE64_STANDARD.encode("client:hunter2"));
        assert_eq!(format!("{basic:?}"), "BasicCredentials(..)");
    }

    #[test]
    fn corrupt_basic_credentials_are_malformed() {
        for encoded in [
            "",
            "?",
            "Y2xpZW50",
            "Y2xpZW50OnNlY3JldA",
            "Y2xpZW50OiV6eg==",
        ] {
            let basic = BasicCredentials::parse(encoded);
            assert!(matches!(basic.0, Basic::Malformed), "{encoded}");
        }
    }

    proptest! {
        #[test]
        fn arbitrary_basic_credentials_never_panic(text: String) {
            drop(BasicCredentials::parse(&text));
        }
    }
}
