//! Discovery, the key set, and instance discovery.

use serde::Serialize;

use crate::base_url::split_https;
use crate::emulator::{Emulator, require_tenant};
use crate::error::{Aadsts, Failure};
use crate::form::{Form, encode};
use crate::id::TenantId;
use crate::keys::ActiveKey;
use crate::log::Parameters;
use crate::reply::{Body, Outcome, Reply, Request};

/// The OIDC scopes, which name no resource.
pub(crate) const OIDC_SCOPES: [&str; 4] = ["openid", "profile", "email", "offline_access"];

const TENANT_PARAMETERS: [&str; 2] = ["appid", "client-request-id"];
const INSTANCE_PARAMETERS: [&str; 3] =
    ["authorization_endpoint", "api-version", "client-request-id"];

#[derive(Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the fields are those of the discovery document"
)]
struct Discovery {
    token_endpoint: String,
    token_endpoint_auth_methods_supported: [&'static str; 4],
    jwks_uri: String,
    response_modes_supported: [&'static str; 3],
    subject_types_supported: [&'static str; 1],
    id_token_signing_alg_values_supported: [&'static str; 1],
    response_types_supported: [&'static str; 4],
    scopes_supported: [&'static str; 4],
    issuer: String,
    request_uri_parameter_supported: bool,
    userinfo_endpoint: String,
    authorization_endpoint: String,
    device_authorization_endpoint: String,
    http_logout_supported: bool,
    frontchannel_logout_supported: bool,
    end_session_endpoint: String,
    claims_supported: [&'static str; 19],
    kerberos_endpoint: String,
    mtls_endpoint_aliases: TokenEndpointAlias,
    tls_client_certificate_bound_access_tokens: bool,
    tenant_region_scope: &'static str,
    cloud_instance_name: &'static str,
    cloud_graph_host_name: &'static str,
    msgraph_host: String,
    rbac_url: &'static str,
}

#[derive(Serialize)]
struct TokenEndpointAlias {
    token_endpoint: String,
}

#[derive(Serialize)]
struct KeySet<'a> {
    keys: Vec<Key<'a>>,
}

#[derive(Serialize)]
struct Key<'a> {
    kty: &'static str,
    #[serde(rename = "use")]
    usage: &'static str,
    kid: &'a str,
    x5t: &'a str,
    n: &'a str,
    e: &'a str,
    x5c: [&'a str; 1],
    cloud_instance_name: &'static str,
    issuer: String,
}

/// What the documents about a tenant depend on.
struct TenantState {
    id: TenantId,
    active_key: ActiveKey,
}

impl Outcome for TenantState {}

impl Outcome for Instance {}

#[derive(Serialize)]
struct Instance {
    tenant_discovery_endpoint: String,
    #[serde(rename = "api-version")]
    api_version: String,
    metadata: Vec<Cloud>,
}

#[derive(Serialize)]
struct Cloud {
    preferred_network: String,
    preferred_cache: String,
    aliases: Vec<String>,
}

impl Cloud {
    fn new(preferred_network: &str, preferred_cache: &str, aliases: &[&str]) -> Self {
        Self {
            preferred_network: preferred_network.to_owned(),
            preferred_cache: preferred_cache.to_owned(),
            aliases: aliases.iter().map(|&alias| alias.to_owned()).collect(),
        }
    }
}

fn public_clouds() -> Vec<Cloud> {
    vec![
        Cloud::new(
            "login.microsoftonline.com",
            "login.windows.net",
            &[
                "login.microsoftonline.com",
                "login.windows.net",
                "login.microsoft.com",
                "sts.windows.net",
            ],
        ),
        Cloud::new(
            "login.partner.microsoftonline.cn",
            "login.partner.microsoftonline.cn",
            &["login.partner.microsoftonline.cn", "login.chinacloudapi.cn"],
        ),
        Cloud::new(
            "login.microsoftonline.de",
            "login.microsoftonline.de",
            &["login.microsoftonline.de"],
        ),
        Cloud::new(
            "login.microsoftonline.us",
            "login.microsoftonline.us",
            &["login.microsoftonline.us", "login.usgovcloudapi.net"],
        ),
        Cloud::new(
            "login-us.microsoftonline.com",
            "login-us.microsoftonline.com",
            &["login-us.microsoftonline.com"],
        ),
    ]
}

impl Emulator {
    /// Answers `GET /{tenant}/v2.0/.well-known/openid-configuration` with the
    /// `OpenID Connect` discovery document.
    pub(crate) fn discovery(&self, request: &Request<'_>) -> Reply {
        self.tenant_metadata(request, |TenantState { id, .. }| {
            let app_id = request.query.get("appid").map(encode);
            Body::json(&self.discovery_document(id, app_id.as_deref()))
        })
    }

    /// Answers `GET /{tenant}/discovery/v2.0/keys` with the key set, which
    /// holds the public keys that validate a token.
    pub(crate) fn key_set(&self, request: &Request<'_>) -> Reply {
        self.tenant_metadata(request, |TenantState { id, active_key }| {
            let issuer = self.issuer(id);
            Body::json(&KeySet {
                keys: self
                    .keys()
                    .published(active_key)
                    .into_iter()
                    .map(|key| Key {
                        kty: "RSA",
                        usage: "sig",
                        kid: &key.key_id,
                        x5t: &key.key_id,
                        n: &key.modulus,
                        e: &key.exponent,
                        x5c: [&key.certificate],
                        cloud_instance_name: "microsoftonline.com",
                        issuer: issuer.clone(),
                    })
                    .collect(),
            })
        })
    }

    fn tenant_metadata(
        &self,
        request: &Request<'_>,
        body: impl FnOnce(TenantState) -> Body,
    ) -> Reply {
        let mut parameters = Parameters::default();
        parameters.add_names(&request.query, &TENANT_PARAMETERS);
        self.exchange(
            request,
            parameters,
            request.query.get("client-request-id"),
            |tenant, _| {
                let tenant = require_tenant(tenant, request)?;
                if request.query.is_malformed(&TENANT_PARAMETERS) {
                    return Err(Aadsts::MalformedRequest.into());
                }
                Ok(TenantState {
                    id: tenant.id,
                    active_key: tenant.active_key,
                })
            },
        )
        .into_reply(body)
    }

    /// The issuer of version 2.0 tokens.
    pub(crate) fn issuer(&self, tenant: TenantId) -> String {
        format!("{}/{tenant}/v2.0", self.base_url())
    }

    fn discovery_document(&self, tenant: TenantId, app_id: Option<&str>) -> Discovery {
        let base = self.base_url();
        let token_endpoint = format!("{base}/{tenant}/oauth2/v2.0/token");
        let query = app_id.map_or_default(|app_id| format!("?appid={app_id}"));
        Discovery {
            token_endpoint_auth_methods_supported: [
                "client_secret_post",
                "private_key_jwt",
                "client_secret_basic",
                "self_signed_tls_client_auth",
            ],
            jwks_uri: format!("{base}/{tenant}/discovery/v2.0/keys{query}"),
            response_modes_supported: ["query", "fragment", "form_post"],
            subject_types_supported: ["pairwise"],
            id_token_signing_alg_values_supported: ["RS256"],
            response_types_supported: ["code", "id_token", "code id_token", "id_token token"],
            scopes_supported: OIDC_SCOPES,
            issuer: self.issuer(tenant),
            request_uri_parameter_supported: false,
            userinfo_endpoint: format!("{}/oidc/userinfo", self.graph_url()),
            authorization_endpoint: format!("{base}/{tenant}/oauth2/v2.0/authorize"),
            device_authorization_endpoint: format!("{base}/{tenant}/oauth2/v2.0/devicecode"),
            http_logout_supported: true,
            frontchannel_logout_supported: true,
            end_session_endpoint: format!("{base}/{tenant}/oauth2/v2.0/logout"),
            claims_supported: [
                "sub",
                "iss",
                "cloud_instance_name",
                "cloud_instance_host_name",
                "cloud_graph_host_name",
                "msgraph_host",
                "aud",
                "exp",
                "iat",
                "auth_time",
                "acr",
                "nonce",
                "preferred_username",
                "name",
                "tid",
                "ver",
                "at_hash",
                "c_hash",
                "email",
            ],
            kerberos_endpoint: format!("{base}/{tenant}/kerberos"),
            mtls_endpoint_aliases: TokenEndpointAlias {
                token_endpoint: token_endpoint.clone(),
            },
            token_endpoint,
            tls_client_certificate_bound_access_tokens: true,
            tenant_region_scope: "NA",
            cloud_instance_name: "microsoftonline.com",
            cloud_graph_host_name: "graph.windows.net",
            msgraph_host: self.graph_url().authority(),
            rbac_url: "https://pas.windows.net",
        }
    }

    /// Answers `GET /common/discovery/instance`, which tells a client library
    /// which hosts belong together.
    pub(crate) fn instance_discovery(&self, request: &Request<'_>) -> Reply {
        let mut parameters = Parameters::default();
        parameters.add_names(&request.query, &INSTANCE_PARAMETERS);
        self.exchange(
            request,
            parameters,
            request.query.get("client-request-id"),
            |_, _| self.instance(&request.query),
        )
        .into_reply(|instance| Body::json(&instance))
    }

    fn instance(&self, query: &Form) -> Result<Instance, Failure> {
        if query.is_malformed(&INSTANCE_PARAMETERS) {
            return Err(Aadsts::MalformedRequest.into());
        }
        let endpoint = query
            .get("authorization_endpoint")
            .ok_or(Aadsts::ParameterMissing {
                parameter: "authorization_endpoint",
            })?;
        let api_version = query
            .get("api-version")
            .filter(|version| ["1.0", "1.1"].contains(version))
            .ok_or_else(|| Failure::unmodelled("invalid_request", "api-version"))?;
        let (origin, tail) = split_https(endpoint).ok_or(Aadsts::UnknownInstance)?;
        let segment = tail
            .strip_prefix('/')
            .and_then(|path| path.split(['/', '?', '#']).next())
            .filter(|segment| !segment.is_empty())
            .ok_or(Aadsts::UnknownInstance)?;
        let own_host = self.base_url().host();
        let mut metadata = public_clouds();
        let is_listed = |host: &str| {
            metadata
                .iter()
                .any(|cloud| cloud.aliases.iter().any(|alias| alias == host))
        };
        let own_host_is_listed = is_listed(own_host);
        if origin.host() != own_host && !is_listed(origin.host()) {
            return Err(Aadsts::UnknownInstance.into());
        }
        if !own_host_is_listed {
            metadata.insert(0, Cloud::new(own_host, own_host, &[own_host]));
        }
        Ok(Instance {
            tenant_discovery_endpoint: format!(
                "{}/{segment}/v2.0/.well-known/openid-configuration",
                self.base_url()
            ),
            api_version: api_version.to_owned(),
            metadata,
        })
    }
}
