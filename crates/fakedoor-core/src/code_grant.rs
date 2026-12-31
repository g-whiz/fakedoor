//! The authorization code grant, and what it shares with the refresh token
//! grant.

use std::sync::Arc;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest;
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;

use crate::claims::{AccessToken, Delegator, Grant, Identification, Randomness, Subject};
use crate::client_auth::ClientAuthentication;
use crate::codes::is_code;
use crate::error::{Aadsts, Failure};
use crate::id::ClientId;
use crate::model::{Application, GRAPH_URI, ServicePrincipal};
use crate::permission::MICROSOFT_GRAPH;
use crate::redirect_uri::Platform;
use crate::scope::{Actors, RequestedResource, ScopeRequest};
use crate::session::{Challenge, ChallengeMethod, SignIn, UserGrant};
use crate::tenant::Tenant;
use crate::time::UnixTime;
use crate::token::{
    Issued, IssuedForUser, TokenRequest, asks_for_client_capability, client_info,
    refuse_resource_parameter,
};
use crate::user::User;

/// Exchanges a code for tokens, and uses it up if that succeeds.
pub(crate) fn redeem(tenant: &mut Tenant, request: &TokenRequest<'_>) -> Result<Issued, Failure> {
    let randomness = Randomness::draw_two(&mut tenant.generator);
    let issued = check(tenant, request, randomness)?.store(tenant, request.circumstances.now);
    if let Some(code) = request.form.get("code") {
        tenant.codes.redeem(code);
    }
    Ok(issued)
}

fn check(
    tenant: &Tenant,
    request: &TokenRequest<'_>,
    randomness: [Randomness; 2],
) -> Result<Granted, Failure> {
    let form = request.form;
    let identifier = request.client_id()?;
    let code = form.get("code");
    if code.is_some_and(|code| !is_code(code)) {
        return Err(Aadsts::MalformedRequest.into());
    }
    let code_of = |client| {
        code.and_then(|code| tenant.codes.get(code))
            .filter(|code| code.origin().grant.client == client)
    };
    let client = authenticate(tenant, request, identifier, |client| {
        code_of(client).map(|code| code.origin().grant.platform)
    })?;
    let missing = |parameter| Aadsts::ParameterMissing { parameter };
    code.ok_or(missing("code"))?;
    let redirect_uri = form.get("redirect_uri").ok_or(missing("redirect_uri"))?;
    let authorization = code_of(client.application.app_id)
        .ok_or(Aadsts::InvalidGrant)?
        .authorization(request.circumstances.now)?;
    if redirect_uri != authorization.redirect_uri {
        return Err(Aadsts::WrongReplyAddress {
            actual: redirect_uri.to_owned(),
            provided: authorization.redirect_uri.clone(),
        }
        .into());
    }
    if !is_verified(authorization.challenge.as_ref(), form.get("code_verifier")) {
        return Err(Aadsts::WrongCodeVerifier.into());
    }
    let grant = &authorization.grant;
    let user = user_of(tenant, &grant.sign_in)?;
    let has_capability = asks_for_client_capability(form, tenant)? || authorization.has_capability;
    Redemption {
        requested: requested_scopes(tenant, request, client.application, &grant.scopes)?,
        client,
        user,
        grant,
        source: Source::Code {
            nonce: authorization.nonce.clone(),
        },
        has_capability,
    }
    .issue(tenant, request, randomness)
}

/// The client of a request, after it has proved its identity.
pub(crate) struct AuthenticatedClient<'a> {
    pub(crate) application: &'a Application,
    pub(crate) principal: &'a ServicePrincipal,
    client_auth: ClientAuthentication,
}

/// Checks the client of a request with a code or a refresh token.
///
/// `platform_of` finds the platform of the redirect URI to which the client
/// got its code, if the code or the refresh token belongs to the client.
pub(crate) fn authenticate<'a>(
    tenant: &'a Tenant,
    request: &TokenRequest<'_>,
    identifier: &str,
    platform_of: impl FnOnce(ClientId) -> Option<Platform>,
) -> Result<AuthenticatedClient<'a>, Failure> {
    let (application, principal) = requesting_client(tenant, request, identifier)?;
    if let Some(origin) = request.origin {
        return Err(Aadsts::CrossOriginRedemption {
            origin: origin.to_owned(),
        }
        .into());
    }
    let has_credential = request.client.credential.is_some();
    match (has_credential, platform_of(application.app_id)) {
        (true, Some(Platform::PublicClient)) => Err(Aadsts::CredentialOfPublicClient.into()),
        (false, Some(Platform::PublicClient) | None) => Ok(AuthenticatedClient {
            application,
            principal,
            client_auth: ClientAuthentication::Public,
        }),
        (true, None) | (_, Some(Platform::Web | Platform::Spa)) => {
            prove(tenant, request, identifier, (application, principal))
        }
    }
}

/// Checks the client of a request that needs a credential in every case.
pub(crate) fn authenticate_confidential<'a>(
    tenant: &'a Tenant,
    request: &TokenRequest<'_>,
    identifier: &str,
) -> Result<AuthenticatedClient<'a>, Failure> {
    let client = requesting_client(tenant, request, identifier)?;
    prove(tenant, request, identifier, client)
}

/// Checks the credential of `client`, which `identifier` names.
fn prove<'a>(
    tenant: &Tenant,
    request: &TokenRequest<'_>,
    identifier: &str,
    (application, principal): (&'a Application, &'a ServicePrincipal),
) -> Result<AuthenticatedClient<'a>, Failure> {
    let credential = request
        .client
        .credential
        .as_ref()
        .ok_or(Aadsts::CredentialParameterMissing)?;
    let client_auth =
        credential.check((identifier, application), tenant, &request.circumstances)?;
    Ok(AuthenticatedClient {
        application,
        principal,
        client_auth,
    })
}

/// The client that `identifier` names, in a request without the parameter
/// `resource`.
pub(crate) fn requesting_client<'a>(
    tenant: &'a Tenant,
    request: &TokenRequest<'_>,
    identifier: &str,
) -> Result<(&'a Application, &'a ServicePrincipal), Failure> {
    let client = tenant.client(identifier)?;
    refuse_resource_parameter(request.form)?;
    Ok(client)
}

/// The user who signed in, if a grant from that sign-in still counts.
pub(crate) fn user_of<'a>(tenant: &'a Tenant, sign_in: &SignIn) -> Result<&'a User, Aadsts> {
    let user = tenant.user(sign_in.user).ok().ok_or(Aadsts::UserDisabled)?;
    if let Some(revoked) = user.revocations.since(sign_in.revocations) {
        return Err(Aadsts::GrantRevoked {
            signed_in: sign_in.time,
            revoked,
        });
    }
    tenant.enabled_user(user.id)
}

/// A request for tokens of a user, of which only the scopes are unchecked.
pub(crate) struct Redemption<'a> {
    pub(crate) client: AuthenticatedClient<'a>,
    pub(crate) user: &'a User,
    pub(crate) grant: &'a Arc<UserGrant>,
    pub(crate) requested: ScopeRequest,
    pub(crate) source: Source,
    pub(crate) has_capability: bool,
}

/// What a client sent to get tokens of a user.
pub(crate) enum Source {
    Code {
        /// The parameter of the authorize request.
        nonce: Option<String>,
    },
    RefreshToken,
    /// The access token of a user, which an API got.
    Assertion {
        /// The longest lifetime of the new token, if the old one limits it.
        most_seconds: Option<u32>,
    },
}

/// What a request gets, before the tenant has stored the refresh token.
pub(crate) struct Granted {
    access_token: AccessToken,
    for_user: IssuedForUser,
    /// What the refresh token stands for, if there is one.
    renewable: Option<Arc<UserGrant>>,
}

impl Granted {
    pub(crate) fn store(self, tenant: &mut Tenant, now: UnixTime) -> Issued {
        let refresh_token = self.renewable.map(|grant| {
            tenant
                .refresh_tokens
                .issue(grant, now, &mut tenant.generator)
        });
        Issued {
            access_token: self.access_token,
            for_user: Some(IssuedForUser {
                refresh_token,
                ..self.for_user
            }),
        }
    }
}

impl Redemption<'_> {
    /// Makes the tokens for the first resource of the request.
    pub(crate) fn issue(
        self,
        tenant: &Tenant,
        request: &TokenRequest<'_>,
        [for_access_token, for_id_token]: [Randomness; 2],
    ) -> Result<Granted, Failure> {
        let now = request.circumstances.now;
        let AuthenticatedClient {
            application: client,
            principal,
            client_auth,
        } = self.client;
        let user = self.user;
        let (nonce, is_refresh, most_seconds) = match self.source {
            Source::Code { nonce } => (nonce, false, None),
            Source::RefreshToken => (None, true, None),
            Source::Assertion { most_seconds } => (None, false, most_seconds),
        };
        let actors = Actors {
            client: client.app_id,
            principal: principal.id,
            user: user.id,
        };
        let target = Target::choose(tenant, client, actors, self.requested.resources.first())?;
        let graph_scopes = tenant.granted_scopes(actors, MICROSOFT_GRAPH);
        let delegator = Delegator {
            user,
            sign_in: &self.grant.sign_in,
            graph_scopes: &graph_scopes,
            always_has_oid: self.grant.is_on_behalf_of,
        };
        let is_wanted = |name: &str| {
            graph_scopes.contains(&name)
                && (self.requested.oidc.contains(&name) || self.grant.scopes.oidc.contains(&name))
        };
        let has_id_token = is_wanted("openid");
        tenant.check_claims_mapping(
            target.resource,
            &target.resource.audience(target.identifier),
        )?;
        if has_id_token {
            tenant.check_claims_mapping(client, &client.app_id.to_string())?;
        }
        let id_token = has_id_token.then(|| {
            Identification {
                client,
                delegator,
                roles: tenant.assigned_roles(user.id, client, principal.id),
                nonce,
                wants_auth_time: self.grant.wants_auth_time,
            }
            .issue(tenant, request.v2_issuer.clone(), now, for_id_token)
        });
        let grant = Grant {
            client: client.app_id,
            client_auth,
            subject: Subject::User {
                delegator,
                scopes: target.scopes.join(" "),
            },
            resource: target.resource,
            identifier: target.identifier,
            roles: target.roles(tenant, user),
            has_capability: self.has_capability,
            most_seconds,
        };
        Ok(Granted {
            access_token: grant.issue(tenant, &request.v2_issuer, now, for_access_token),
            for_user: IssuedForUser {
                scope: target.returned_scope,
                refresh_token: None,
                id_token,
                client_info: (request.form.get("client_info") == Some("1"))
                    .then(|| client_info(tenant, user.id.0)),
            },
            renewable: (is_refresh || is_wanted("offline_access")).then(|| Arc::clone(self.grant)),
        })
    }
}

fn is_verified(challenge: Option<&Challenge>, verifier: Option<&str>) -> bool {
    let (Some(challenge), Some(verifier)) = (challenge, verifier) else {
        return challenge.is_none() && verifier.is_none();
    };
    let expected = match challenge.method {
        ChallengeMethod::Plain => verifier.to_owned(),
        ChallengeMethod::S256 => {
            BASE64_URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, verifier.as_bytes()))
        }
    };
    verify_slices_are_equal(expected.as_bytes(), challenge.value.as_bytes()).is_ok()
}

/// The scopes of the token request, or else those of the authorize request.
fn requested_scopes(
    tenant: &Tenant,
    request: &TokenRequest<'_>,
    client: &Application,
    original: &ScopeRequest,
) -> Result<ScopeRequest, Failure> {
    if request.form.is_empty("scope") {
        return Err(Aadsts::EmptyScope.into());
    }
    let Some(scope) = request.form.get("scope") else {
        return Ok(original.clone());
    };
    let requested = ScopeRequest::parse(tenant, client, scope)?;
    if requested.resources.len() > 1 {
        return Err(Aadsts::SeveralResources {
            scope: scope.to_owned(),
        }
        .into());
    }
    Ok(requested)
}

/// The API that the access token is for, and the scopes in it.
struct Target<'a> {
    resource: &'a Application,
    identifier: &'a str,
    /// The names of the granted scopes.
    scopes: Vec<&'a str>,
    /// The value of `scope` in the response.
    returned_scope: String,
}

impl<'a> Target<'a> {
    /// Fails if one of the requested scopes, or every scope, lacks a grant. An
    /// OIDC scope without one has no effect, because client libraries add
    /// these scopes by themselves.
    fn choose(
        tenant: &'a Tenant,
        client: &Application,
        actors: Actors,
        requested: Option<&'a RequestedResource>,
    ) -> Result<Self, Aadsts> {
        let app_id = requested.map_or(MICROSOFT_GRAPH, |requested| requested.app_id);
        let identifier = requested.map_or(GRAPH_URI, |requested| &requested.identifier);
        let consent_missing = || Aadsts::ConsentMissing {
            client: client.app_id,
            client_name: client.display_name.clone(),
        };
        let (resource, principal) =
            tenant
                .resource(&app_id.to_string())
                .ok_or_else(|| Aadsts::ResourceNotFound {
                    name: identifier.to_owned(),
                    tenant: tenant.id,
                })?;
        principal.check_enabled(identifier)?;
        let scopes = tenant.access_token_scopes(actors, resource);
        let named = requested.map_or(&[][..], |requested| &requested.scopes);
        if scopes.is_empty()
            || named
                .iter()
                .any(|named| !scopes.contains(&named.name.as_str()))
        {
            return Err(consent_missing());
        }
        let mut returned: Vec<String> = Vec::new();
        if tenant.is_graph(resource) {
            returned.extend(scopes.iter().map(|&scope| scope.to_owned()));
        } else {
            returned.extend(named.iter().flat_map(|named| named.spellings.clone()));
            let others = scopes
                .iter()
                .filter(|scope| !named.iter().any(|named| named.name == **scope));
            returned.extend(others.map(|scope| format!("{identifier}/{scope}")));
        }
        returned.extend(requested.iter().flat_map(|sent| sent.defaults.clone()));
        Ok(Self {
            resource,
            identifier,
            scopes,
            returned_scope: returned.join(" "),
        })
    }

    fn roles(&self, tenant: &Tenant, user: &User) -> Vec<String> {
        tenant
            .service_principal(self.resource.app_id)
            .map_or_default(|principal| tenant.assigned_roles(user.id, self.resource, principal.id))
    }
}

#[cfg(test)]
mod tests {
    use super::is_verified;
    use crate::session::{Challenge, ChallengeMethod};

    #[test]
    fn verifier_of_the_example_in_rfc_7636_matches_its_challenge() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = |method, value: &str| Challenge {
            method,
            value: value.to_owned(),
        };
        let hashed = challenge(
            ChallengeMethod::S256,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        );
        assert!(is_verified(Some(&hashed), Some(verifier)));
        assert!(!is_verified(Some(&hashed), Some(&hashed.value)));
        assert!(!is_verified(Some(&hashed), None));
        let plain = challenge(ChallengeMethod::Plain, verifier);
        assert!(is_verified(Some(&plain), Some(verifier)));
        assert!(!is_verified(None, Some(verifier)));
    }
}
