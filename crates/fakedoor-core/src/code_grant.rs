//! The authorization code grant.

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest;
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;

use crate::claims::{Delegator, Grant, Identification, Randomness, Subject};
use crate::error::{Aadsts, Failure};
use crate::model::{Application, GRAPH_URI};
use crate::permission::MICROSOFT_GRAPH;
use crate::redirect_uri::Platform;
use crate::scope::{Actors, RequestedResource, ScopeRequest};
use crate::session::{Authorization, Challenge, ChallengeMethod, is_code};
use crate::tenant::Tenant;
use crate::token::{
    Issued, IssuedForUser, TokenRequest, asks_for_client_capability, client_info,
    refuse_resource_parameter,
};
use crate::user::User;

/// Exchanges a code for tokens, and uses it up if that succeeds.
pub(crate) fn redeem(tenant: &mut Tenant, request: &TokenRequest<'_>) -> Result<Issued, Failure> {
    let randomness = [
        Randomness::draw(&mut tenant.generator),
        Randomness::draw(&mut tenant.generator),
    ];
    let issued = issue(tenant, request, randomness)?;
    if let Some(code) = request.form.get("code") {
        tenant.sign_ins.redeem(code);
    }
    Ok(issued)
}

fn issue(
    tenant: &Tenant,
    request: &TokenRequest<'_>,
    [for_access_token, for_id_token]: [Randomness; 2],
) -> Result<Issued, Failure> {
    let form = request.form;
    let now = request.circumstances.now;
    let identifier = request.client.id.ok_or(Aadsts::ParameterMissing {
        parameter: "client_id",
    })?;
    let code = form.get("code");
    if code.is_some_and(|code| !is_code(code)) {
        return Err(Aadsts::MalformedRequest.into());
    }
    let (client, principal) = tenant.client(identifier)?;
    refuse_resource_parameter(form)?;
    if let Some(origin) = request.origin {
        return Err(Aadsts::CrossOriginRedemption {
            origin: origin.to_owned(),
        }
        .into());
    }
    let known = code
        .and_then(|code| tenant.sign_ins.code(code))
        .filter(|code| code.origin().client == client.app_id);
    let platform = known.map(|code| code.origin().platform);
    let client_auth = authenticate(tenant, request, (identifier, client), platform)?;
    let missing = |parameter| Aadsts::ParameterMissing { parameter };
    code.ok_or(missing("code"))?;
    let redirect_uri = form.get("redirect_uri").ok_or(missing("redirect_uri"))?;
    let authorization = known.ok_or(Aadsts::InvalidGrant)?.authorization(now)?;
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
    let user = tenant.enabled_user(authorization.sign_in.user)?;
    let has_capability = asks_for_client_capability(form, tenant)? || authorization.has_capability;
    let actors = Actors {
        client: client.app_id,
        principal: principal.id,
        user: user.id,
    };
    let requested = requested_scopes(tenant, request, client, authorization)?;
    let target = Target::choose(tenant, client, actors, requested.resources.first())?;
    let graph_scopes = tenant.granted_scopes(actors, MICROSOFT_GRAPH);
    let delegator = Delegator {
        user,
        sign_in: &authorization.sign_in,
        graph_scopes: &graph_scopes,
    };
    let wants_id_token = graph_scopes.contains(&"openid")
        && (requested.oidc.contains(&"openid")
            || authorization
                .scope
                .split_whitespace()
                .any(|scope| scope == "openid"));
    let id_token = wants_id_token.then(|| {
        Identification {
            client,
            delegator,
            roles: tenant.assigned_roles(user.id, client, principal.id),
            nonce: authorization.nonce.clone(),
            wants_auth_time: authorization.wants_auth_time,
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
        has_capability,
    };
    Ok(Issued {
        access_token: grant.issue(tenant, &request.v2_issuer, now, for_access_token),
        for_user: Some(IssuedForUser {
            scope: target.returned_scope,
            id_token,
            client_info: (form.get("client_info") == Some("1"))
                .then(|| client_info(tenant, user.id.0)),
        }),
    })
}

/// Authenticates the client as the platform of the redirect URI demands, and
/// returns the value of `appidacr` and `azpacr`.
fn authenticate(
    tenant: &Tenant,
    request: &TokenRequest<'_>,
    client: (&str, &Application),
    platform: Option<Platform>,
) -> Result<&'static str, Failure> {
    match (&request.client.credential, platform) {
        (Some(_), Some(Platform::PublicClient)) => Err(Aadsts::CredentialOfPublicClient.into()),
        (Some(credential), _) => credential.check(client, tenant, &request.circumstances),
        (None, Some(Platform::PublicClient) | None) => Ok("0"),
        (None, Some(Platform::Web | Platform::Spa)) => {
            Err(Aadsts::CredentialParameterMissing.into())
        }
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
    authorization: &Authorization,
) -> Result<ScopeRequest, Failure> {
    if request.form.is_empty("scope") {
        return Err(Aadsts::EmptyScope.into());
    }
    let Some(scope) = request.form.get("scope") else {
        return ScopeRequest::parse(tenant, client, &authorization.scope);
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
        let (resource, _) = tenant.known_resource(&app_id.to_string())?;
        let mut scopes = tenant.granted_scopes(actors, app_id);
        scopes.retain(|scope| !(tenant.is_graph(resource) && *scope == "offline_access"));
        let names = requested.map_or(&[][..], |requested| &requested.names);
        if scopes.is_empty() || names.iter().any(|name| !scopes.contains(&name.as_str())) {
            return Err(consent_missing());
        }
        let mut returned: Vec<String> = Vec::new();
        if tenant.is_graph(resource) {
            returned.extend(scopes.iter().map(|&scope| scope.to_owned()));
        } else {
            returned.extend(requested.iter().flat_map(|sent| sent.as_sent.clone()));
            let others = scopes
                .iter()
                .filter(|scope| !names.iter().any(|name| name == *scope));
            returned.extend(others.map(|scope| format!("{identifier}/{scope}")));
        }
        returned.extend(requested.and_then(|sent| sent.default.clone()));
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
