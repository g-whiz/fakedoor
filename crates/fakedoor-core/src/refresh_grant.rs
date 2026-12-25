//! The refresh token grant.

use crate::claims::Randomness;
use crate::code_grant::{Granted, Redemption, Source, authenticate, user_of};
use crate::error::{Aadsts, Failure};
use crate::scope::ScopeRequest;
use crate::tenant::Tenant;
use crate::token::{Issued, TokenRequest, asks_for_client_capability};

/// Exchanges a refresh token for new tokens, and leaves it valid.
pub(crate) fn refresh(tenant: &mut Tenant, request: &TokenRequest<'_>) -> Result<Issued, Failure> {
    let randomness = Randomness::draw_two(&mut tenant.generator);
    let granted = check(tenant, request, randomness)?;
    Ok(granted.store(tenant, request.circumstances.now))
}

fn check(
    tenant: &Tenant,
    request: &TokenRequest<'_>,
    randomness: [Randomness; 2],
) -> Result<Granted, Failure> {
    let form = request.form;
    let text = form.get("refresh_token");
    let token_of = |client| {
        text.and_then(|text| tenant.refresh_tokens.get(text))
            .filter(|token| token.grant.client == client)
    };
    let client = authenticate(tenant, request, request.client_id()?, |client| {
        token_of(client).map(|token| token.grant.platform)
    })?;
    text.ok_or(Aadsts::ParameterMissing {
        parameter: "refresh_token",
    })?;
    let token = token_of(client.application.app_id).ok_or(Aadsts::InvalidGrant)?;
    token.check_age(request.circumstances.now)?;
    let grant = &token.grant;
    let user = user_of(tenant, &grant.sign_in)?;
    tenant.check_user_assignment(user, client.application, client.principal)?;
    let has_capability = asks_for_client_capability(form, tenant)?;
    let requested = match form.get_text("scope") {
        Some(scope) => ScopeRequest::parse(tenant, client.application, scope)?,
        None => grant.scopes.clone(),
    };
    Redemption {
        requested,
        client,
        user,
        grant,
        source: Source::RefreshToken,
        has_capability,
    }
    .issue(tenant, request, randomness)
}
