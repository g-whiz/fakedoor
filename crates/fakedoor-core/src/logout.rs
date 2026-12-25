//! The logout endpoint.

use crate::emulator::{Emulator, injected_failure, require_tenant};
use crate::error::{Aadsts, Failure};
use crate::fault::{Endpoint, Traits};
use crate::form::{Form, FormBody};
use crate::log::Parameters;
use crate::page::SignedOutPage;
use crate::reply::{Body, Reply, Request};
use crate::return_address::with_query;
use crate::session::Browser;
use crate::tenant::Tenant;
use crate::time::UnixTime;

const PARAMETERS: [&str; 5] = [
    "post_logout_redirect_uri",
    "state",
    "logout_hint",
    "id_token_hint",
    "client-request-id",
];

/// What a fault is compared with.
pub(crate) fn traits(tenant: &Tenant, browser: &Browser, now: UnixTime) -> Traits {
    let sign_in = tenant.sign_ins.current(tenant.id, browser, now);
    Traits {
        user_id: sign_in.map(|sign_in| sign_in.user.0),
        ..Traits::of(Endpoint::Logout)
    }
}

impl Emulator {
    /// Answers `/{tenant}/oauth2/v2.0/logout`, with `body` for a POST.
    pub(crate) fn logout(
        &self,
        request: &Request<'_>,
        body: Option<&FormBody>,
        browser: &Browser,
    ) -> Reply {
        let empty = Form::default();
        let form = request.form(body, &empty);
        let parameters = Parameters::of_query_and_body(request, body, &PARAMETERS);
        self.exchange_in(
            request.tenant,
            request,
            parameters,
            form.get("client-request-id"),
            |tenant, now| {
                check(tenant, request, body, form)
                    .map(|tenant| end_session(tenant, form, browser, now))
                    .map_err(Failure::on_page)
            },
        )
        .into_reply(|body| body)
    }
}

/// The tenant of a request that can end a session.
fn check<'a>(
    tenant: Option<&'a mut Tenant>,
    request: &Request<'_>,
    body: Option<&FormBody>,
    form: &Form,
) -> Result<&'a mut Tenant, Failure> {
    let tenant = require_tenant(tenant, request)?;
    if let Some(failure) = injected_failure(request) {
        return Err(failure);
    }
    body.map_or(Ok(()), FormBody::check_received)?;
    if form.is_malformed(&PARAMETERS) || matches!(body, Some(FormBody::Other)) {
        return Err(Aadsts::MalformedRequest.into());
    }
    Ok(tenant)
}

/// Ends the session of the browser, unless `logout_hint` is not the claim
/// `login_hint` of its user.
fn end_session(tenant: &mut Tenant, form: &Form, browser: &Browser, now: UnixTime) -> Body {
    let page = |keeps_session| Body::SignedOutPage(SignedOutPage { keeps_session });
    let Some(sign_in) = tenant.sign_ins.current(tenant.id, browser, now) else {
        return page(false);
    };
    let is_of_another_user = form.get("logout_hint").is_some_and(|hint| {
        tenant
            .user(sign_in.user)
            .is_ok_and(|user| user.login_hint() != hint)
    });
    if is_of_another_user {
        return page(true);
    }
    tenant.sign_ins.end(tenant.id, browser);
    let address = form
        .get("post_logout_redirect_uri")
        .filter(|address| tenant.has_redirect_uri(address));
    let Some(address) = address else {
        return page(false);
    };
    Body::Redirect(match form.get("state") {
        Some(state) => with_query(address, &[("state", state)]),
        None => address.to_owned(),
    })
}
