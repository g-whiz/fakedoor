//! The emulated operations, and the faults that apply to them.

use std::borrow::Cow;

use crate::authorize::{self, LoginForm};
use crate::client_auth::BasicCredentials;
use crate::emulator::Emulator;
use crate::fault::{AppliedFault, Endpoint, Traits};
use crate::form::{Form, FormBody};
use crate::id::Guid;
use crate::logout;
use crate::on_behalf_of::Trusted;
use crate::reply::{Reply, Request};
use crate::session::Browser;
use crate::token;
use crate::userinfo::{self, BearerToken};

/// What a request asks of an emulated endpoint.
#[non_exhaustive]
#[derive(Debug)]
pub enum Operation {
    /// `GET /{tenant}/v2.0/.well-known/openid-configuration`.
    Discovery,
    /// `GET /{tenant}/discovery/v2.0/keys`.
    KeySet,
    /// `GET /common/discovery/instance`, which belongs to no tenant.
    InstanceDiscovery,
    /// `GET` or `POST /{tenant}/oauth2/v2.0/authorize`.
    Authorize {
        /// The body of a POST, whose parameters replace those of the query.
        body: Option<FormBody>,
        /// The headers of the browser.
        browser: Browser,
    },
    /// `GET` or `POST /{tenant}/oauth2/v2.0/logout`.
    Logout {
        /// The body of a POST, whose parameters replace those of the query.
        body: Option<FormBody>,
        /// The headers of the browser.
        browser: Browser,
    },
    /// `POST /{tenant}/login`, which receives the forms of the login page and
    /// of the consent page.
    Login {
        /// The body of the request.
        body: FormBody,
        /// The headers of the browser.
        browser: Browser,
    },
    /// `POST /{tenant}/oauth2/v2.0/token`.
    Token {
        /// The body of the request.
        body: FormBody,
        /// The content of the header `Authorization`.
        basic: BasicCredentials,
        /// The header `Origin`.
        origin: Option<String>,
    },
    /// `GET` or `POST /oidc/userinfo`, whose path names no tenant.
    UserInfo {
        /// The access token.
        token: BearerToken,
    },
}

impl Emulator {
    /// Takes the oldest injected fault that matches, and reduces its count.
    ///
    /// The caller waits for [`AppliedFault::delay`] and then passes the fault
    /// in [`Request::fault`] to [`Emulator::answer`]. No lock is held in
    /// between.
    #[must_use]
    pub fn take_fault(&self, request: &Request<'_>, operation: &Operation) -> Option<AppliedFault> {
        let metadata = |endpoint| Traits {
            app_id: request.query.get("appid").and_then(Guid::parse),
            ..Traits::of(endpoint)
        };
        let empty = Form::default();
        let segment = match operation {
            Operation::UserInfo { token } => Cow::Owned(userinfo::segment(token)),
            Operation::Discovery
            | Operation::KeySet
            | Operation::InstanceDiscovery
            | Operation::Authorize { .. }
            | Operation::Logout { .. }
            | Operation::Login { .. }
            | Operation::Token { .. } => Cow::Borrowed(request.tenant),
        };
        self.take_matching_fault(&segment, request, |tenant| {
            let now = tenant.now(request.now);
            Some(match operation {
                Operation::Discovery => metadata(Endpoint::Discovery),
                Operation::KeySet => metadata(Endpoint::Keys),
                Operation::InstanceDiscovery => return None,
                Operation::Authorize { body, browser } => {
                    let form = request.form(body.as_ref(), &empty);
                    authorize::traits(tenant, form, None, browser, now)
                }
                Operation::Logout { browser, .. } => logout::traits(tenant, browser, now),
                Operation::Login { body, browser } => {
                    let form = body.form(&empty);
                    let login = LoginForm::read(form);
                    authorize::traits(tenant, form, login.as_ref().ok(), browser, now)
                }
                Operation::Token { body, basic, .. } => {
                    let trusted = Trusted {
                        tenant,
                        keys: self.keys(),
                        v2_issuer: &self.issuer(tenant.id),
                    };
                    token::traits(trusted, body, basic)
                }
                Operation::UserInfo { token } => userinfo::traits(tenant, self.keys(), token, now),
            })
        })
    }

    /// Answers a request, or carries out the fault that applies to it.
    #[must_use]
    pub fn answer(&self, request: &Request<'_>, operation: &Operation) -> Reply {
        match operation {
            Operation::Discovery => self.discovery(request),
            Operation::KeySet => self.key_set(request),
            Operation::InstanceDiscovery => self.instance_discovery(request),
            Operation::Authorize { body, browser } => {
                self.authorize(request, body.as_ref(), browser)
            }
            Operation::Logout { body, browser } => self.logout(request, body.as_ref(), browser),
            Operation::Login { body, browser } => self.login(request, body, browser),
            Operation::Token {
                body,
                basic,
                origin,
            } => self.token(request, body, basic, origin.as_deref()),
            Operation::UserInfo { token } => self.user_info(request, token),
        }
    }
}
