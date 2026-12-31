//! The authorize endpoint, and the forms of the login page and the consent
//! page, which continue its requests.

mod parameters;

use std::net::IpAddr;
use std::sync::Arc;

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;

use self::parameters::{Details, KnownClient, PARAMETERS, Prompt, find_client, read_max_age};
use crate::emulator::{Emulator, injected_failure, require_tenant};
use crate::error::{Aadsts, Failure};
use crate::fault::{Endpoint, Traits};
use crate::form::{Form, FormBody};
use crate::id::{Guid, ObjectId};
use crate::log::Parameters;
use crate::model::Application;
use crate::page::{Account, Action, ConsentPage, LoginPage, Permission};
use crate::reply::{Body, Reply, Request};
use crate::scope::{Actors, Extent, Needed, first_resource};
use crate::session::{Authorization, Browser, SessionToken, SignIn, USUAL_ACR, UserGrant};
use crate::tenant::Tenant;
use crate::time::UnixTime;
use crate::token::client_info;

/// The fields of the login page and the consent page.
const FORM_FIELDS: [&str; 4] = ["request", "user", "session", "action"];

/// The number of accounts on the login page. A person reaches every other one
/// with the parameter `login_hint`.
const MOST_ACCOUNTS: usize = 100;

const INTERACTION_REQUIRED: &str = "interaction_required";

/// What the person or the client does with an authorize request.
#[derive(Clone, Copy)]
enum Step {
    /// Opens the authorize endpoint.
    Open,
    /// Picks the user with this ID on the login page.
    SignIn(Option<Guid>),
    /// Leaves the login page.
    Cancel,
    /// Answers the consent page in the session with this ID.
    Consent {
        session: Option<Guid>,
        is_accepted: bool,
    },
}

/// A browser that arrives with an authorize request.
struct Visit<'a> {
    form: &'a Form,
    step: Step,
    prompt: Option<Prompt>,
    browser: &'a Browser,
    address: Option<IpAddr>,
    now: UnixTime,
    /// The session that has started in this step.
    session: Option<SessionToken>,
}

/// The user of a request, who can be disabled.
enum Visitor {
    /// The user of the session that the browser has and the request accepts.
    SignedIn(SignIn),
    /// The user that the person picked, or that signs in without a person.
    Chosen(ObjectId),
    /// Nobody, until a person chooses an account.
    Unknown,
}

/// The parameters of a form post: those of the authorize request that it
/// continues, and the answer of the person.
pub(crate) struct LoginForm {
    original: Form,
    step: Step,
}

impl LoginForm {
    /// Reads the form of a page, or fails if no page sends such a form.
    pub(crate) fn read(posted: &Form) -> Result<Self, Aadsts> {
        if posted.is_malformed(&FORM_FIELDS) {
            return Err(Aadsts::MalformedRequest);
        }
        Self::parse(posted).ok_or(Aadsts::MalformedRequest)
    }

    fn parse(posted: &Form) -> Option<Self> {
        let original = BASE64_URL_SAFE_NO_PAD.decode(posted.get("request")?).ok()?;
        let id = |name| match posted.get(name) {
            None => Some(None),
            Some(text) => Guid::parse(text).map(Some),
        };
        let consent = |is_accepted| {
            Some(Step::Consent {
                session: id("session")?,
                is_accepted,
            })
        };
        Some(Self {
            original: Form::parse(&original),
            step: match Action::parse(posted.get("action")?)? {
                Action::SignIn => Step::SignIn(id("user")?),
                Action::Cancel => Step::Cancel,
                Action::Accept => consent(true)?,
                Action::Decline => consent(false)?,
            },
        })
    }
}

impl Emulator {
    /// Answers `/{tenant}/oauth2/v2.0/authorize`, with `body` for a POST.
    pub(crate) fn authorize(
        &self,
        request: &Request<'_>,
        body: Option<&FormBody>,
        browser: &Browser,
    ) -> Reply {
        let empty = Form::default();
        let form = request.form(body, &empty);
        let parameters = Parameters::of_query_and_body(request, body, &PARAMETERS);
        self.visit(request, body, parameters, (form, Ok(Step::Open)), browser)
    }

    /// Answers `POST /{tenant}/login`, to which the login page and the consent
    /// page send their forms.
    pub(crate) fn login(&self, request: &Request<'_>, body: &FormBody, browser: &Browser) -> Reply {
        let empty = Form::default();
        let posted = body.form(&empty);
        let read = LoginForm::read(posted);
        let mut parameters = Parameters::default();
        parameters.add_names(&request.query, &[]);
        parameters.add_names(posted, &FORM_FIELDS);
        let form = match &read {
            Ok(form) => (&form.original, Ok(form.step)),
            Err(error) => (&empty, Err(error.clone())),
        };
        self.visit(request, Some(body), parameters, form, browser)
    }

    fn visit(
        &self,
        request: &Request<'_>,
        body: Option<&FormBody>,
        mut parameters: Parameters,
        (form, step): (&Form, Result<Step, Aadsts>),
        browser: &Browser,
    ) -> Reply {
        parameters.set_grant(form, |_| false, form.get("client_id"));
        let mut session = None;
        let exchange = self.exchange_in(
            request.tenant,
            request,
            parameters,
            form.get("client-request-id"),
            |tenant, now| {
                let tenant = require_tenant(tenant, request).map_err(Failure::on_page)?;
                if let Some(failure) = injected_failure(request) {
                    return Err(injected(tenant, form, failure));
                }
                let is_forged = !matches!(step, Ok(Step::Open))
                    && browser.is_cross_site(&self.base_url().to_string());
                if is_forged {
                    return Err(Failure::CrossSiteForm.on_page());
                }
                body.map_or(Ok(()), FormBody::check_received)
                    .map_err(Failure::on_page)?;
                let mut visit = Visit {
                    form,
                    step: step.map_err(|error| Failure::from(error).on_page())?,
                    prompt: Prompt::read(form).ok().flatten(),
                    browser,
                    address: request.address,
                    now,
                    session: None,
                };
                let outcome = visit.decide(tenant);
                session = visit.session;
                outcome.map_err(Failure::on_page)
            },
        );
        exchange.into_reply(|body| body).with_session(session)
    }
}

/// What a fault is compared with.
pub(crate) fn traits(
    tenant: &Tenant,
    form: &Form,
    login: Option<&LoginForm>,
    browser: &Browser,
    now: UnixTime,
) -> Traits {
    let (form, step) = login.map_or((form, Step::Open), |login| (&login.original, login.step));
    let user = match find_visitor(tenant, form, step, browser, now) {
        Visitor::SignedIn(sign_in) => Some(sign_in.user.0),
        Visitor::Chosen(user) => Some(user.0),
        Visitor::Unknown => None,
    };
    let text = |name| form.get(name).map(str::to_owned);
    Traits {
        app_id: form.get("client_id").and_then(Guid::parse),
        user_id: user,
        scope: form.get_text("scope").map(str::to_owned),
        resource: form
            .get_text("scope")
            .map(|scope| first_resource(tenant, scope).to_owned()),
        reply_address: text("redirect_uri"),
        response_type: text("response_type"),
        ..Traits::of(Endpoint::Authorize)
    }
}

/// Finds the user of a request, for its own checks and for the faults.
fn find_visitor(
    tenant: &Tenant,
    form: &Form,
    step: Step,
    browser: &Browser,
    now: UnixTime,
) -> Visitor {
    let prompt = Prompt::read(form).ok().flatten();
    let current = tenant
        .sign_ins
        .current(tenant.id, browser, now)
        .filter(|sign_in| tenant.user(sign_in.user).is_ok());
    let usable = match step {
        Step::Open => current.filter(|sign_in| is_usable(tenant, form, prompt, sign_in, now)),
        Step::Consent { session, .. } => {
            current.filter(|sign_in| session == Some(sign_in.session_id))
        }
        Step::SignIn(_) | Step::Cancel => None,
    };
    if let Some(sign_in) = usable {
        return Visitor::SignedIn(sign_in.clone());
    }
    let chosen = match step {
        Step::SignIn(user) => user.map(ObjectId),
        Step::Open if prompt != Some(Prompt::None) => form
            .get("client_id")
            .and_then(|identifier| tenant.client(identifier).ok())
            .and_then(|(client, _)| client.auto_approve_user),
        Step::Open | Step::Cancel | Step::Consent { .. } => None,
    };
    chosen
        .filter(|user| tenant.user(*user).is_ok())
        .map_or(Visitor::Unknown, Visitor::Chosen)
}

/// Whether the request accepts the session as it is.
fn is_usable(
    tenant: &Tenant,
    form: &Form,
    prompt: Option<Prompt>,
    sign_in: &SignIn,
    now: UnixTime,
) -> bool {
    let accepts_a_session = match prompt {
        Some(Prompt::Login | Prompt::SelectAccount) => false,
        Some(Prompt::None | Prompt::Consent) | None => true,
    };
    let is_hinted = form
        .get("login_hint")
        .is_none_or(|hint| tenant.hinted_user(hint) == Some(sign_in.user));
    let max_age = read_max_age(form).ok().flatten();
    accepts_a_session
        && is_hinted
        && max_age.is_none_or(|seconds| is_recent(sign_in.time, now, seconds))
}

/// Gives an injected failure the target that a failure of the request itself
/// would have.
fn injected(tenant: &Tenant, form: &Form, failure: Failure) -> Failure {
    let is_error = matches!(failure, Failure::Injected(_));
    match form
        .get("client_id")
        .map(|id| find_client(tenant, form, id))
    {
        Some(Ok(Ok(client))) if is_error => client.refuse(failure, None),
        _ => failure.on_page(),
    }
}

impl Visit<'_> {
    fn decide(&mut self, tenant: &mut Tenant) -> Result<Body, Failure> {
        if self.form.is_malformed(&PARAMETERS) {
            return Err(Aadsts::MalformedRequest.into());
        }
        let identifier = self.form.get("client_id").ok_or(Aadsts::ParameterMissing {
            parameter: "client_id",
        })?;
        let is_silent = self.prompt == Some(Prompt::None);
        let client = match find_client(tenant, self.form, identifier)? {
            Ok(client) => client,
            Err(held) => return self.fail_after_sign_in(tenant, held, is_silent),
        };
        let silent_error = is_silent.then_some(INTERACTION_REQUIRED);
        let details = Details::read(self.form, tenant, identifier)
            .map_err(|failure| client.refuse(failure, silent_error))?;
        if matches!(self.step, Step::Cancel) {
            return Ok(client.address.respond(
                &[("error", "access_denied"), ("error_subcode", "cancel")],
                &[],
            ));
        }
        let refuse_user = |error: Aadsts| {
            if is_silent {
                client.refuse(error, silent_error)
            } else {
                error.into()
            }
        };
        let sign_in = match self.sign_in(tenant).map_err(refuse_user)? {
            Some(sign_in) => sign_in,
            None if is_silent => return Err(client.refuse(Aadsts::NotSignedIn, None)),
            None => return Ok(self.login_page(tenant)),
        };
        check_user(tenant, identifier, &sign_in).map_err(refuse_user)?;
        if let Some(page) = self.obtain_consent(tenant, &client, &details, &sign_in)? {
            return Ok(page);
        }
        Ok(self.issue_code(tenant, &client, details, sign_in))
    }

    /// Reports an error that waits for the sign-in, on a page in every case.
    fn fail_after_sign_in(
        &mut self,
        tenant: &mut Tenant,
        held: Aadsts,
        is_silent: bool,
    ) -> Result<Body, Failure> {
        if matches!(self.step, Step::Cancel) {
            return Err(held.into());
        }
        match self.sign_in(tenant) {
            Ok(Some(_)) | Err(_) => Err(held.into()),
            Ok(None) if is_silent => Err(Aadsts::NotSignedIn.into()),
            Ok(None) => Ok(self.login_page(tenant)),
        }
    }

    /// Finds the session of the browser, or starts one if the person picked a
    /// user or the client has one for auto-approve. Without a user, the result
    /// is `None`.
    ///
    /// A disabled user gets no session, and the browser keeps the one it has.
    fn sign_in(&mut self, tenant: &mut Tenant) -> Result<Option<SignIn>, Aadsts> {
        let user = match find_visitor(tenant, self.form, self.step, self.browser, self.now) {
            Visitor::SignedIn(sign_in) => {
                tenant.sign_ins.extend(tenant.id, self.browser, self.now);
                return Ok(Some(sign_in));
            }
            Visitor::Chosen(user) => tenant.enabled_user(user)?,
            Visitor::Unknown => return Ok(None),
        };
        let (user, methods, revocations) = (user.id, user.amr.clone(), user.revocations);
        let sign_in = SignIn {
            user,
            session_id: tenant.generator.guid(),
            time: self.now,
            address: self.address,
            acr: USUAL_ACR,
            methods,
            revocations,
        };
        self.session = Some(tenant.sign_ins.start(
            tenant.id,
            self.browser,
            sign_in.clone(),
            &mut tenant.generator,
        ));
        Ok(Some(sign_in))
    }

    /// The parameters of the authorize request in one text, which a form hands
    /// back.
    fn request(&self) -> String {
        BASE64_URL_SAFE_NO_PAD.encode(self.form.encoded(&PARAMETERS))
    }

    fn login_page(&self, tenant: &Tenant) -> Body {
        let client = self
            .form
            .get("client_id")
            .and_then(|identifier| tenant.client(identifier).ok());
        let hinted = self
            .form
            .get("login_hint")
            .and_then(|hint| tenant.enabled_user(tenant.hinted_user(hint)?).ok());
        let mut users: Vec<_> = tenant.enabled_users().take(MOST_ACCOUNTS + 1).collect();
        let is_cut = users.len() > MOST_ACCOUNTS;
        users.truncate(MOST_ACCOUNTS);
        if let Some(hinted) = hinted
            && !users.iter().any(|user| user.id == hinted.id)
        {
            users.pop();
            users.push(hinted);
        }
        Body::LoginPage(LoginPage {
            tenant: tenant.id.0,
            client_name: client.map(|(client, _)| name_of(client)),
            request: self.request(),
            accounts: users.into_iter().map(Account::of).collect(),
            is_cut,
            hinted: hinted.map(|user| user.id.0),
            has_no_choice: matches!(self.step, Step::SignIn(_)),
        })
    }

    /// Returns the consent page if a person has to answer it first.
    fn obtain_consent(
        &self,
        tenant: &mut Tenant,
        client: &KnownClient,
        details: &Details,
        sign_in: &SignIn,
    ) -> Result<Option<Body>, Failure> {
        let actors = Actors {
            client: client.id,
            principal: client.principal,
            user: sign_in.user,
        };
        let needed = |extent| {
            details
                .scopes
                .needed_consent(tenant, actors, extent)
                .map_err(|failure| client.refuse(failure, None))
        };
        let missing = needed(Extent::Missing)?;
        let for_admin = missing.iter().find_map(|Needed { resource, scopes }| {
            let mut scopes = scopes.iter();
            scopes.find(|scope| tenant.needs_admin(*resource, scope))
        });
        if let Some(name) = for_admin {
            return Err(client.refuse(
                Failure::unmodelled(
                    "invalid_request",
                    format!(
                        "the consent of an administrator, which the scope {name} needs, so the test has to create the grant"
                    ),
                ),
                None,
            ));
        }
        if let Step::Consent { is_accepted, .. } = self.step {
            if !is_accepted {
                return Err(client.refuse(Aadsts::ConsentDeclined, None));
            }
            tenant.consent(actors, &missing)?;
            return Ok(None);
        }
        let is_answered_by_nobody = self.prompt == Some(Prompt::None)
            || (matches!(self.step, Step::Open) && client.auto_approve_user == Some(sign_in.user));
        if is_answered_by_nobody {
            if missing.is_empty() {
                return Ok(None);
            }
            let client_name = tenant
                .application(client.id)
                .map_or_default(|application| application.display_name.clone());
            return Err(client.refuse(
                Aadsts::ConsentMissing {
                    client: client.id,
                    client_name,
                },
                Some(INTERACTION_REQUIRED),
            ));
        }
        let mut shown = if self.prompt == Some(Prompt::Consent) {
            needed(Extent::All)?
        } else {
            missing
        };
        for Needed { resource, scopes } in &mut shown {
            scopes.retain(|scope| !tenant.needs_admin(*resource, scope));
        }
        shown.retain(|needed| !needed.scopes.is_empty());
        if shown.is_empty() {
            return Ok(None);
        }
        self.consent_page(tenant, client, sign_in, &shown).map(Some)
    }

    fn consent_page(
        &self,
        tenant: &Tenant,
        client: &KnownClient,
        sign_in: &SignIn,
        needed: &[Needed],
    ) -> Result<Body, Failure> {
        let mut permissions = Vec::new();
        for Needed { resource, scopes } in needed {
            let (resource, _) = tenant.known_resource(&resource.to_string())?;
            for value in scopes {
                let scope =
                    resource
                        .permission_scope(value)
                        .ok_or_else(|| Aadsts::InvalidScope {
                            scope: value.clone(),
                        })?;
                let [display_name, description] =
                    scope.consent_texts().map(|text| text.map(str::to_owned));
                permissions.push(Permission {
                    resource_name: resource.display_name.clone(),
                    value: value.clone(),
                    display_name,
                    description,
                });
            }
        }
        let (application, _) = tenant.client(&client.id.to_string())?;
        Ok(Body::ConsentPage(ConsentPage {
            tenant: tenant.id.0,
            client_name: name_of(application),
            request: self.request(),
            session: sign_in.session_id,
            account: Account::of(tenant.enabled_user(sign_in.user)?),
            permissions,
        }))
    }

    fn issue_code(
        &self,
        tenant: &mut Tenant,
        client: &KnownClient,
        details: Details,
        sign_in: SignIn,
    ) -> Body {
        let session_state = tenant.session_state(sign_in.session_id, client.id);
        let client_info = (self.form.get("client_info") == Some("1"))
            .then(|| client_info(tenant, sign_in.user.0));
        let code = tenant.codes.issue(
            Authorization {
                grant: Arc::new(UserGrant {
                    sign_in,
                    client: client.id,
                    platform: client.platform,
                    scopes: details.scopes.with_first_spellings(),
                    wants_auth_time: details.max_age.is_some(),
                    is_on_behalf_of: false,
                }),
                redirect_uri: client.address.uri.clone(),
                challenge: details.challenge,
                nonce: details.nonce,
                has_capability: details.has_capability,
            },
            self.now,
            &mut tenant.generator,
        );
        let mut first = vec![("code", code.as_str())];
        first.extend(client_info.as_deref().map(|info| ("client_info", info)));
        client
            .address
            .respond(&first, &[("session_state", &session_state.to_string())])
    }
}

fn check_user(tenant: &Tenant, identifier: &str, sign_in: &SignIn) -> Result<(), Aadsts> {
    let user = tenant.enabled_user(sign_in.user)?;
    let (client, principal) = tenant.client(identifier)?;
    tenant.check_user_assignment(user, client, principal)
}

/// Whether a sign-in at `time` is recent enough at `now` for the parameter
/// `max_age`, where zero always asks for a new one.
fn is_recent(time: UnixTime, now: UnixTime, max_age: u64) -> bool {
    max_age > 0 && now <= time.saturating_add(max_age)
}

/// The name of the application for a person, who can also recognize it by its
/// client ID.
fn name_of(application: &Application) -> String {
    if application.display_name.is_empty() {
        application.app_id.to_string()
    } else {
        application.display_name.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::is_recent;
    use crate::time::UnixTime;

    #[test]
    fn sign_in_counts_up_to_the_second_of_max_age_and_never_for_zero() {
        let at = |seconds| UnixTime::from_seconds(seconds).expect("the time is valid");
        for (now, max_age, expected) in [(160, 60, true), (161, 60, false), (100, 0, false)] {
            assert_eq!(is_recent(at(100), at(now), max_age), expected, "{now}");
        }
    }
}
