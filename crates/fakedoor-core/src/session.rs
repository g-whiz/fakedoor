//! Sign-ins that a browser keeps in a cookie, and what a client is allowed to
//! get for them.

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;

use crate::capped::Capped;
use crate::entropy::Generator;
use crate::id::{ClientId, Guid, ObjectId, TenantId};
use crate::redirect_uri::Platform;
use crate::scope::ScopeRequest;
use crate::time::UnixTime;

/// How long a session lasts after its last use.
const SESSION_SECONDS: u64 = 24 * 60 * 60;

/// The secret by which a browser proves its session with one tenant.
#[derive(Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "the caller stores both values and hands them back"
)]
pub struct SessionToken {
    /// The object ID of the tenant.
    pub tenant: Guid,
    /// A random text.
    pub secret: String,
}

/// Leaves out the secret.
impl fmt::Debug for SessionToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SessionToken(..)")
    }
}

/// What a browser says about its sessions and about the page that sent a form.
#[derive(Default)]
pub struct Browser {
    sessions: Vec<SessionToken>,
    origin: Option<String>,
    fetch_site: Option<String>,
}

impl Browser {
    /// Takes the sessions that the browser kept, and the values of the headers
    /// `Origin` and `Sec-Fetch-Site`.
    #[must_use]
    pub const fn new(
        sessions: Vec<SessionToken>,
        origin: Option<String>,
        fetch_site: Option<String>,
    ) -> Self {
        Self {
            sessions,
            origin,
            fetch_site,
        }
    }

    fn session(&self, tenant: TenantId) -> Option<&str> {
        self.sessions
            .iter()
            .find(|session| session.tenant == tenant.0)
            .map(|session| session.secret.as_str())
    }

    /// Whether the page of another site sent the request. A client that is no
    /// browser sends neither header, and no web page can remove them.
    pub(crate) fn is_cross_site(&self, own_origin: &str) -> bool {
        match (&self.fetch_site, &self.origin) {
            (Some(site), _) => site != "same-origin",
            (None, Some(origin)) => origin != own_origin,
            (None, None) => false,
        }
    }
}

/// Leaves out the values, because a session is a secret.
impl fmt::Debug for Browser {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Browser(..)")
    }
}

/// How often the sessions of a user were revoked, and when that last happened.
///
/// The number tells a sign-in from before a revocation from one after it, also
/// within the same second.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Revocations {
    count: u32,
    latest: Option<UnixTime>,
}

impl Revocations {
    pub(crate) fn add(&mut self, now: UnixTime) {
        self.count = self.count.wrapping_add(1);
        self.latest = Some(now);
    }

    /// The time of the last revocation, if one came after `earlier`.
    pub(crate) fn since(self, earlier: Self) -> Option<UnixTime> {
        self.latest.filter(|_| self != earlier)
    }
}

/// The claim `acr` of a sign-in at the login page.
pub(crate) const USUAL_ACR: &str = "1";

/// What a tenant remembers about one sign-in of a user, and shows in each
/// token.
#[derive(Clone)]
pub(crate) struct SignIn {
    pub(crate) user: ObjectId,
    /// The identifier that tokens carry. It is no secret, unlike
    /// [`SessionToken`].
    pub(crate) session_id: Guid,
    pub(crate) time: UnixTime,
    pub(crate) address: Option<IpAddr>,
    /// The claim `acr`, which is `0` or `1`.
    pub(crate) acr: &'static str,
    /// The authentication methods of the user at that time.
    pub(crate) methods: Vec<String>,
    /// The revocations of the user at that time.
    pub(crate) revocations: Revocations,
}

struct Session {
    sign_in: SignIn,
    expiry: UnixTime,
}

/// The transformation that makes a code challenge from its verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChallengeMethod {
    Plain,
    S256,
}

#[derive(Clone)]
pub(crate) struct Challenge {
    pub(crate) method: ChallengeMethod,
    pub(crate) value: String,
}

/// What a user lets a client get, by a code and then by each refresh token
/// that descends from it.
pub(crate) struct UserGrant {
    pub(crate) sign_in: SignIn,
    pub(crate) client: ClientId,
    /// The platform of the redirect URI.
    pub(crate) platform: Platform,
    /// The scopes of the authorize request.
    pub(crate) scopes: ScopeRequest,
    /// Whether the ID token has to state the time of the sign-in.
    pub(crate) wants_auth_time: bool,
    /// Whether an API got the grant for the token of a user.
    pub(crate) is_on_behalf_of: bool,
}

/// What a client gets for a code.
pub(crate) struct Authorization {
    pub(crate) grant: Arc<UserGrant>,
    pub(crate) redirect_uri: String,
    pub(crate) challenge: Option<Challenge>,
    pub(crate) nonce: Option<String>,
    /// Whether the request declared the client capability `cp1`.
    pub(crate) has_capability: bool,
}

/// The sessions of one tenant, least recently used first.
pub(crate) struct SignIns(Capped<Session>);

impl SignIns {
    pub(crate) fn new(limit: NonZeroUsize) -> Self {
        Self(Capped::new(limit))
    }

    /// Starts a session in place of the current one of the browser.
    pub(crate) fn start(
        &mut self,
        tenant: TenantId,
        browser: &Browser,
        sign_in: SignIn,
        generator: &mut Generator,
    ) -> SessionToken {
        self.end(tenant, browser);
        let secret = generator.text::<32>();
        let expiry = sign_in.time.saturating_add(SESSION_SECONDS);
        self.0.insert(secret.clone(), Session { sign_in, expiry });
        SessionToken {
            tenant: tenant.0,
            secret,
        }
    }

    /// The sign-in of the session that the browser has.
    pub(crate) fn current(
        &self,
        tenant: TenantId,
        browser: &Browser,
        now: UnixTime,
    ) -> Option<&SignIn> {
        self.0
            .get(browser.session(tenant)?)
            .filter(|session| session.expiry > now)
            .map(|session| &session.sign_in)
    }

    /// The sign-in of the session that tokens name in the claim `sid`.
    pub(crate) fn with_id(&self, id: Guid) -> Option<&SignIn> {
        self.0
            .values()
            .map(|session| &session.sign_in)
            .find(|sign_in| sign_in.session_id == id)
    }

    /// Lets the session of the browser last for its full time from now on.
    pub(crate) fn extend(&mut self, tenant: TenantId, browser: &Browser, now: UnixTime) {
        let session = browser
            .session(tenant)
            .and_then(|secret| self.0.renew(secret));
        if let Some(session) = session {
            session.expiry = now.saturating_add(SESSION_SECONDS);
        }
    }

    /// Ends the session of the browser.
    pub(crate) fn end(&mut self, tenant: TenantId, browser: &Browser) {
        if let Some(secret) = browser.session(tenant) {
            self.0.remove(secret);
        }
    }

    /// Ends every session of `users`.
    pub(crate) fn forget_users(&mut self, users: &BTreeSet<ObjectId>) {
        self.0
            .retain(|session| !users.contains(&session.sign_in.user));
    }
}

#[cfg(test)]
impl UserGrant {
    /// A grant of the user with this number.
    pub(crate) fn example(user: u128) -> Self {
        Self {
            sign_in: SignIn {
                user: ObjectId(Guid::from_u128(user)),
                session_id: Guid::from_u128(2),
                time: UnixTime::from_seconds(0).expect("the time is valid"),
                address: None,
                acr: USUAL_ACR,
                methods: Vec::new(),
                revocations: Revocations::default(),
            },
            client: ClientId(Guid::from_u128(4)),
            platform: Platform::Web,
            scopes: ScopeRequest::default(),
            wants_auth_time: false,
            is_on_behalf_of: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use std::num::NonZeroUsize;

    use super::{Browser, Revocations, SessionToken, SignIn, SignIns, USUAL_ACR};
    use crate::entropy::Generator;
    use crate::id::{Guid, ObjectId, TenantId};
    use crate::time::UnixTime;

    fn at(seconds: u64) -> UnixTime {
        UnixTime::from_seconds(seconds).expect("the time is valid")
    }

    fn sign_in(seconds: u64) -> SignIn {
        SignIn {
            user: ObjectId(Guid::from_u128(1)),
            session_id: Guid::from_u128(2),
            time: at(seconds),
            address: None,
            acr: USUAL_ACR,
            methods: Vec::new(),
            revocations: Revocations::default(),
        }
    }

    #[test]
    fn debug_output_hides_secrets() {
        let session = SessionToken {
            tenant: Guid::from_u128(1),
            secret: "hunter2".to_owned(),
        };
        assert_eq!(format!("{session:?}"), "SessionToken(..)");
        let browser = Browser::new(vec![session], None, None);
        assert_eq!(format!("{browser:?}"), "Browser(..)");
    }

    #[test]
    fn session_goes_with_its_replacement_its_user_or_as_the_least_recently_used() {
        let tenant = TenantId(Guid::from_u128(3));
        let mut generator = Generator::from_seed(1);
        let mut sign_ins = SignIns::new(const { NonZeroUsize::new(2).unwrap() });
        let mut start = |sign_ins: &mut SignIns, browser: &Browser, user| {
            let mut sign_in = sign_in(0);
            sign_in.user = ObjectId(Guid::from_u128(user));
            let session = sign_ins.start(tenant, browser, sign_in, &mut generator);
            Browser::new(vec![session], None, None)
        };
        let is_known = |sign_ins: &SignIns, browser: &Browser| {
            sign_ins.current(tenant, browser, at(1)).is_some()
        };
        let none = Browser::default();
        let first = start(&mut sign_ins, &none, 1);
        let second = start(&mut sign_ins, &none, 2);
        sign_ins.extend(tenant, &first, at(1));
        let third = start(&mut sign_ins, &none, 2);
        assert!(!is_known(&sign_ins, &second));
        let replacement = start(&mut sign_ins, &first, 1);
        assert!(!is_known(&sign_ins, &first) && is_known(&sign_ins, &third));

        sign_ins.forget_users(&BTreeSet::from([ObjectId(Guid::from_u128(2))]));
        assert!(!is_known(&sign_ins, &third));
        start(&mut sign_ins, &none, 3);
        assert!(is_known(&sign_ins, &replacement));
        start(&mut sign_ins, &none, 3);
        assert!(!is_known(&sign_ins, &replacement));
    }
}
