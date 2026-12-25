//! Sign-ins that a browser keeps in a cookie, and the authorization codes that
//! come from them.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroUsize;

use crate::entropy::Generator;
use crate::error::{Aadsts, Failure};
use crate::id::{ClientId, Guid, ObjectId, TenantId};
use crate::redirect_uri::Platform;
use crate::time::UnixTime;

/// How long a session lasts after its last use.
const SESSION_SECONDS: u64 = 24 * 60 * 60;

const CODE_SECONDS: u64 = 60;

/// The number of base64url characters of a code, which encode 32 random bytes.
const CODE_LENGTH: usize = 43;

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

/// What a tenant remembers about one sign-in of a user, and copies into each
/// code.
#[derive(Clone)]
pub(crate) struct SignIn {
    pub(crate) user: ObjectId,
    /// The identifier that tokens carry. It is no secret, unlike
    /// [`SessionToken`].
    pub(crate) session_id: Guid,
    pub(crate) time: UnixTime,
    pub(crate) address: Option<IpAddr>,
    /// The authentication methods of the user at that time.
    pub(crate) methods: Vec<String>,
}

struct Session {
    sign_in: SignIn,
    expiry: UnixTime,
    /// The place of the session in [`SignIns::uses`].
    use_number: u64,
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

/// What a client gets for a code.
pub(crate) struct Authorization {
    pub(crate) sign_in: SignIn,
    pub(crate) client: ClientId,
    pub(crate) redirect_uri: String,
    pub(crate) platform: Platform,
    /// The parameter `scope` of the authorize request.
    pub(crate) scope: String,
    pub(crate) challenge: Option<Challenge>,
    pub(crate) nonce: Option<String>,
    /// Whether the ID token has to state the time of the sign-in.
    pub(crate) wants_auth_time: bool,
    /// Whether the request declared the client capability `cp1`.
    pub(crate) has_capability: bool,
}

pub(crate) struct Code {
    authorization: Authorization,
    expiry: UnixTime,
    is_redeemed: bool,
}

impl Code {
    /// What the code stands for, also if it is no longer valid.
    pub(crate) const fn origin(&self) -> &Authorization {
        &self.authorization
    }

    /// What a client gets for the code at `now`, or why it gets nothing.
    pub(crate) fn authorization(&self, now: UnixTime) -> Result<&Authorization, Aadsts> {
        if self.is_redeemed {
            return Err(Aadsts::CodeAlreadyRedeemed);
        }
        if self.expiry <= now {
            return Err(Aadsts::GrantExpired);
        }
        Ok(&self.authorization)
    }
}

/// The sessions and codes of one tenant.
pub(crate) struct SignIns {
    /// The number of sessions, and the number of unexpired codes.
    limit: NonZeroUsize,
    /// Each session under its secret.
    sessions: HashMap<String, Session>,
    /// The secret of each session, least recently used first.
    uses: BTreeMap<u64, String>,
    next_use: u64,
    codes: HashMap<String, Code>,
}

/// Whether `text` has the form of a code that the emulator issues.
pub(crate) fn is_code(text: &str) -> bool {
    text.len() == CODE_LENGTH
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

impl SignIns {
    pub(crate) fn new(limit: NonZeroUsize) -> Self {
        Self {
            limit,
            sessions: HashMap::new(),
            uses: BTreeMap::new(),
            next_use: 0,
            codes: HashMap::new(),
        }
    }

    /// Starts a session in place of the current one of the browser. At the
    /// limit, the least recently used session ends.
    pub(crate) fn start(
        &mut self,
        tenant: TenantId,
        browser: &Browser,
        sign_in: SignIn,
        generator: &mut Generator,
    ) -> SessionToken {
        if let Some(replaced) = browser.session(tenant) {
            self.end(replaced);
        }
        if self.sessions.len() >= self.limit.get()
            && let Some((_, oldest)) = self.uses.pop_first()
        {
            self.sessions.remove(&oldest);
        }
        let secret = generator.text::<32>();
        let session = Session {
            expiry: sign_in.time.saturating_add(SESSION_SECONDS),
            use_number: self.record_use(secret.clone()),
            sign_in,
        };
        self.sessions.insert(secret.clone(), session);
        SessionToken {
            tenant: tenant.0,
            secret,
        }
    }

    fn end(&mut self, secret: &str) {
        if let Some(session) = self.sessions.remove(secret) {
            self.uses.remove(&session.use_number);
        }
    }

    fn record_use(&mut self, secret: String) -> u64 {
        let number = self.next_use;
        self.next_use = number.saturating_add(1);
        self.uses.insert(number, secret);
        number
    }

    /// The sign-in of the session that the browser has.
    pub(crate) fn current(
        &self,
        tenant: TenantId,
        browser: &Browser,
        now: UnixTime,
    ) -> Option<&SignIn> {
        self.sessions
            .get(browser.session(tenant)?)
            .filter(|session| session.expiry > now)
            .map(|session| &session.sign_in)
    }

    /// Lets the session of the browser last for its full time from now on.
    pub(crate) fn extend(&mut self, tenant: TenantId, browser: &Browser, now: UnixTime) {
        let Some(secret) = browser.session(tenant) else {
            return;
        };
        let use_number = self.record_use(secret.to_owned());
        let earlier = self.sessions.get_mut(secret).map(|session| {
            session.expiry = now.saturating_add(SESSION_SECONDS);
            std::mem::replace(&mut session.use_number, use_number)
        });
        self.uses.remove(&earlier.unwrap_or(use_number));
    }

    /// Issues a code, unless the tenant holds the limit of unexpired ones.
    ///
    /// Expired codes stay until then, so that a client learns why one fails.
    pub(crate) fn issue_code(
        &mut self,
        authorization: Authorization,
        now: UnixTime,
        generator: &mut Generator,
    ) -> Result<String, Failure> {
        let limit = self.limit.get();
        if self.codes.len() >= limit {
            self.codes.retain(|_, code| code.expiry > now);
        }
        if self.codes.len() >= limit {
            return Err(Failure::LimitReached {
                limit: format!("{limit} unexpired codes"),
            });
        }
        let text = generator.text::<32>();
        self.codes.insert(
            text.clone(),
            Code {
                authorization,
                expiry: now.saturating_add(CODE_SECONDS),
                is_redeemed: false,
            },
        );
        Ok(text)
    }

    pub(crate) fn code(&self, text: &str) -> Option<&Code> {
        self.codes.get(text)
    }

    pub(crate) fn redeem(&mut self, text: &str) {
        if let Some(code) = self.codes.get_mut(text) {
            code.is_redeemed = true;
        }
    }

    /// Ends every session of `user`, and forgets every code for the user.
    pub(crate) fn forget_user(&mut self, user: ObjectId) {
        let order = &mut self.uses;
        self.sessions.retain(|_, session| {
            let stays = session.sign_in.user != user;
            if !stays {
                order.remove(&session.use_number);
            }
            stays
        });
        self.codes
            .retain(|_, code| code.authorization.sign_in.user != user);
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use super::{Authorization, Browser, SessionToken, SignIn, SignIns, is_code};
    use crate::entropy::Generator;
    use crate::error::{Aadsts, Failure};
    use crate::id::{ClientId, Guid, ObjectId, TenantId};
    use crate::redirect_uri::Platform;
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
            methods: Vec::new(),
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
    fn full_store_drops_the_least_recently_used_session() {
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

        sign_ins.forget_user(ObjectId(Guid::from_u128(2)));
        assert!(!is_known(&sign_ins, &third));
        start(&mut sign_ins, &none, 3);
        assert!(is_known(&sign_ins, &replacement));
        start(&mut sign_ins, &none, 3);
        assert!(!is_known(&sign_ins, &replacement));
        assert_eq!((sign_ins.sessions.len(), sign_ins.uses.len()), (2, 2));
    }

    fn authorization(seconds: u64) -> Authorization {
        Authorization {
            sign_in: sign_in(seconds),
            client: ClientId(Guid::from_u128(4)),
            redirect_uri: String::new(),
            platform: Platform::Web,
            scope: String::new(),
            challenge: None,
            nonce: None,
            wants_auth_time: false,
            has_capability: false,
        }
    }

    #[test]
    fn code_is_valid_for_less_than_a_minute() {
        let mut sign_ins = SignIns::new(NonZeroUsize::MIN);
        let text = sign_ins
            .issue_code(authorization(0), at(0), &mut Generator::from_seed(1))
            .expect("there is room");
        let code = sign_ins.code(&text).expect("the code is stored");
        assert!(code.authorization(at(59)).is_ok());
        assert_eq!(code.authorization(at(60)).err(), Some(Aadsts::GrantExpired));
    }

    #[test]
    fn full_store_drops_expired_codes_and_refuses_more_otherwise() {
        let mut generator = Generator::from_seed(1);
        let mut sign_ins = SignIns::new(const { NonZeroUsize::new(2).unwrap() });
        let mut issue =
            |seconds| sign_ins.issue_code(authorization(seconds), at(seconds), &mut generator);
        for _ in 0..2 {
            assert!(issue(0).is_ok_and(|code| is_code(&code)));
        }
        let limit = "2 unexpired codes".to_owned();
        assert_eq!(issue(59), Err(Failure::LimitReached { limit }));
        assert!(issue(60).is_ok());
    }
}
