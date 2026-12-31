//! The claims of access tokens and ID tokens.

use std::iter;
use std::net::IpAddr;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::client_auth::ClientAuthentication;
use crate::entropy::Generator;
use crate::extension::ExtensionName;
use crate::id::{ClientId, Guid, ObjectId, TenantId};
use crate::keys::SigningKey;
use crate::model::{AccessTokenClaim, Application, IdTokenClaim, TokenVersion};
use crate::session::SignIn;
use crate::tenant::Tenant;
use crate::tenant::memberships::GroupClaims;
use crate::time::UnixTime;
use crate::user::User;

/// Entra ID dates a token this many seconds before it issues it.
const BACKDATED_SECONDS: u64 = 300;
const RANDOM_LIFETIME_SECONDS: std::ops::RangeInclusive<u32> = 3600..=5400;
const ID_TOKEN_LIFETIME_SECONDS: u32 = 3600;

/// The times of a token.
#[derive(Clone, Copy, Serialize)]
struct Times {
    iat: u64,
    nbf: u64,
    exp: u64,
}

impl Times {
    fn new(now: UnixTime, lifetime: u32) -> Self {
        let issued = now.as_seconds().saturating_sub(BACKDATED_SECONDS);
        Self {
            iat: issued,
            nbf: issued,
            exp: now.as_seconds().saturating_add(u64::from(lifetime)),
        }
    }
}

/// The random values of one token.
pub(crate) struct Randomness {
    aio: String,
    rh: String,
    uti: String,
    /// The lifetime of an access token, unless its resource sets one.
    lifetime: u32,
    /// The nonce of a token for Microsoft Graph.
    nonce: String,
}

impl Randomness {
    pub(crate) fn draw(generator: &mut Generator) -> Self {
        Self {
            aio: generator.text::<32>(),
            rh: generator.text::<32>(),
            uti: generator.text::<16>(),
            lifetime: generator.number(&RANDOM_LIFETIME_SECONDS),
            nonce: generator.text::<32>(),
        }
    }

    /// The values for an access token and for an ID token.
    pub(crate) fn draw_two(generator: &mut Generator) -> [Self; 2] {
        [Self::draw(generator), Self::draw(generator)]
    }
}

/// The user of a delegated token.
#[derive(Clone, Copy)]
pub(crate) struct Delegator<'a> {
    pub(crate) user: &'a User,
    pub(crate) sign_in: &'a SignIn,
    /// The granted scopes of Microsoft Graph, which hold the OIDC scopes.
    pub(crate) graph_scopes: &'a [&'a str],
    /// Whether an access token has `oid` also without the scope `profile`.
    pub(crate) always_has_oid: bool,
}

impl Delegator<'_> {
    fn has(&self, scope: &str) -> bool {
        self.graph_scopes.contains(&scope)
    }
}

/// For whom an access token is.
pub(crate) enum Subject<'a> {
    /// The client itself, by its service principal.
    Client(ObjectId),
    /// A user, who granted the scopes to the client.
    User {
        delegator: Delegator<'a>,
        /// The names of the scopes, with spaces between them. Without any, the
        /// token has no `scp`.
        scopes: String,
    },
}

/// The decisions about an access token.
pub(crate) struct Grant<'a> {
    pub(crate) client: ClientId,
    pub(crate) client_auth: ClientAuthentication,
    pub(crate) subject: Subject<'a>,
    pub(crate) resource: &'a Application,
    /// The resource as the request named it.
    pub(crate) identifier: &'a str,
    pub(crate) roles: Vec<String>,
    /// Whether the client declared the capability `cp1`.
    pub(crate) has_capability: bool,
    /// The longest lifetime of the token, if something limits it.
    pub(crate) most_seconds: Option<u32>,
}

/// The claims of an access token, with what its header depends on.
pub(crate) struct Unsigned<C> {
    claims: C,
    version: TokenVersion,
    nonce: Option<String>,
}

impl<C: Serialize> Unsigned<C> {
    pub(crate) fn sign(&self, key: &SigningKey) -> String {
        key.sign(&self.claims, self.version, self.nonce.as_deref())
    }
}

/// An access token without its signature.
pub(crate) struct AccessToken {
    unsigned: Unsigned<AccessTokenClaims>,
    pub(crate) expires_in: u32,
}

/// The claims of an access token, of which each version and each kind of
/// subject has its own subset.
#[derive(Serialize)]
struct AccessTokenClaims {
    aud: String,
    iss: String,
    #[serde(flatten)]
    times: Times,
    #[serde(skip_serializing_if = "Option::is_none")]
    acr: Option<&'static str>,
    aio: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    amr: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    appid: Option<ClientId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    appidacr: Option<ClientAuthentication>,
    #[serde(skip_serializing_if = "Option::is_none")]
    azp: Option<ClientId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    azpacr: Option<ClientAuthentication>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    family_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    given_name: Option<String>,
    #[serde(flatten)]
    groups: Option<GroupClaims>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idtyp: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipaddr: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    oid: Option<ObjectId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preferred_username: Option<String>,
    rh: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    roles: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sid: Option<Guid>,
    sub: String,
    tid: TenantId,
    #[serde(skip_serializing_if = "Option::is_none")]
    unique_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upn: Option<String>,
    uti: String,
    ver: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    xms_cc: Option<[&'static str; 1]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    xms_edov: Option<bool>,
    #[serde(flatten)]
    custom: Map<String, Value>,
}

/// The claim `xms_edov` of a token with the claim `email`, if it is wanted.
fn email_domain_verified(tenant: &Tenant, email: Option<&str>, is_wanted: bool) -> Option<bool> {
    let (_, domain) = email?.rsplit_once('@')?;
    (is_wanted && tenant.settings.has_domain(domain)).then_some(true)
}

/// The claims from `extensions` of the user and from the policy for
/// `application`, whose settings the token follows.
fn custom_claims<'a>(
    tenant: &Tenant,
    application: &Application,
    user: Option<&User>,
    extensions: impl Iterator<Item = &'a ExtensionName>,
) -> Map<String, Value> {
    let mut claims: Map<_, _> = extensions
        .filter_map(|name| {
            let value = user?.extensions.get(name)?;
            Some((name.claim(), Value::from([value.as_str()])))
        })
        .collect();
    if let Some(policy) = tenant.claims_mapping_policy(application.app_id) {
        claims.extend(policy.claims(user));
    }
    claims
}

/// Removes the claims `name`, `given_name`, and `family_name`, in this order,
/// that `custom` has too. A policy can replace no other claim.
fn drop_replaced(custom: &Map<String, Value>, claims: [&mut Option<String>; 3]) {
    for (name, claim) in ["name", "given_name", "family_name"]
        .into_iter()
        .zip(claims)
    {
        if custom.contains_key(name) {
            *claim = None;
        }
    }
}

impl Grant<'_> {
    /// Makes the token, with `v2_issuer` as the issuer of version 2.0.
    pub(crate) fn issue(
        self,
        tenant: &Tenant,
        v2_issuer: &str,
        now: UnixTime,
        randomness: Randomness,
    ) -> AccessToken {
        let version = self.resource.token_version;
        let v1 = version == TokenVersion::V1;
        let iss = match version {
            TokenVersion::V1 => tenant.v1_issuer(),
            TokenVersion::V2 => v2_issuer.to_owned(),
        };
        let expires_in = self
            .resource
            .token_lifetime_seconds
            .unwrap_or(randomness.lifetime)
            .min(self.most_seconds.unwrap_or(u32::MAX));
        let has_capability = self.has_capability && self.wants(AccessTokenClaim::XmsCc);
        let mut claims = AccessTokenClaims {
            aud: self.resource.audience(self.identifier),
            iss,
            times: Times::new(now, expires_in),
            acr: None,
            aio: randomness.aio,
            amr: None,
            appid: v1.then_some(self.client),
            appidacr: v1.then_some(self.client_auth),
            azp: (!v1).then_some(self.client),
            azpacr: (!v1).then_some(self.client_auth),
            email: None,
            family_name: None,
            given_name: None,
            groups: None,
            idp: None,
            idtyp: None,
            ipaddr: None,
            name: None,
            oid: None,
            preferred_username: None,
            rh: randomness.rh,
            roles: self.roles.clone(),
            scp: None,
            sid: None,
            sub: String::new(),
            tid: tenant.id,
            unique_name: None,
            upn: None,
            uti: randomness.uti,
            ver: if v1 { "1.0" } else { "2.0" },
            xms_cc: has_capability.then_some(["cp1"]),
            xms_edov: None,
            custom: Map::new(),
        };
        match &self.subject {
            Subject::Client(principal) => {
                claims.idp = v1.then(|| claims.iss.clone());
                claims.idtyp = self.wants(AccessTokenClaim::Idtyp).then_some("app");
                claims.oid = Some(*principal);
                claims.sub = principal.0.to_string();
                claims.custom = custom_claims(tenant, self.resource, None, iter::empty());
            }
            Subject::User { delegator, scopes } => {
                self.describe_user(&mut claims, *delegator, version);
                claims.groups = tenant.group_claims(delegator.user.id, self.resource);
                claims.scp = Some(scopes.clone()).filter(|scopes| !scopes.is_empty());
                claims.sub = tenant.subject(delegator.user.id, self.resource.app_id);
                claims.xms_edov = email_domain_verified(
                    tenant,
                    claims.email.as_deref(),
                    self.wants(AccessTokenClaim::XmsEdov),
                );
                claims.custom = custom_claims(
                    tenant,
                    self.resource,
                    Some(delegator.user),
                    self.resource.access_token_extensions(),
                );
                drop_replaced(
                    &claims.custom,
                    [
                        &mut claims.name,
                        &mut claims.given_name,
                        &mut claims.family_name,
                    ],
                );
            }
        }
        AccessToken {
            unsigned: Unsigned {
                claims,
                version,
                nonce: tenant.is_graph(self.resource).then_some(randomness.nonce),
            },
            expires_in,
        }
    }

    fn wants(&self, claim: AccessTokenClaim) -> bool {
        self.resource.wants_claim(claim)
    }

    fn describe_user(
        &self,
        claims: &mut AccessTokenClaims,
        delegator: Delegator<'_>,
        version: TokenVersion,
    ) {
        let v1 = version == TokenVersion::V1;
        let Delegator { user, sign_in, .. } = delegator;
        let name = || Some(user.principal_name.clone());
        let by_choice = |claim| v1 || self.wants(claim);
        let has_profile = delegator.has("profile");
        if v1 {
            claims.acr = Some(sign_in.acr);
            claims.amr = Some(sign_in.methods.clone());
            claims.unique_name = name();
        } else if has_profile {
            claims.preferred_username = name();
        }
        if v1 || has_profile {
            claims.name.clone_from(&user.profile.display_name);
        }
        if v1 || has_profile || delegator.always_has_oid {
            claims.oid = Some(user.id);
        }
        if self.wants(AccessTokenClaim::Email) {
            claims.email.clone_from(&user.profile.mail);
        }
        if by_choice(AccessTokenClaim::FamilyName) {
            claims.family_name.clone_from(&user.profile.surname);
        }
        if by_choice(AccessTokenClaim::GivenName) {
            claims.given_name.clone_from(&user.profile.given_name);
        }
        if by_choice(AccessTokenClaim::Ipaddr) {
            claims.ipaddr = sign_in.address;
        }
        if by_choice(AccessTokenClaim::Upn) {
            claims.upn = name();
        }
        claims.idtyp = self.resource.wants_idtyp_of_users().then_some("user");
        claims.sid = Some(sign_in.session_id);
    }
}

impl AccessToken {
    /// Replaces the claims that `changes` names. The value `null` removes a
    /// claim.
    #[expect(
        clippy::expect_used,
        reason = "the claims are a structure, whose keys are texts"
    )]
    pub(crate) fn with_changes(self, changes: Map<String, Value>) -> Unsigned<Map<String, Value>> {
        let mut claims: Map<String, Value> = serde_json::to_value(&self.unsigned.claims)
            .and_then(serde_json::from_value)
            .expect("the claims serialize to an object");
        claims.extend(changes);
        claims.retain(|_, value| !value.is_null());
        Unsigned {
            claims,
            version: self.unsigned.version,
            nonce: self.unsigned.nonce,
        }
    }

    pub(crate) fn sign(&self, key: &SigningKey) -> String {
        self.unsigned.sign(key)
    }
}

/// An ID token without its signature.
#[derive(Serialize)]
pub(crate) struct IdToken {
    aud: ClientId,
    iss: String,
    #[serde(flatten)]
    times: Times,
    aio: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_time: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    family_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    given_name: Option<String>,
    #[serde(flatten)]
    groups: Option<GroupClaims>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipaddr: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    login_hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    oid: Option<ObjectId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preferred_username: Option<String>,
    rh: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    roles: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sid: Option<Guid>,
    sub: String,
    tid: TenantId,
    #[serde(skip_serializing_if = "Option::is_none")]
    upn: Option<String>,
    uti: String,
    ver: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    xms_edov: Option<bool>,
    #[serde(flatten)]
    custom: Map<String, Value>,
}

/// The decisions about an ID token.
pub(crate) struct Identification<'a> {
    pub(crate) client: &'a Application,
    pub(crate) delegator: Delegator<'a>,
    pub(crate) roles: Vec<String>,
    pub(crate) nonce: Option<String>,
    /// Whether the request asks for the time of the sign-in.
    pub(crate) wants_auth_time: bool,
}

impl Identification<'_> {
    pub(crate) fn issue(
        self,
        tenant: &Tenant,
        issuer: String,
        now: UnixTime,
        randomness: Randomness,
    ) -> IdToken {
        let Delegator { user, sign_in, .. } = self.delegator;
        let wants = |claim| self.client.wants_id_token_claim(claim);
        let has_profile = self.delegator.has("profile");
        let name = || user.principal_name.clone();
        let has_email = self.delegator.has("email") || wants(IdTokenClaim::Email);
        let has_auth_time = self.wants_auth_time || wants(IdTokenClaim::AuthTime);
        let email = user.profile.mail.clone().filter(|_| has_email);
        let xms_edov =
            email_domain_verified(tenant, email.as_deref(), wants(IdTokenClaim::XmsEdov));
        let extensions = self.client.id_token_extensions();
        let mut token = IdToken {
            aud: self.client.app_id,
            iss: issuer,
            times: Times::new(now, ID_TOKEN_LIFETIME_SECONDS),
            aio: randomness.aio,
            auth_time: has_auth_time.then_some(sign_in.time.as_seconds()),
            email,
            family_name: user
                .profile
                .surname
                .clone()
                .filter(|_| wants(IdTokenClaim::FamilyName)),
            given_name: user
                .profile
                .given_name
                .clone()
                .filter(|_| wants(IdTokenClaim::GivenName)),
            groups: tenant.group_claims(user.id, self.client),
            ipaddr: sign_in.address.filter(|_| wants(IdTokenClaim::Ipaddr)),
            login_hint: wants(IdTokenClaim::LoginHint).then(|| user.login_hint()),
            name: user.profile.display_name.clone().filter(|_| has_profile),
            nonce: self.nonce,
            oid: has_profile.then_some(user.id),
            preferred_username: has_profile.then(name),
            rh: randomness.rh,
            roles: self.roles,
            sid: wants(IdTokenClaim::Sid).then_some(sign_in.session_id),
            sub: tenant.subject(user.id, self.client.app_id),
            tid: tenant.id,
            upn: wants(IdTokenClaim::Upn).then(name),
            uti: randomness.uti,
            ver: "2.0",
            xms_edov,
            custom: custom_claims(tenant, self.client, Some(user), extensions),
        };
        drop_replaced(
            &token.custom,
            [
                &mut token.name,
                &mut token.given_name,
                &mut token.family_name,
            ],
        );
        token
    }
}

impl IdToken {
    pub(crate) fn sign(&self, key: &SigningKey) -> String {
        key.sign(self, TokenVersion::V2, None)
    }
}
