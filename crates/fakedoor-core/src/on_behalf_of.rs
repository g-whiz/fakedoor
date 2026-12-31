//! The On-Behalf-Of grant, by which an API exchanges the access token of a
//! user for one to another API.

use std::sync::Arc;

use serde_json::{Map, Value};

use crate::assertion::{Jwt, numeric_date};
use crate::claims::Randomness;
use crate::code_grant::{Granted, Redemption, Source, authenticate_confidential};
use crate::error::{Aadsts, Failure};
use crate::id::{ClientId, Guid, ObjectId};
use crate::keys::KeyRing;
use crate::model::Application;
use crate::redirect_uri::Platform;
use crate::scope::ScopeRequest;
use crate::session::{SignIn, USUAL_ACR, UserGrant};
use crate::tenant::Tenant;
use crate::time::UnixTime;
use crate::token::{Issued, TokenRequest, asks_for_client_capability};
use crate::user::User;

const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";

/// The most methods, and the most bytes in them, that a refresh token keeps of
/// the claim `amr` of an assertion.
const MOST_METHODS: usize = 16;
const LONGEST_METHODS: usize = 1024;

/// The issuers and the keys whose tokens a tenant accepts.
#[derive(Clone, Copy)]
pub(crate) struct Trusted<'a> {
    pub(crate) tenant: &'a Tenant,
    pub(crate) keys: &'a KeyRing,
    pub(crate) v2_issuer: &'a str,
}

/// The claims of an access token of a user, which an API sends as the
/// parameter `assertion`.
struct UserToken(Map<String, Value>);

/// Exchanges the token of a user for new tokens.
pub(crate) fn exchange(tenant: &mut Tenant, request: &TokenRequest<'_>) -> Result<Issued, Failure> {
    let randomness = Randomness::draw_two(&mut tenant.generator);
    let new_session = tenant.generator.guid();
    let granted = check(tenant, request, randomness, new_session)?;
    Ok(granted.store(tenant, request.circumstances.now))
}

fn check(
    tenant: &Tenant,
    request: &TokenRequest<'_>,
    randomness: [Randomness; 2],
    new_session: Guid,
) -> Result<Granted, Failure> {
    let form = request.form;
    let now = request.circumstances.now;
    let client = authenticate_confidential(tenant, request, request.client_id()?)?;
    let missing = |parameter| Aadsts::ParameterMissing { parameter };
    let purpose = form
        .get("requested_token_use")
        .ok_or(missing("requested_token_use"))?;
    let assertion = form.get("assertion").ok_or(missing("assertion"))?;
    let scope = form
        .get_text("scope")
        .ok_or(Aadsts::FieldMissing { name: "scope" })?;
    for (parameter, value, expected) in [
        ("requested_token_use", Some(purpose), "on_behalf_of"),
        (
            "requested_token_type",
            form.get("requested_token_type"),
            ACCESS_TOKEN,
        ),
    ] {
        if value.is_some_and(|value| value != expected) {
            return Err(Aadsts::UnsupportedValue { parameter }.into());
        }
    }
    let trusted = Trusted {
        tenant,
        keys: request.keys,
        v2_issuer: &request.v2_issuer,
    };
    let token = UserToken::check(trusted, client.application, assertion, now)?;
    let user = token
        .user_id(tenant, client.application.app_id)
        .ok_or(Aadsts::UserDisabled)?;
    let user = tenant.enabled_user(user)?;
    tenant.check_user_assignment(user, client.application, client.principal)?;
    let has_capability = asks_for_client_capability(form, tenant)?;
    let requested = ScopeRequest::parse(tenant, client.application, scope)?;
    if requested.resources.len() > 1 {
        return Err(Aadsts::InvalidScope {
            scope: scope.to_owned(),
        }
        .into());
    }
    let grant = Arc::new(UserGrant {
        sign_in: token.sign_in(tenant, user, now, new_session),
        client: client.application.app_id,
        platform: Platform::Web,
        scopes: requested.clone().with_first_spellings(),
        wants_auth_time: false,
        is_on_behalf_of: true,
    });
    let most_seconds = if tenant.settings.obo_cap_expiry {
        Some(token.seconds_left(now).ok_or_else(|| token.expired(now))?)
    } else {
        None
    };
    Redemption {
        client,
        user,
        grant: &grant,
        requested,
        source: Source::Assertion { most_seconds },
        has_capability,
    }
    .issue(tenant, request, randomness)
}

/// The user whose token `assertion` is, if the tenant issued it. The token can
/// have expired, or be for another client than `client`.
pub(crate) fn user_in(
    trusted: Trusted<'_>,
    client: Option<ClientId>,
    assertion: &str,
) -> Option<ObjectId> {
    let token = UserToken::verified(trusted, assertion)?;
    token.user_id(trusted.tenant, client?)
}

fn without_slash(text: &str) -> &str {
    text.strip_suffix('/').unwrap_or(text)
}

impl UserToken {
    /// Reads a token that the tenant issued, whatever its other claims say.
    fn verified(trusted: Trusted<'_>, assertion: &str) -> Option<Self> {
        let Trusted {
            tenant,
            keys,
            v2_issuer,
        } = trusted;
        let token = Self(keys.verify(tenant.active_key, assertion)?);
        let issuer = token.text("iss")?;
        let is_of_tenant = (issuer == v2_issuer || issuer == tenant.v1_issuer())
            && token.text("tid").and_then(Guid::parse) == Some(tenant.id.0);
        is_of_tenant.then_some(token)
    }

    /// Reads the token of a user for `client` that is valid at `now`.
    fn check(
        trusted: Trusted<'_>,
        client: &Application,
        assertion: &str,
        now: UnixTime,
    ) -> Result<Self, Aadsts> {
        let Jwt { claims, .. } = Jwt::<Map<String, Value>, Map<String, Value>>::parse(assertion)
            .ok_or(Aadsts::MalformedAssertion)?;
        if !claims.contains_key("appid") && !claims.contains_key("azp") {
            return Err(Aadsts::IdTokenAsAssertion);
        }
        let token = Self::verified(trusted, assertion).ok_or(Aadsts::UntrustedUserToken)?;
        if token.text("scp").is_none() {
            return Err(Aadsts::TokenWithoutUser {
                client: client.app_id,
            });
        }
        token.check_audience(trusted.tenant, client)?;
        if !token.is_valid_at(now) {
            return Err(token.expired(now));
        }
        Ok(token)
    }

    fn is_valid_at(&self, now: UnixTime) -> bool {
        let number = |name| self.0.get(name).map(Value::as_f64);
        let seconds = now.as_seconds_f64();
        let has_started =
            number("nbf").is_none_or(|start| start.is_some_and(|start| start <= seconds));
        has_started && number("exp").flatten().is_some_and(|end| end > seconds)
    }

    fn check_audience(&self, tenant: &Tenant, client: &Application) -> Result<(), Aadsts> {
        let audience = self.text("aud");
        let is_own = |audience| {
            let audience = without_slash(audience);
            Guid::parse(audience) == Some(client.app_id.0)
                || client
                    .identifier_uris
                    .iter()
                    .any(|own| without_slash(own) == audience)
        };
        if audience.is_some_and(is_own) {
            return Ok(());
        }
        Err(Aadsts::TokenForOtherApi {
            audience: audience
                .filter(|audience| tenant.resource(audience).is_some())
                .map(str::to_owned),
            client: client.app_id,
            client_name: client.display_name.clone(),
        })
    }

    fn text(&self, name: &str) -> Option<&str> {
        self.0.get(name).and_then(Value::as_str)
    }

    fn expired(&self, now: UnixTime) -> Aadsts {
        Aadsts::UserTokenOutsideItsTime {
            now,
            expiry: self.expiry(),
        }
    }

    /// The time in `exp` in whole seconds.
    fn expiry(&self) -> Option<UnixTime> {
        self.0.get("exp").and_then(numeric_date)
    }

    /// The longest lifetime of a token that ends before this one.
    fn seconds_left(&self, now: UnixTime) -> Option<u32> {
        let last = self.expiry()?.as_seconds().checked_sub(1)?;
        let seconds = last.checked_sub(now.as_seconds())?;
        (seconds > 0).then(|| u32::try_from(seconds).unwrap_or(u32::MAX))
    }

    /// The user in `oid`, or else the one whose pairwise `sub` for `client`
    /// the token has. A version 2.0 token has no `oid` without the scope
    /// `profile`.
    fn user_id(&self, tenant: &Tenant, client: ClientId) -> Option<ObjectId> {
        let object = self.text("oid").and_then(Guid::parse).map(ObjectId);
        if object.is_none() && self.0.contains_key("oid") {
            return None;
        }
        tenant.user_in_token(object, self.text("sub"), client)
    }

    /// The sign-in from which the token came.
    ///
    /// The session of the token says what its claims do not, if the browser
    /// still has it. The settings of the user take the place of the session. A
    /// claim that is unreadable or too long counts as absent.
    fn sign_in(&self, tenant: &Tenant, user: &User, now: UnixTime, new_session: Guid) -> SignIn {
        let session_id = self.text("sid").and_then(Guid::parse);
        let session = session_id
            .and_then(|id| tenant.sign_ins.with_id(id))
            .filter(|sign_in| sign_in.user == user.id);
        let address = self
            .text("ipaddr")
            .and_then(|address| address.parse().ok())
            .or_else(|| session.and_then(|session| session.address));
        let methods = self.methods().unwrap_or_else(|| {
            session
                .map_or(&user.amr, |session| &session.methods)
                .clone()
        });
        SignIn {
            user: user.id,
            session_id: session_id
                .filter(|_| tenant.settings.obo_copy_sid)
                .unwrap_or(new_session),
            time: session.map_or(now, |session| session.time),
            address,
            acr: if self.text("acr") == Some("0") {
                "0"
            } else {
                USUAL_ACR
            },
            methods,
            revocations: user.revocations,
        }
    }

    fn methods(&self) -> Option<Vec<String>> {
        let methods: Option<Vec<_>> = self
            .0
            .get("amr")?
            .as_array()?
            .iter()
            .map(|method| method.as_str().map(str::to_owned))
            .collect();
        methods.filter(|methods| {
            (1..=MOST_METHODS).contains(&methods.len())
                && methods.iter().map(String::len).sum::<usize>() <= LONGEST_METHODS
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::UserToken;
    use crate::time::UnixTime;

    #[test]
    fn assertion_is_valid_from_its_start_until_just_before_its_end() {
        let now = UnixTime::from_seconds(1000).expect("the time is in range");
        for (claims, is_valid) in [
            (json!({"nbf": 1000, "exp": 1001}), true),
            (json!({"nbf": 1000, "exp": 1000.5}), true),
            (json!({"exp": 1001}), true),
            (json!({"nbf": 1000, "exp": 1000}), false),
            (json!({"nbf": 1001, "exp": 2000}), false),
            (json!({"nbf": 1000.5, "exp": 2000}), false),
        ] {
            let Value::Object(token) = claims.clone() else {
                panic!("the claims are an object");
            };
            assert_eq!(UserToken(token).is_valid_at(now), is_valid, "{claims}");
        }
    }
}
