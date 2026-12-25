//! Many tenants under parallel sign-in. Each visitor signs in to a tenant of
//! its own and keeps everything that the server sends, and a search then looks
//! for the identifiers of every other tenant in it.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write;

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use hyper::Method;
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
use tokio::task::JoinSet;

use crate::browser::{FORM_HEADERS, code, filled, new_cookie, parameter};
use crate::code::{assert_refused, claims};
use crate::refresh::refresh_token;
use crate::support::{Answer, Client, FORM, TestServer, encode_form};

const TENANTS: usize = 100;
const GUID_LENGTH: usize = 36;
const GRAPH: &str = "00000003-0000-0000-c000-000000000000";
const ON_BEHALF_OF: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
/// The lengths of a random text: 43 for a subject, a code, or a session, and 129
/// for a refresh token.
const RANDOM_LENGTHS: [usize; 2] = [43, 129];

/// What a name in the seed of a tenant contains, followed by its number.
const NAME: &str = "tenant";

#[derive(Clone, Copy)]
enum Kind {
    Tenant = 1,
    Ada,
    Ben,
    Group,
    Role,
    Web,
    WebPrincipal,
    Orders,
    OrdersPrincipal,
    Billing,
    BillingPrincipal,
}

impl Kind {
    const ALL: [Self; 11] = [
        Self::Tenant,
        Self::Ada,
        Self::Ben,
        Self::Group,
        Self::Role,
        Self::Web,
        Self::WebPrincipal,
        Self::Orders,
        Self::OrdersPrincipal,
        Self::Billing,
        Self::BillingPrincipal,
    ];

    /// The identifier of this object in the tenant with this number.
    fn id(self, tenant: usize) -> String {
        format!("{:08x}-1111-4222-8333-{tenant:012}", self as u32)
    }
}

fn name(tenant: usize) -> String {
    format!("{NAME}{tenant:03}")
}

/// The seed of one tenant, in which every value names the tenant.
fn tenant_seed(tenant: usize) -> Value {
    let id = |kind: Kind| kind.id(tenant);
    let name = name(tenant);
    let user = |kind, first: &str| {
        json!({"id": id(kind), "userPrincipalName": format!("{first}@{name}.test"),
            "displayName": format!("{first} {name}"), "mail": format!("{first}@{name}.test"),
            "accountEnabled": true})
    };
    let api = |kind, title: &str, version| {
        json!({"appId": id(kind), "displayName": format!("{title} {name}"),
            "identifierUris": [format!("api://{name}/{title}")],
            "passwordCredentials": [{"secretText": format!("secret-{name}")}],
            "api": {"requestedAccessTokenVersion": version,
                "oauth2PermissionScopes": [{"value": "read"}]},
            "groupMembershipClaims": "SecurityGroup"})
    };
    let mut orders = api(Kind::Orders, "orders", 2);
    orders["appRoles"] = json!([{"id": id(Kind::Role), "value": format!("role.{name}"),
        "allowedMemberTypes": ["User"]}]);
    json!({
        "id": id(Kind::Tenant),
        "domains": [format!("{name}.test")],
        "seed": tenant,
        "users": [user(Kind::Ada, "ada"), user(Kind::Ben, "ben")],
        "groups": [{"id": id(Kind::Group), "displayName": format!("group {name}"),
            "members": [id(Kind::Ada)]}],
        "applications": [
            {"appId": id(Kind::Web), "displayName": format!("web {name}"),
             "web": {"redirectUris": [format!("https://{name}.example/callback")]},
             "passwordCredentials": [{"secretText": format!("secret-{name}")}],
             "groupMembershipClaims": "SecurityGroup",
             "optionalClaims": {"idToken": [{"name": "sid"}, {"name": "login_hint"}]}},
            orders,
            api(Kind::Billing, "billing", 1),
        ],
        "servicePrincipals": [
            {"appId": id(Kind::Web), "id": id(Kind::WebPrincipal)},
            {"appId": id(Kind::Orders), "id": id(Kind::OrdersPrincipal)},
            {"appId": id(Kind::Billing), "id": id(Kind::BillingPrincipal)},
        ],
        "appRoleAssignments": [{"principalId": id(Kind::Ada),
            "resourceId": id(Kind::OrdersPrincipal), "appRoleId": id(Kind::Role)}],
        "oauth2PermissionGrants": [{"clientId": id(Kind::OrdersPrincipal),
            "resourceId": id(Kind::BillingPrincipal), "consentType": "AllPrincipals",
            "scope": "read"}],
    })
}

/// The secrets that a visitor got, which another tenant has to refuse.
#[derive(Clone, Default)]
struct Issued {
    /// The session cookie, as `name=value`.
    cookie: String,
    code: String,
    refresh_token: String,
    access_token: String,
}

/// A browser and an application of one tenant.
struct Visitor {
    client: Client,
    tenant: usize,
    issued: Issued,
    /// The value of the header `client-request-id` of each request, in order.
    sent: Vec<String>,
    /// The headers and the body of each answer.
    received: String,
    /// The same for the rotations of the keys, whose answers list every key and
    /// not only those that the tenant publishes.
    rotations: String,
}

impl Visitor {
    fn new(client: Client, tenant: usize) -> Self {
        Self {
            client,
            tenant,
            issued: Issued::default(),
            sent: Vec::new(),
            received: String::new(),
            rotations: String::new(),
        }
    }

    fn id(&self, kind: Kind) -> String {
        kind.id(self.tenant)
    }

    fn api(&self, title: &str) -> String {
        format!("api://{}/{title}", name(self.tenant))
    }

    fn redirect_uri(&self) -> String {
        format!("https://{}.example/callback", name(self.tenant))
    }

    /// The path of an endpoint, which names the tenant by its ID or, in every
    /// second tenant, by its domain.
    fn path(&self, endpoint: &str) -> String {
        if self.tenant.is_multiple_of(2) {
            format!("/{}/{endpoint}", self.id(Kind::Tenant))
        } else {
            format!("/{}.test/{endpoint}", name(self.tenant))
        }
    }

    /// Sends a request that the log of the tenant has to show, and keeps the
    /// answer.
    async fn send(
        &mut self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Answer {
        let id = format!("{:08x}-5555-4666-8777-{:012}", self.sent.len(), self.tenant);
        let mut headers = headers.to_vec();
        headers.push(("client-request-id", &id));
        let answer = self.client.send(method, path, &headers, body).await;
        assert_eq!(answer.header("client-request-id"), Some(&*id), "{path}");
        keep(&mut self.received, &answer);
        self.sent.push(id);
        answer
    }

    async fn get(&mut self, endpoint: &str) -> Answer {
        let path = self.path(endpoint);
        self.send(Method::GET, &path, &[], "").await
    }

    /// Reads the control API of the tenant, which has no log.
    async fn read(&mut self, path: &str) -> Value {
        let answer = self.client.read_in(&self.id(Kind::Tenant), path).await;
        keep(&mut self.received, &answer);
        answer.json()
    }

    async fn post(&self, path: &str, body: &Value) -> Answer {
        let tenant = self.id(Kind::Tenant);
        self.client
            .change_in(&tenant, Method::POST, path, body)
            .await
    }

    async fn rotate_keys(&mut self) {
        let answer = self.post("/signingKeys/rotate", &json!({})).await;
        keep(&mut self.rotations, &answer);
    }

    async fn add_fault(&mut self, fault: &Value) {
        let answer = self.post("/faults", fault).await;
        keep(&mut self.received, &answer);
    }

    async fn authorize(&mut self, changes: &[(&str, &str)], cookies: &str) -> Answer {
        let scope = format!(
            "openid profile email offline_access {}/read",
            self.api("orders")
        );
        let (client, redirect_uri) = (self.id(Kind::Web), self.redirect_uri());
        let [state, nonce] = ["state", "nonce"].map(|kind| format!("{kind} {}", name(self.tenant)));
        let mut parameters = vec![
            ("client_id", &*client),
            ("redirect_uri", &*redirect_uri),
            ("response_type", "code"),
            ("scope", &*scope),
            ("state", &*state),
            ("nonce", &*nonce),
        ];
        parameters.extend(changes);
        let path = format!(
            "{}?{}",
            self.path("oauth2/v2.0/authorize"),
            encode_form(&parameters)
        );
        self.send(Method::GET, &path, &[("cookie", cookies)], "")
            .await
    }

    /// Submits the form of `page` and keeps the session that starts.
    async fn submit(&mut self, page: &Answer, account: Option<&str>, button: &str) -> Answer {
        let (path, body) = filled(page, account, button);
        let cookie = self.issued.cookie.clone();
        let mut headers = FORM_HEADERS.to_vec();
        headers.push(("cookie", &cookie));
        let answer = self.send(Method::POST, &path, &headers, &body).await;
        if let Some(cookie) = new_cookie(&answer) {
            cookie.clone_into(&mut self.issued.cookie);
        }
        answer
    }

    /// Sends a grant to the token endpoint as the application `client`.
    async fn token(&mut self, client: Kind, grant: &str, parameters: &[(&str, &str)]) -> Answer {
        let secret = format!("secret-{}", name(self.tenant));
        let client = self.id(client);
        let mut all = vec![
            ("grant_type", grant),
            ("client_id", &*client),
            ("client_secret", &*secret),
        ];
        all.extend(parameters);
        let path = self.path("oauth2/v2.0/token");
        self.send(
            Method::POST,
            &path,
            &[("content-type", FORM)],
            &encode_form(&all),
        )
        .await
    }

    async fn redeem(&mut self, code: &str) -> Answer {
        let redirect_uri = self.redirect_uri();
        let parameters = [("code", code), ("redirect_uri", &*redirect_uri)];
        self.token(Kind::Web, "authorization_code", &parameters)
            .await
    }

    async fn refresh(&mut self, token: &str, scope: &str) -> Answer {
        let parameters = [("refresh_token", token), ("scope", scope)];
        self.token(Kind::Web, "refresh_token", &parameters).await
    }

    async fn exchange(&mut self, assertion: &str) -> Answer {
        let scope = format!("{}/read", self.api("billing"));
        let parameters = [
            ("requested_token_use", "on_behalf_of"),
            ("assertion", assertion),
            ("scope", &*scope),
        ];
        self.token(Kind::Orders, ON_BEHALF_OF, &parameters).await
    }

    /// Fails unless a token is for Ada of this tenant.
    fn assert_own(&self, claims: &Value) {
        assert_eq!(claims["tid"], self.id(Kind::Tenant));
        assert_eq!(claims["oid"], self.id(Kind::Ada));
        assert_eq!(claims["groups"], json!([self.id(Kind::Group)]));
    }
}

fn keep(kept: &mut String, answer: &Answer) {
    writeln!(kept, "{:?}\n{}", answer.headers, answer.text).expect("a text takes everything");
}

fn name_and_value(cookie: &str) -> (&str, &str) {
    cookie.split_once('=').expect("the cookie has a value")
}

/// Rotates the keys as often as [`published`] says, signs Ada in, and redeems
/// the code at once, because it could expire while other visitors still sign in.
async fn sign_in(mut visitor: Visitor, _: Issued) -> Visitor {
    for _ in 0..visitor.tenant % 4 {
        visitor.rotate_keys().await;
    }
    visitor.get("v2.0/.well-known/openid-configuration").await;
    visitor.get("discovery/v2.0/keys").await;
    let page = visitor.authorize(&[], "").await;
    let consent = visitor.submit(&page, Some("ada"), "sign-in").await;
    let answer = visitor.submit(&consent, None, "accept").await;
    let code = code(&answer);
    let answer = visitor.redeem(&code).await;
    visitor.issued.code = code;
    visitor.assert_own(&claims(&answer, "id_token"));
    visitor.assert_own(&claims(&answer, "access_token"));
    visitor.issued.refresh_token = refresh_token(&answer);
    visitor.issued.access_token = answer.text_field("access_token");
    visitor
}

/// Uses the tokens and the session, and tries the secrets of another tenant.
async fn use_tokens(mut visitor: Visitor, foreign: Issued) -> Visitor {
    let own = visitor.issued.clone();

    let refused = visitor.redeem(&foreign.code).await;
    assert_refused(&refused, "invalid_grant", 70000);

    let graph = "openid profile email";
    let refused = visitor.refresh(&foreign.refresh_token, graph).await;
    assert_refused(&refused, "invalid_grant", 70000);
    let refreshed = visitor.refresh(&own.refresh_token, graph).await;
    let bearer = format!("Bearer {}", refreshed.text_field("access_token"));
    let headers = [("authorization", &*bearer)];
    let described = visitor
        .send(Method::GET, "/oidc/userinfo", &headers, "")
        .await;
    let email = format!("ada@{}.test", name(visitor.tenant));
    assert_eq!(described.text_field("email"), email);

    let refused = visitor.exchange(&foreign.access_token).await;
    assert_refused(&refused, "invalid_grant", 50013);
    let exchanged = visitor.exchange(&own.access_token).await;
    visitor.assert_own(&claims(&exchanged, "access_token"));

    let message = format!("fault of {}", name(visitor.tenant));
    let fault = json!({"match": {"grantType": "client_credentials"},
        "outcome": {"aadsts": 50196, "message": message}});
    visitor.add_fault(&fault).await;
    let scope = format!("{}/.default", visitor.api("orders"));
    let parameters = [("scope", &*scope)];
    let grant = "client_credentials";
    let failed = visitor.token(Kind::Web, grant, &parameters).await;
    let description = failed.text_field("error_description");
    assert!(description.contains(&message), "{description}");
    let answer = visitor.token(Kind::Web, grant, &parameters).await;
    let claims = claims(&answer, "access_token");
    assert_eq!(claims["oid"], visitor.id(Kind::WebPrincipal));

    let silent = [("prompt", "none")];
    let (own_name, _) = name_and_value(&own.cookie);
    let (_, foreign_value) = name_and_value(&foreign.cookie);
    let renamed = format!("{own_name}={foreign_value}");
    for foreign_only in [&foreign.cookie, &renamed] {
        let answer = visitor.authorize(&silent, foreign_only).await;
        let error = parameter(&answer, "error");
        assert_eq!(error.as_deref(), Some("login_required"));
    }
    let both = format!("{}; {}", foreign.cookie, own.cookie);
    let answer = visitor.authorize(&silent, &both).await;
    let answer = visitor.redeem(&code(&answer)).await;
    visitor.assert_own(&self::claims(&answer, "id_token"));
    visitor
}

/// Ends the session, and shows that it has ended.
async fn log_out(mut visitor: Visitor, foreign: Issued) -> Visitor {
    let cookies = format!("{}; {}", foreign.cookie, visitor.issued.cookie);
    let redirect_uri = visitor.redirect_uri();
    let query = encode_form(&[("post_logout_redirect_uri", &redirect_uri)]);
    let path = format!("{}?{query}", visitor.path("oauth2/v2.0/logout"));
    let headers = [("cookie", &*cookies)];
    let answer = visitor.send(Method::GET, &path, &headers, "").await;
    assert_eq!(answer.header("location"), Some(&*redirect_uri));
    let page = visitor.authorize(&[], &cookies).await;
    assert!(page.text.contains("value=\"sign-in\""), "{}", page.text);
    visitor
}

/// Reads the request log, which has to show the requests of this visitor and no
/// other, and what the tenant holds.
async fn inspect(mut visitor: Visitor, _: Issued) -> Visitor {
    let log = visitor.read("/requests").await;
    let entries = log["value"].as_array().expect("a list").iter();
    let logged: Vec<_> = entries
        .map(|entry| entry["correlationId"].as_str().expect("an ID").to_owned())
        .collect();
    assert_eq!(logged, visitor.sent, "{}", visitor.tenant);
    for path in ["/users", "/applications", "/oauth2PermissionGrants"] {
        visitor.read(path).await;
    }
    visitor
}

/// Runs `step` for all visitors at once. Each gets what the one after it was
/// issued before.
async fn together<F>(visitors: Vec<Visitor>, step: fn(Visitor, Issued) -> F) -> Vec<Visitor>
where
    F: Future<Output = Visitor> + Send + 'static,
{
    let mut foreign: Vec<_> = visitors
        .iter()
        .map(|visitor| visitor.issued.clone())
        .collect();
    foreign.rotate_left(1);
    let mut running = JoinSet::new();
    for (visitor, foreign) in visitors.into_iter().zip(foreign) {
        running.spawn(step(visitor, foreign));
    }
    let mut visitors = running.join_all().await;
    visitors.sort_unstable_by_key(|visitor| visitor.tenant);
    visitors
}

fn is_guid(text: &str) -> bool {
    text.bytes().enumerate().all(|(index, byte)| match index {
        8 | 13 | 18 | 23 => byte == b'-',
        _ => byte.is_ascii_hexdigit(),
    })
}

/// Adds every identifier in `text` to `found`, also those in an encoded part,
/// such as the claims of a token: GUIDs, the names of tenants, random texts, and
/// those in `key_ids`. A certificate, which many tenants show, counts as one long
/// text.
fn find_identifiers(text: &str, key_ids: &[String], found: &mut BTreeSet<String>) {
    let text = percent_decode_str(text).decode_utf8_lossy();
    for (dash, _) in text.match_indices('-') {
        let start = dash.checked_sub(8);
        let guid = start.and_then(|start| text.get(start..start + GUID_LENGTH));
        found.extend(guid.filter(|guid| is_guid(guid)).map(str::to_lowercase));
    }
    let lowercase = text.to_ascii_lowercase();
    for (start, _) in lowercase.match_indices(NAME) {
        let digits = start + NAME.len();
        let number = lowercase.get(digits..digits + 3);
        let number = number.and_then(|number| number.parse().ok());
        found.extend(number.map(name));
    }
    let is_separator =
        |character: char| !(character.is_ascii_alphanumeric() || "-_+/".contains(character));
    for word in text.split(is_separator) {
        let is_mixed = word.contains(|character: char| character.is_ascii_uppercase())
            && word.contains(|character: char| character.is_ascii_lowercase());
        if key_ids.iter().any(|id| id == word) || (is_mixed && RANDOM_LENGTHS.contains(&word.len()))
        {
            found.insert(word.to_owned());
        }
        let decoded = BASE64_URL_SAFE_NO_PAD.decode(word).ok();
        let decoded = decoded.and_then(|bytes| String::from_utf8(bytes).ok());
        if let Some(decoded) = decoded.filter(|decoded| decoded.len() >= GUID_LENGTH) {
            find_identifiers(&decoded, key_ids, found);
        }
    }
}

/// The keys that a tenant publishes after `tenant % 4` rotations: the active one
/// and the one before it.
fn published(tenant: usize, key_ids: &[String]) -> [&String; 2] {
    [tenant, tenant + 3].map(|key| &key_ids[key % 4])
}

/// Every identifier that a visitor received although it belongs to another
/// tenant. A random one belongs to the first tenant that showed it, so it counts
/// as foreign only if the tenant that it was made for showed it too.
fn leaks(visitors: &[Visitor], key_ids: &[String]) -> Vec<String> {
    let mut owners: HashMap<String, usize> = HashMap::new();
    for Visitor { tenant, .. } in visitors {
        owners.insert(name(*tenant), *tenant);
        owners.extend(Kind::ALL.map(|kind| (kind.id(*tenant), *tenant)));
    }
    let mut leaks = Vec::new();
    for visitor in visitors {
        let tenant = visitor.tenant;
        let mut found = BTreeSet::new();
        find_identifiers(&visitor.received, key_ids, &mut found);
        find_identifiers(&visitor.rotations, &[], &mut found);
        let mut own = Kind::ALL.map(|kind| kind.id(tenant)).to_vec();
        let Issued {
            cookie,
            code,
            refresh_token,
            ..
        } = &visitor.issued;
        let (_, session) = name_and_value(cookie);
        own.extend([session, code, refresh_token].map(str::to_owned));
        own.retain(|identifier| !found.contains(identifier));
        assert!(own.is_empty(), "the search missed {own:?}");
        for identifier in found {
            let is_foreign = if key_ids.contains(&identifier) {
                !published(tenant, key_ids).contains(&&identifier)
            } else {
                identifier != GRAPH && *owners.entry(identifier.clone()).or_insert(tenant) != tenant
            };
            if is_foreign {
                leaks.push(format!("tenant {tenant} shows {identifier}"));
            }
        }
    }
    leaks
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tenants_under_parallel_sign_in_show_no_identifier_of_another() {
    let tenants: Vec<_> = (0..TENANTS).map(tenant_seed).collect();
    let server = TestServer::seeded(&json!({"tenants": tenants})).await;
    let mut visitors: Vec<_> = (0..TENANTS)
        .map(|tenant| Visitor::new(server.client.clone(), tenant))
        .collect();
    visitors = together(visitors, sign_in).await;
    visitors = together(visitors, use_tokens).await;
    visitors = together(visitors, log_out).await;
    visitors = together(visitors, inspect).await;

    let path = format!("/_fakedoor/v1/tenants/{}/signingKeys", Kind::Tenant.id(0));
    let keys = server.client.get(&path).await.json();
    let keys = keys["value"].as_array().expect("a list").iter();
    let key_ids: Vec<_> = keys
        .map(|key| key["kid"].as_str().expect("the key has an ID").to_owned())
        .collect();
    let leaks = leaks(&visitors, &key_ids);
    assert!(leaks.is_empty(), "{} leaks: {leaks:#?}", leaks.len());
    assert_eq!(server.stop().await, "", "every request names a tenant");
}
