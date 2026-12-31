//! Paths, page tokens, and batches that are corrupt or cut off, with a token
//! that is valid.

use fakedoor_core::{BaseUrl, BearerToken, Emulator, Entropy, Limits, UnixTime};
use fakedoor_graph::{Progress, Reply, Request, Room, Tables, begin};
use serde_json::Value;

pub(crate) const TENANT: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const DIRECTORY: &str = r#"{"id": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "domains": ["alpha.test"],
    "users": [{"userPrincipalName": "ada@alpha.test"}, {"userPrincipalName": "ben@alpha.test"}],
    "applications": [{"appId": "11111111-2222-3333-4444-555555555555", "displayName": "Web"}],
    "servicePrincipals": [{"appId": "11111111-2222-3333-4444-555555555555"}]}"#;
const MINT: &str = r#"{"appId": "11111111-2222-3333-4444-555555555555",
    "resource": "https://graph.microsoft.com", "claims": {"roles": ["User.Read.All"]}}"#;
const BATCH: &str = r#"{"requests":[{"id":"a","method":"GET","url":"/users?$top=1"},{"id":"b","method":"GET","url":"users","dependsOn":["a"],"headers":{"Content-Type":"application/json"},"body":{}}]}"#;
const PATH: &str =
    "/v1.0/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/users('ada''%40alpha.test')/graph.x()";
const REPLACEMENTS: [&str; 12] = [
    "", "'", "\"", "(", ")", "[", "{", "/", "$", "%", "%ff", "\u{130}",
];

pub(crate) struct Service {
    pub(crate) emulator: Emulator,
    pub(crate) token: BearerToken,
}

impl Service {
    pub(crate) fn new() -> Self {
        let entropy = Entropy::from([7; 32]);
        let emulator = Emulator::new(BaseUrl::localhost(8443), Limits::default(), &entropy)
            .with_graph_permissions(Tables::embedded().permissions());
        let created = emulator.create_tenant(DIRECTORY.as_bytes(), &entropy, UnixTime::EPOCH);
        created.expect("the tenant is valid");
        let minted = emulator.mint_token(TENANT, MINT.as_bytes(), UnixTime::EPOCH);
        let minted = minted.expect("a token is minted").into_string();
        let minted: Value = serde_json::from_str(&minted).expect("the body is JSON");
        let token = minted["token"].as_str().expect("there is a token");
        Self {
            token: BearerToken::new(token.to_owned()),
            emulator,
        }
    }

    fn send(&self, path: &str, query: &str, body: Option<&str>) -> Reply {
        let request = Request {
            method: if body.is_some() { "POST" } else { "GET" },
            path,
            query,
            body: body.unwrap_or_default().as_bytes(),
            content_type: Some("application/json"),
            token: &self.token,
            consistency_level: None,
            prefer: None,
            client_request_id: None,
            now: UnixTime::EPOCH,
        };
        let mut progress = begin(&self.emulator, &request, None);
        let reply = loop {
            match progress {
                Progress::Done(reply) => break reply,
                Progress::Pending { work, .. } => {
                    progress = work.advance(&self.emulator, &request, &mut |_| Room::Reserved);
                }
            }
        };
        assert_ne!(reply.status(), Some(401), "{path}");
        reply
    }
}

/// Every text that lacks an end of `text` or has another character in one
/// place.
fn changed(text: &str) -> impl Iterator<Item = String> {
    text.char_indices().flat_map(move |(at, character)| {
        let (start, rest) = text.split_at(at);
        let end = rest.split_at(character.len_utf8()).1;
        let replaced = REPLACEMENTS.map(|replacement| format!("{start}{replacement}{end}"));
        replaced.into_iter().chain([start.to_owned()])
    })
}

#[test]
fn batch_that_is_cut_off_or_changed_never_panics() {
    let service = Service::new();
    let reply = service.send("/v1.0/$batch", "", Some(BATCH));
    assert_eq!(reply.status(), Some(200));
    for batch in changed(BATCH) {
        let reply = service.send("/v1.0/$batch", "", Some(&batch));
        assert!(matches!(reply.status(), Some(200 | 400)), "{batch}");
    }
}

#[test]
fn path_that_is_cut_off_or_changed_never_panics() {
    let service = Service::new();
    for path in changed(PATH) {
        let reply = service.send(&path, "", None);
        assert!(matches!(reply.status(), Some(200 | 400 | 404)), "{path}");
    }
}

#[test]
fn page_token_that_is_cut_off_or_changed_gives_the_error_for_a_foreign_one() {
    let service = Service::new();
    let first = service.send("/v1.0/users", "$top=1", None).into_body();
    let first: Value = serde_json::from_str(&first).expect("the body is JSON");
    let link = first["@odata.nextLink"].as_str().expect("there is a link");
    let (_, token) = link.split_once("$skiptoken=").expect("there is a token");
    let send = |token: &str| {
        let query = format!("$top=1&$skiptoken={token}");
        service.send("/v1.0/users", &query, None).status()
    };
    assert_eq!(send(token), Some(200));
    for text in changed(token) {
        assert_eq!(send(&text), Some(400), "{text}");
    }
}
