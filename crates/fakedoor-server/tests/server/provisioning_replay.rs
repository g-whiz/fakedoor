//! Replays recordings of the requests that Entra ID sent to a SCIM service, and
//! compares the requests of the emulator with them.
//!
//! The recordings hold a placeholder for each personal value, and keep the IDs
//! that the SCIM service gave to its users. Each test gives some
//! placeholders another form, such as a domain for a user principal name.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use hyper::Method;
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};

use crate::scim_target::{Received, Reply, Target, directory, entry, is_probe};
use crate::support::{TestServer, object};

const DEFAULT: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contract/recordings/scim/entra-default-2026-11.jsonl"
));
const FLAGGED: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contract/recordings/scim/entra-aadoptscim062020-2026-11.jsonl"
));
const CYCLES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contract/recordings/scim/entra-aadoptscim062020-cycle-2026-11.jsonl"
));

/// One recorded exchange. The request is the method, the decoded path, and the
/// body as it was sent.
#[derive(Clone, Debug)]
struct Recorded {
    request: String,
    status: u16,
    response: String,
}

/// The lines `first` to `last` of a recording, with other texts in the place of
/// some placeholders.
fn lines(recording: &str, first: usize, last: usize, texts: &[(&str, String)]) -> Vec<Recorded> {
    let count = last + 1 - first;
    let lines: Vec<_> = recording.lines().skip(first - 1).take(count).collect();
    assert_eq!(lines.len(), count);
    lines
        .into_iter()
        .map(|line| {
            let mut line = line.to_owned();
            for (placeholder, text) in texts {
                line = line
                    .replace(&format!("\"{placeholder}\""), &format!("\"{text}\""))
                    .replace(&format!("%22{placeholder}%22"), &format!("%22{text}%22"));
            }
            let parsed: Value = serde_json::from_str(&line).expect("a line is JSON");
            let body = line
                .split_once("\"body\":")
                .and_then(|(_, rest)| rest.split_once(",\"status\":"))
                .map_or("", |(body, _)| body);
            let path = parsed["path"].as_str().expect("a path").replace('+', " ");
            let path = percent_decode_str(&path).decode_utf8().expect("UTF-8");
            let status = parsed["status"].as_u64().expect("a status");
            Recorded {
                request: format!("{} {path} {body}", parsed["method"].as_str().expect("text")),
                status: status.try_into().expect("a status"),
                response: parsed
                    .get("response")
                    .map_or_else(String::new, Value::to_string),
            }
        })
        .collect()
}

fn request_of(received: &Received) -> String {
    let path = received.decoded_path();
    format!("{} {path} {}", received.method, received.body)
}

#[derive(Default)]
struct Script {
    /// The target IDs of users that a test creates before the recording starts.
    creations: VecDeque<String>,
    exchanges: Vec<Recorded>,
}

struct Replay {
    target: Target,
    script: Arc<Mutex<Script>>,
}

impl Replay {
    async fn start() -> Self {
        let script = Arc::new(Mutex::new(Script::default()));
        let answering = Arc::clone(&script);
        let target = Target::start(move |received| {
            let mut script = answering.lock().expect("no test thread panicked");
            if is_probe(received) {
                return Reply::list(&[]);
            }
            if !script.creations.is_empty() {
                return match received.method.as_str() {
                    "POST" => Reply::json(201, &json!({"id": script.creations.pop_front()})),
                    _ => Reply::list(&[]),
                };
            }
            let request = request_of(received);
            let next = script
                .exchanges
                .iter()
                .position(|recorded| recorded.request == request);
            next.map_or_else(
                || Reply::status(500),
                |next| {
                    let recorded = script.exchanges.remove(next);
                    Reply::text(recorded.status, recorded.response)
                },
            )
        })
        .await;
        Self { target, script }
    }

    fn script(&self, change: impl FnOnce(&mut Script)) {
        change(&mut self.script.lock().expect("no test thread panicked"));
    }

    /// Creates `user` at the target under `target_id` with an on-demand run.
    async fn create(&self, server: &TestServer, user: u32, target_id: &str) {
        self.script(|script| script.creations.push_back(target_id.to_owned()));
        let body = json!({"userId": object(user)});
        let report = server.run_job("on-demand", body).await;
        assert_eq!(entry(&report, user)["targetId"], target_id, "{report}");
        self.target.take();
    }

    /// Answers a run in `mode` with `recorded`, and returns what the emulator
    /// sent after its one probe.
    async fn answer(
        &self,
        server: &TestServer,
        mode: &str,
        body: Value,
        recorded: &[Recorded],
    ) -> Vec<String> {
        self.script(|script| script.exchanges = recorded.to_vec());
        server.run_job(mode, body).await;
        let received = self.target.take();
        let (first, rest) = received.split_first().expect("a probe");
        assert!(is_probe(first), "{first:?}");
        rest.iter().map(request_of).collect()
    }
}

fn requests(recorded: &[Recorded]) -> Vec<String> {
    recorded
        .iter()
        .map(|recorded| recorded.request.clone())
        .collect()
}

fn address(placeholder: &str) -> String {
    format!("{placeholder}@app.test")
}

/// The numbers of the placeholders in one of the two on-demand recordings.
struct OnDemand {
    recording: &'static str,
    query: &'static str,
    /// The first and the last line for the full user, without the probes.
    creation: (usize, usize),
    /// The same for the user who has a display name only.
    small_creation: (usize, usize),
    texts: Vec<(&'static str, String)>,
    full: Value,
    small: Value,
    changed: Value,
    manager: &'static str,
}

fn on_demand_recordings() -> [OnDemand; 2] {
    [
        OnDemand {
            recording: DEFAULT,
            query: "",
            creation: (4, 5),
            small_creation: (7, 8),
            texts: vec![
                ("person-4", address("person-4")),
                ("person-12", address("person-12")),
                ("person-15", address("person-15")),
                ("person-5", "person-7 person-6".to_owned()),
                ("person-16", "person-7 person-17".to_owned()),
            ],
            full: json!({"userPrincipalName": address("person-4"), "mailNickname": "person-26",
                "displayName": "person-7 person-6", "givenName": "person-7", "surname": "person-6",
                "jobTitle": "person-8", "department": "person-9", "employeeId": "person-10"}),
            small: json!({"userPrincipalName": address("person-12"), "mailNickname": "person-27",
                "displayName": "person-13"}),
            changed: json!({"userPrincipalName": address("person-15"),
                "mailNickname": "person-28", "displayName": "person-7 person-17",
                "surname": "person-17", "jobTitle": "person-18", "city": "person-19",
                "businessPhones": ["person-20"], "mobilePhone": "person-21",
                "manager": object(3)}),
            manager: "person-22",
        },
        OnDemand {
            recording: FLAGGED,
            query: "/?aadOptscim062020",
            creation: (7, 8),
            small_creation: (4, 5),
            texts: vec![
                ("person-4", address("person-4")),
                ("person-8", address("person-8")),
                ("person-17", address("person-17")),
                ("person-10", "person-12 person-11".to_owned()),
                ("person-21", "person-12 person-24".to_owned()),
            ],
            full: json!({"userPrincipalName": address("person-8"), "mailNickname": "person-9",
                "displayName": "person-12 person-11", "givenName": "person-12",
                "surname": "person-11", "jobTitle": "person-13", "department": "person-14",
                "employeeId": "person-15"}),
            small: json!({"userPrincipalName": address("person-4"), "mailNickname": "person-5",
                "displayName": "person-6"}),
            changed: json!({"userPrincipalName": address("person-17"),
                "mailNickname": "person-23", "displayName": "person-12 person-24",
                "surname": "person-24", "jobTitle": "person-22", "city": "person-18",
                "businessPhones": ["person-19"], "mobilePhone": "person-20",
                "manager": object(3)}),
            manager: "person-25",
        },
    ]
}

/// A server with the users Ada and Ben as the recordings need them, and with
/// their manager, object ID 3. All three have an assignment.
async fn server_with(users: [&Value; 2]) -> TestServer {
    let mut seed = directory();
    let mut listed = Vec::new();
    for (id, user) in (1..).zip(users) {
        let mut user = user.clone();
        user["id"] = json!(object(id));
        listed.push(user);
    }
    listed.push(json!({"id": object(3), "userPrincipalName": "manager@app.test"}));
    seed["tenants"][0]["users"] = json!(listed);
    let server = TestServer::seeded(&seed).await;
    server.assign(103, 3).await;
    server
}

#[tokio::test]
async fn on_demand_runs_send_the_requests_of_the_recordings_in_both_dialects() {
    for recording in on_demand_recordings() {
        let server = server_with([&recording.full, &recording.small]).await;
        let replay = Replay::start().await;
        let url = format!("{}{}", replay.target.url, recording.query);
        server.put_job(&url, json!({})).await;
        replay.create(&server, 3, recording.manager).await;
        let compare = async |user: u32, (first, last)| {
            let recorded = lines(recording.recording, first, last, &recording.texts);
            let body = json!({"userId": object(user)});
            let sent = replay.answer(&server, "on-demand", body, &recorded).await;
            assert_eq!(sent, requests(&recorded), "lines {first} to {last}");
        };
        compare(1, recording.creation).await;
        compare(2, recording.small_creation).await;
        server.change_user(1, recording.changed.clone()).await;
        compare(1, (10, 13)).await;
        server
            .change_user(1, json!({"accountEnabled": false}))
            .await;
        compare(1, (15, 16)).await;
        server.change_user(1, json!({"accountEnabled": true})).await;
        compare(1, (18, 19)).await;
        server.unassign(102).await;
        compare(2, (21, 22)).await;
    }
}

/// The recorded exchanges and the requests that concern one user, whom any of
/// `names` identifies.
fn about<T: Clone>(all: &[T], request: impl Fn(&T) -> &str, names: &[&str]) -> Vec<T> {
    all.iter()
        .filter(|item| names.iter().any(|name| request(item).contains(name)))
        .cloned()
        .collect()
}

const MISSING: [&str; 3] = [
    "a40899a7-723b-46ba-a2b9-c59f5fad7cbf",
    "person-30@app.test",
    "1aab645c-d85a-4c7f-8895-4aa13d8d4390",
];
const LINKED: [&str; 1] = ["f6964a72-125c-4794-9bbf-81039e7ebcf8"];

/// Runs the initial cycle of the recording, in which the manager of the linked
/// user is `manager`, and returns what is needed for the cycles after it.
async fn initial_cycle(manager: Option<u32>) -> (TestServer, Replay, Vec<(&'static str, String)>) {
    let new_name = format!("{}person-17@app.test", object(2).replace('-', ""));
    let texts = vec![
        ("person-17", address("person-17")),
        ("person-30", address("person-30")),
        ("person-37", new_name),
        ("person-21", "person-12 person-24".to_owned()),
        ("person-32", "person-33 person-24".to_owned()),
    ];
    let missing = json!({"userPrincipalName": address("person-30"), "mailNickname": "person-31",
        "displayName": "person-33 person-24", "givenName": "person-33", "surname": "person-24",
        "jobTitle": "person-22", "city": "person-18", "businessPhones": ["person-19"],
        "mobilePhone": "person-20", "employeeId": "person-34"});
    let linked = json!({"userPrincipalName": address("person-17"), "mailNickname": "person-23",
        "displayName": "person-12 person-24", "givenName": "person-12", "surname": "person-24",
        "jobTitle": "person-22", "city": "person-18", "businessPhones": ["person-19"],
        "mobilePhone": "person-20", "employeeId": "person-15", "department": "person-14"});
    let server = server_with([&missing, &linked]).await;
    let other = json!({"id": object(4), "userPrincipalName": "other@app.test"});
    server.client.change(Method::POST, "/users", &other).await;
    server.assign(104, 4).await;
    let replay = Replay::start().await;
    let url = format!("{}/?aadOptscim062020", replay.target.url);
    let settings = json!({"skipOutOfScopeDeletions": true, "provisionGroups": false});
    server.put_job(&url, settings).await;
    for (user, target_id) in [
        (1, MISSING[0]),
        (2, LINKED[0]),
        (3, "person-25"),
        (4, "person-35"),
    ] {
        replay.create(&server, user, target_id).await;
    }
    for assignment in [103, 104] {
        server.unassign(assignment).await;
    }
    server.change_user(1, json!({"manager": object(4)})).await;
    server
        .change_user(2, json!({"manager": manager.map(object)}))
        .await;

    let mut recorded = lines(CYCLES, 2, 10, &texts);
    let omitted = if manager.is_some() {
        for exchange in &mut recorded {
            exchange.response = exchange
                .response
                .replace(r#","manager":{"value":"person-25"}"#, "");
        }
        r#""value":"""#
    } else {
        r#""value":"person-25""#
    };
    recorded.retain(|exchange| !exchange.request.contains(omitted));
    let sent = replay.answer(&server, "cycle", json!({}), &recorded).await;
    for user in [&MISSING[..], &LINKED[..]] {
        let recorded = about(&recorded, |exchange| &exchange.request, user);
        let sent = about(&sent, |request| request, user);
        assert_eq!(sent, requests(&recorded));
    }
    assert_eq!(sent.len(), 8, "{sent:?}");
    (server, replay, texts)
}

#[tokio::test]
async fn cycles_send_the_requests_of_the_recording_for_a_missing_and_a_deleted_user() {
    let (server, replay, texts) = initial_cycle(None).await;
    server.delete_user(2).await;
    let recorded = lines(CYCLES, 12, 14, &texts);
    let sent = replay.answer(&server, "cycle", json!({}), &recorded).await;
    assert_eq!(sent, requests(&recorded));
    server.purge_user(2).await;
    let recorded = lines(CYCLES, 16, 17, &texts);
    let sent = replay.answer(&server, "cycle", json!({}), &recorded).await;
    assert_eq!(sent, requests(&recorded));
}

#[tokio::test]
async fn cycle_sets_a_manager_that_the_target_lacks_as_the_recording_does() {
    initial_cycle(Some(3)).await;
}
