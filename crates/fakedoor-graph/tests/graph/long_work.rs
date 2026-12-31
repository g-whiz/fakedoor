//! Requests whose work has several parts: what they reserve in between, and what
//! can change until the next part.

use fakedoor_core::UnixTime;
use fakedoor_graph::{Progress, Reply, Request, Room, begin};
use serde_json::{Value, json};

use crate::hostile_requests::{Service, TENANT};

const START: UnixTime = UnixTime::EPOCH;

/// Sends `body` to `path`, and calls `between` before each part of the work.
fn send(
    service: &Service,
    path: &str,
    body: &str,
    mut reserve: impl FnMut(usize) -> Room,
    mut between: impl FnMut(&mut Request<'_>),
) -> (Reply, Vec<bool>) {
    let mut request = Request {
        method: if body.is_empty() { "GET" } else { "POST" },
        path,
        query: "",
        body: body.as_bytes(),
        content_type: Some("application/json"),
        token: &service.token,
        consistency_level: None,
        prefer: None,
        client_request_id: None,
        now: START,
    };
    let mut needs_body = Vec::new();
    let mut progress = begin(&service.emulator, &request, None);
    loop {
        match progress {
            Progress::Done(reply) => return (reply, needs_body),
            Progress::Pending { work, .. } => {
                needs_body.push(work.needs_body());
                between(&mut request);
                progress = work.advance(&service.emulator, &request, &mut reserve);
            }
        }
    }
}

fn batch(urls: &[&str]) -> String {
    let items = urls.iter().enumerate();
    let items = items.map(|(id, url)| json!({"id": id.to_string(), "method": "GET", "url": url}));
    json!({"requests": items.collect::<Vec<_>>()}).to_string()
}

fn inject(service: &Service, outcome: &Value) {
    let fault = json!({"match": {"endpoint": "graph"}, "outcome": outcome}).to_string();
    let created = service.emulator.create_fault(TENANT, fault.as_bytes());
    created.expect("the fault is valid");
}

fn parsed(reply: Reply) -> Value {
    serde_json::from_str(&reply.into_body()).expect("the body is JSON")
}

#[test]
fn batch_reserves_its_items_and_the_error_of_each_one_and_its_body() {
    let service = Service::new();
    let long = format!("/robots?{}", "a".repeat(8000));
    let urls = [long.as_str(); 20];
    let mut sizes = Vec::new();
    let reserve = |bytes| {
        sizes.push(bytes);
        Room::Reserved
    };
    let (reply, needs_body) = send(&service, "/v1.0/$batch", &batch(&urls), reserve, |_| {});
    let body = reply.into_body();
    let items = long.len() * urls.len();
    assert!(sizes.first().is_some_and(|first| *first >= items));
    let (Some(last), responses) = (sizes.last(), body.len() - 40) else {
        panic!("the batch reserves nothing");
    };
    assert!(*last >= items + responses + body.len(), "{last}");
    assert!(*last < items + 2 * body.len() + 1000, "{last}");
    assert!(sizes.is_sorted());
    assert_eq!(needs_body.iter().filter(|needs| **needs).count(), 1);
}

#[test]
fn answer_without_memory_says_whether_a_later_one_can_have_it() {
    let service = Service::new();
    let occupied = "fakedoor: other answers take all memory that the emulator has for them.";
    let never = "fakedoor: the answer is larger than all memory that the emulator has for answers.";
    for (room, message) in [(Room::Occupied, occupied), (Room::Insufficient, never)] {
        let (reply, _) = send(&service, "/v1.0/users", "", |_| room, |_| {});
        assert_eq!(reply.status(), Some(503));
        assert_eq!(parsed(reply)["error"]["message"], message);
    }

    let batch = batch(&["/users", "/robots"]);
    let mut most = 0;
    let measure = |bytes: usize| {
        most = most.max(bytes);
        Room::Reserved
    };
    send(&service, "/v1.0/$batch", &batch, measure, |_| {});
    let below = |limit: usize| {
        move |bytes: usize| {
            if bytes <= limit {
                Room::Reserved
            } else {
                Room::Occupied
            }
        }
    };
    let (reply, _) = send(&service, "/v1.0/$batch", &batch, below(3000), |_| {});
    let body = parsed(reply);
    assert_eq!(body["responses"][0]["status"], 503);
    assert_eq!(body["responses"][1]["status"], 400);
    let (reply, _) = send(&service, "/v1.0/$batch", &batch, below(1500), |_| {});
    assert_eq!(reply.status(), Some(503));
    assert_eq!(parsed(reply)["error"]["message"], occupied);
}

#[test]
fn request_finishes_on_its_tenant_after_the_tenant_is_deleted() {
    let service = Service::new();
    let delete = |_: &mut Request<'_>| {
        let deleted = service.emulator.delete_tenant(TENANT);
        deleted.expect("the tenant exists");
    };
    let (reply, _) = send(&service, "/v1.0/users", "", |_| Room::Reserved, delete);
    assert_eq!(reply.status(), Some(200));
}

#[test]
fn batch_and_its_items_have_the_time_after_the_delay_of_a_fault() {
    let service = Service::new();
    let later = |request: &mut Request<'_>| {
        if request.now == START {
            request.now = UnixTime::from_seconds(60).expect("the time is valid");
        }
    };
    let first_part = std::cell::Cell::new(true);
    let after_the_delay = |request: &mut Request<'_>| {
        if !first_part.replace(false) {
            later(request);
        }
    };
    inject(&service, &json!({"delayMs": 1}));
    let batch = batch(&["/robots"]);
    let (reply, _) = send(
        &service,
        "/v1.0/$batch",
        &batch,
        |_| Room::Reserved,
        after_the_delay,
    );
    let item = &parsed(reply)["responses"][0]["body"]["error"]["innerError"];
    assert_eq!(item["date"], "1970-01-01T00:01:00");
    let log = service.emulator.requests(TENANT).expect("there is a log");
    let log: Value = serde_json::from_str(&log.into_string()).expect("the log is JSON");
    assert_eq!(log["value"][0]["time"], log["value"][1]["time"], "{log}");
}
