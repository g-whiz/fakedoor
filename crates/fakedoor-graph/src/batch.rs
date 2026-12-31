//! Batches, which send several requests as one.

use std::collections::HashMap;
use std::fmt;

use fakedoor_core::{BatchPlace, Emulator, Guid};
use serde_json::{Map, Value};

use crate::error::{GraphError, LimitStatus};
use crate::json::Fields;
use crate::path::{Address, Destination, VERSION};
use crate::request::{LONGEST_TARGET_BYTES, Request};
use crate::service::{Answer, Body, Call, Reserve, text_of};

const MOST_ITEMS: usize = 20;
const LONGEST_ID_BYTES: usize = 256;
/// More than what an answer to an item adds to its body, which is the `id` with
/// its escapes and the headers.
const MOST_BYTES_AROUND_A_BODY: usize = 4 * 1024;
/// The headers that the emulator reads, in lowercase.
const HEADERS: [&str; 5] = [
    AUTHORIZATION,
    "client-request-id",
    "consistencylevel",
    CONTENT_TYPE,
    "prefer",
];
const AUTHORIZATION: &str = "authorization";
const CONTENT_TYPE: &str = "content-type";
const START: &str = "{\"responses\":[";
const END: &str = "]}";

/// The members of an item, before the check that they fit together.
struct ItemSpec {
    id: String,
    method: String,
    url: String,
    headers: Map<String, Value>,
    has_body: bool,
    depends_on: Vec<String>,
}

struct Item {
    id: String,
    method: String,
    /// The path and the query, or `None` if they are too long.
    url: Option<String>,
    /// The values of [`HEADERS`] that the item has.
    headers: HashMap<&'static str, String>,
    /// The index of the earlier item that has to succeed first.
    needed: Option<usize>,
}

/// A batch whose items run one after the other.
pub(crate) struct Batch {
    items: std::vec::IntoIter<Item>,
    /// The length of the texts in all items.
    item_bytes: usize,
    failed: Vec<bool>,
    /// The answers so far, each as JSON.
    responses: Vec<String>,
    /// The length of all of them together.
    held: usize,
    log_lines: Vec<String>,
}

/// Leaves out the items and their answers, because both can hold a secret.
impl fmt::Debug for Batch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Batch")
            .field("responses", &self.responses.len())
            .finish_non_exhaustive()
    }
}

impl Batch {
    /// Reads and checks the whole batch, so that an error in its form runs no
    /// item.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, GraphError> {
        let items = parse(bytes)?;
        Ok(Self {
            item_bytes: items.iter().map(Item::bytes).sum(),
            items: items.into_iter(),
            failed: Vec::new(),
            responses: Vec::new(),
            held: 0,
            log_lines: Vec::new(),
        })
    }

    pub(crate) fn is_complete(&self) -> bool {
        self.items.as_slice().is_empty()
    }

    /// Runs the next item of the batch with the `request-id` in `id`, or refuses
    /// it if the item that it needs has failed.
    ///
    /// It fails if there is no memory even for the error of an item.
    pub(crate) fn advance(
        &mut self,
        emulator: &Emulator,
        request: &Request<'_>,
        id: Guid,
        reserve: &mut Reserve<'_>,
    ) -> Result<(), GraphError> {
        let Some(item) = self.items.next() else {
            return Ok(());
        };
        let depends_on_failure = item
            .needed
            .is_some_and(|index| self.failed.get(index).copied().unwrap_or(true));
        let refusal = depends_on_failure.then(GraphError::failed_dependency);
        let mut answer = item.answer(emulator, request, id, refusal, &mut |bytes| {
            reserve(self.bytes_with(bytes.saturating_add(MOST_BYTES_AROUND_A_BODY)))
        });
        self.log_lines.extend(answer.log_line.take());
        self.failed.push(answer.status >= 400);
        let response = item.response(answer);
        reserve(self.bytes_with(response.len())).check()?;
        self.held = self.held.saturating_add(response.len());
        self.responses.push(response);
        Ok(())
    }

    /// The length of what the batch holds.
    pub(crate) fn bytes(&self) -> usize {
        self.bytes_with(0)
    }

    /// The length of what the batch holds with one more response of the length
    /// `response`. The responses count twice, because [`Self::take_body`] copies
    /// them.
    fn bytes_with(&self, response: usize) -> usize {
        let responses = self.held.saturating_add(response);
        let body = responses.saturating_add(START.len() + MOST_ITEMS + END.len());
        self.item_bytes
            .saturating_add(responses)
            .saturating_add(body)
    }

    /// The body, which takes no more memory than its length.
    pub(crate) fn take_body(&mut self) -> String {
        let responses = std::mem::take(&mut self.responses);
        let length = self.held.saturating_add(responses.len());
        let length = length.saturating_add(START.len() + END.len());
        let mut body = String::with_capacity(length);
        body.push_str(START);
        for (index, response) in responses.into_iter().enumerate() {
            if index > 0 {
                body.push(',');
            }
            body.push_str(&response);
        }
        body.push_str(END);
        body
    }

    /// The lines for the process log.
    pub(crate) fn into_log_lines(self) -> Vec<String> {
        self.log_lines
    }
}

/// Refuses a member that has another type than `wanted`, which starts with an
/// article. The `place` of the member holds no value.
fn wrong_type(place: &str, wanted: &str) -> GraphError {
    GraphError::malformed_batch(&format!("{place} has to be {wanted}."))
}

impl ItemSpec {
    /// Reads the item with the index `index`. An optional member can be `null`.
    ///
    /// Microsoft's library for Python writes an empty `depends_on` into every
    /// item, which means nothing. One with an entry is an unknown member.
    fn parse(index: usize, item: Value) -> Result<Self, GraphError> {
        let place = |name: &str| format!("'requests[{index}].{name}'");
        let Value::Object(mut members) = item else {
            let place = format!("'requests[{index}]'");
            return Err(wrong_type(&place, "an object"));
        };
        let mut text = |name: &str| match members.remove(name) {
            Some(Value::String(text)) => Ok(text),
            Some(_) | None => Err(wrong_type(&place(name), "a text")),
        };
        let (id, method, url) = (text("id")?, text("method")?, text("url")?);
        let headers = match members.remove("headers") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(headers)) => headers,
            Some(_) => return Err(wrong_type(&place("headers"), "an object")),
        };
        let wrong_list = || wrong_type(&place("dependsOn"), "a list of texts");
        let depends_on = match members.remove("dependsOn") {
            None | Some(Value::Null) => Vec::new(),
            Some(list) => serde_json::from_value(list).ok().ok_or_else(wrong_list)?,
        };
        let body = members.remove("body");
        if members.get("depends_on") == Some(&Value::Array(Vec::new())) {
            members.remove("depends_on");
        }
        if let Some(name) = members.keys().next() {
            return Err(GraphError::not_emulated(
                &format!("member of 'requests[{index}]' with the name"),
                name,
            ));
        }
        Ok(Self {
            id,
            method,
            url,
            headers,
            has_body: body.is_some_and(|body| !body.is_null()),
            depends_on,
        })
    }
}

/// The items of a batch, which are at least one.
fn requests(bytes: &[u8]) -> Result<Vec<Value>, GraphError> {
    let json: Value = serde_json::from_slice(bytes)
        .ok()
        .ok_or_else(GraphError::unreadable_json)?;
    let Value::Object(mut members) = json else {
        return Err(wrong_type("a batch", "an object"));
    };
    let requests = match members.remove("requests") {
        Some(Value::Array(requests)) if !requests.is_empty() => requests,
        Some(_) | None => {
            return Err(wrong_type("'requests'", "a list of at least one object"));
        }
    };
    match members.keys().next() {
        Some(name) => Err(GraphError::not_emulated(
            "member of a batch with the name",
            name,
        )),
        None => Ok(requests),
    }
}

/// Reads and checks the whole batch, so that an error in its form runs no item.
fn parse(bytes: &[u8]) -> Result<Vec<Item>, GraphError> {
    let requests = requests(bytes)?;
    if requests.len() > MOST_ITEMS {
        return Err(GraphError::batch_too_long());
    }
    let mut specs = Vec::new();
    let mut places: HashMap<String, usize> = HashMap::new();
    for (index, request) in requests.into_iter().enumerate() {
        let spec = ItemSpec::parse(index, request)?;
        if spec.id.len() > LONGEST_ID_BYTES {
            return Err(GraphError::malformed_batch(&format!(
                "'requests[{index}].id' has at most {LONGEST_ID_BYTES} bytes."
            )));
        }
        if places.insert(spec.id.to_lowercase(), index).is_some() {
            return Err(GraphError::repeated_batch_id(&spec.id));
        }
        specs.push(spec);
    }
    let needed = dependencies(&specs, &places)?;
    specs
        .into_iter()
        .zip(needed)
        .map(|(spec, needed)| Item::new(spec, needed))
        .collect()
}

/// The index of the item on which each item depends, for one of the patterns
/// that a batch can have: every item depends on the one before it, or every item
/// that depends on another one depends on the same.
fn dependencies(
    specs: &[ItemSpec],
    places: &HashMap<String, usize>,
) -> Result<Vec<Option<usize>>, GraphError> {
    let mut needed = Vec::new();
    for (index, spec) in specs.iter().enumerate() {
        needed.push(match spec.depends_on.as_slice() {
            [] => None,
            [id] => Some(
                places
                    .get(&id.to_lowercase())
                    .copied()
                    .filter(|place| *place < index)
                    .ok_or_else(|| GraphError::invalid_dependency(&spec.id))?,
            ),
            [_, _, ..] => return Err(GraphError::invalid_dependency(&spec.id)),
        });
    }
    let is_series = needed
        .iter()
        .enumerate()
        .all(|(index, needed)| *needed == index.checked_sub(1));
    if !is_series {
        let shared = needed.iter().flatten().next().copied();
        let wrong = needed
            .iter()
            .zip(specs)
            .find(|(needed, _)| needed.is_some() && **needed != shared);
        if let Some((_, spec)) = wrong {
            return Err(GraphError::invalid_dependency(&spec.id));
        }
    }
    Ok(needed)
}

/// Whether `text` is a token of HTTP, as every method is.
fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

impl Item {
    /// Answers the item with the token of its batch, or refuses it without
    /// running it.
    fn answer(
        &self,
        emulator: &Emulator,
        batch: &Request<'_>,
        id: Guid,
        refusal: Option<GraphError>,
        reserve: &mut Reserve<'_>,
    ) -> Answer {
        let url = self.url.as_deref().unwrap_or_default();
        let (path, query) = url.split_once('?').unwrap_or((url, ""));
        let path = format!("/{VERSION}/{}", path.strip_prefix('/').unwrap_or(path));
        let header = |name: &str| self.headers.get(name).map(String::as_str);
        let request = Request {
            method: &self.method,
            path: &path,
            query,
            body: b"",
            content_type: header(CONTENT_TYPE),
            token: batch.token,
            consistency_level: header("consistencylevel"),
            prefer: header("prefer"),
            client_request_id: header("client-request-id"),
            now: batch.now,
        };
        let exchange = emulator.graph_exchange(request.token, request.now);
        let address = Address::parse(&path);
        let mut call = Call::new(emulator, &request, &address, &exchange);
        if let Some(error) = refusal.or_else(|| self.refusal(&address.destination)) {
            return call.settle(Err(error.into()), None, Some(id));
        }
        let fault = exchange.take_fault(call.for_faults(BatchPlace::Item));
        let outcome = call.outcome(fault.as_ref(), reserve);
        call.settle(outcome, fault.as_ref(), Some(id))
    }

    fn bytes(&self) -> usize {
        let texts = [Some(&self.id), Some(&self.method), self.url.as_ref()];
        let texts = texts.into_iter().flatten().chain(self.headers.values());
        texts.map(String::len).sum()
    }

    /// The answer in the body of the batch.
    fn response(&self, answer: Answer) -> String {
        let mut headers = Fields::default();
        for (name, value) in answer.headers {
            headers.push(name.as_str(), value.as_ref());
        }
        let fields = Fields::default()
            .with("id", self.id.as_str())
            .with("status", answer.status)
            .with("headers", headers);
        let mut text = text_of(&fields.into());
        if let Body::Json(body) = answer.body {
            text.pop();
            text.push_str(",\"body\":");
            text.push_str(&body);
            text.push('}');
            text.shrink_to_fit();
        }
        text
    }

    /// The error for an item that the emulator does not run.
    fn refusal(&self, destination: &Destination) -> Option<GraphError> {
        if self.url.is_none() {
            return Some(GraphError::emulator_limit(
                LimitStatus::UriTooLong,
                "the 'url' of an item of a batch has at most 8 KiB.",
            ));
        }
        if self.headers.contains_key(AUTHORIZATION) {
            return Some(GraphError::not_emulated_form(
                "an item of a batch with the header 'Authorization'",
            ));
        }
        match destination {
            Destination::Known(route) if route.is_count => Some(GraphError::not_emulated_form(
                "'/$count' in a batch, because its answer is no JSON",
            )),
            Destination::Batch => Some(GraphError::not_emulated_form("a batch inside a batch")),
            Destination::Known(_) | Destination::NotEmulated | Destination::Unknown(_) => None,
        }
    }

    fn new(spec: ItemSpec, needed: Option<usize>) -> Result<Self, GraphError> {
        if !is_token(&spec.method) {
            return Err(GraphError::malformed_batch(
                "the 'method' of an item of a batch is no method of HTTP.",
            ));
        }
        let mut headers = HashMap::new();
        for (name, value) in spec.headers {
            let Value::String(value) = value else {
                return Err(GraphError::malformed_batch(
                    "each header of an item of a batch is a text.",
                ));
            };
            let mut known = HEADERS.into_iter();
            if let Some(name) = known.find(|known| known.eq_ignore_ascii_case(&name)) {
                headers.insert(name, value);
            }
        }
        if spec.has_body && !headers.contains_key(CONTENT_TYPE) {
            return Err(GraphError::malformed_batch(
                "an item of a batch with a body needs the header 'Content-Type'.",
            ));
        }
        Ok(Self {
            id: spec.id,
            method: spec.method,
            url: Some(spec.url).filter(|url| url.len() <= LONGEST_TARGET_BYTES),
            headers,
            needed,
        })
    }
}
