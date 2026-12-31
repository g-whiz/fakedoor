//! The way of a request from its token to its answer.

use std::borrow::Cow;
use std::time::Duration;

use fakedoor_core::{
    AppliedFault, BatchPlace, Emulator, GraphCall, GraphCaller, GraphExchange, GraphMethod,
    GraphRecord, GraphTokenError, Guid, InjectedGraphCode, InjectedGraphError, UsualGraphError,
};

use crate::batch::Batch;
use crate::error::{GraphError, GraphErrorCode, LimitStatus};
use crate::json::{Fields, Json};
use crate::path::{Address, Destination, VERSION};
use crate::raw_query::{ConsistencyLevel, Note, RawQuery, encoded};
use crate::read::{Context, Read, Success};
use crate::reply::{HeaderName, Reply};
use crate::request::Request;
use crate::tables::{Operation, Tables};

const JSON_OF_SUCCESS: &str = "application/json;odata.metadata=minimal;odata.streaming=true;IEEE754Compatible=false;charset=utf-8";
const JSON_OF_ERROR: &str = "application/json";
const TEXT: &str = "text/plain; charset=utf-8";
/// The object ID in the usual message of an injected 404.
const NO_OBJECT: &str = "00000000-0000-0000-0000-000000000000";
const DIAGNOSTIC: &str = r#"{"ServerInfo":{"DataCenter":"fakedoor","Slice":"E","Ring":"1","ScaleUnit":"001","RoleInstance":"fakedoor"}}"#;

/// The answer to one request or to one item of a batch.
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(HeaderName, Cow<'static, str>)>,
    pub(crate) body: Body,
    /// The line for the process log.
    pub(crate) log_line: Option<String>,
}

/// The text of a body.
pub(crate) enum Body {
    Json(String),
    /// Text that is no JSON document.
    Plain(String),
}

/// An error as the response shows it.
pub(crate) struct Refusal {
    status: u16,
    code: Cow<'static, str>,
    message: Cow<'static, str>,
    retry_after: Option<u32>,
}

impl From<GraphError> for Refusal {
    fn from(error: GraphError) -> Self {
        Self {
            status: error.status(),
            code: error.code().as_str().into(),
            message: error.message().to_owned().into(),
            retry_after: None,
        }
    }
}

fn usual_error(usual: UsualGraphError) -> GraphError {
    match usual {
        UsualGraphError::ExpiredToken => {
            GraphError::invalid_token(GraphTokenError::OutsideLifetime)
        }
        UsualGraphError::MissingPermission => GraphError::request_denied(),
        UsualGraphError::UnknownObject => GraphError::resource_not_found(NO_OBJECT),
        UsualGraphError::TooManyRequests => GraphError::too_many_requests(),
    }
}

impl From<&InjectedGraphError> for Refusal {
    fn from(injected: &InjectedGraphError) -> Self {
        let mut usual = injected.usual().map(usual_error);
        let code = match injected.code() {
            InjectedGraphCode::Usual(usual) => usual_error(*usual).code().as_str().into(),
            InjectedGraphCode::Named(code) => {
                if code == GraphErrorCode::DirectoryExpiredPageToken.as_str() {
                    usual = usual.or_else(|| Some(GraphError::expired_page_token()));
                }
                code.clone().into()
            }
        };
        let message = match (injected.message(), usual) {
            (Some(message), _) => message.to_owned().into(),
            (None, Some(usual)) => usual.message().to_owned().into(),
            (None, None) => "fakedoor: injected outcome.".into(),
        };
        Self {
            status: injected.status(),
            code,
            message,
            retry_after: injected.retry_after(),
        }
    }
}

/// Whether an answer can have the memory that it asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "there is no fourth possibility")]
pub enum Room {
    /// The answer has the memory now.
    Reserved,
    /// Other answers hold too much of it.
    Occupied,
    /// All answers together never have so much.
    Insufficient,
}

impl Room {
    pub(crate) fn check(self) -> Result<(), GraphError> {
        let description = match self {
            Self::Reserved => return Ok(()),
            Self::Occupied => "other answers take all memory that the emulator has for them.",
            Self::Insufficient => {
                "the answer is larger than all memory that the emulator has for answers."
            }
        };
        Err(GraphError::emulator_limit(
            LimitStatus::ServiceUnavailable,
            description,
        ))
    }
}

/// Takes the size in bytes of an answer so far, and reserves that much for it in
/// total.
pub(crate) type Reserve<'a> = dyn FnMut(usize) -> Room + 'a;

/// What a request has reached.
#[derive(Debug)]
#[expect(clippy::exhaustive_enums, reason = "there is no third possibility")]
pub enum Progress {
    /// The caller waits for `delay`, and then calls [`Work::advance`].
    Pending {
        /// The rest of the work.
        work: Box<Work>,
        /// The time that an injected fault asks for.
        delay: Option<Duration>,
    },
    /// The request has its answer and its entry in the request log.
    Done(Reply),
}

/// A request that passed the check of its token and still needs work.
#[derive(Debug)]
pub struct Work {
    exchange: GraphExchange,
    address: Address,
    fault: Option<AppliedFault>,
    stage: Stage,
}

#[derive(Debug)]
enum Stage {
    New,
    /// The delay of the fault is over.
    Delayed,
    Batch(Batch),
}

/// Checks the token of a request to a path below `/v1.0`, `/beta`, or `/v2`, and
/// then its `limit`, which is the reason why the server did not take all of it.
///
/// This is quick. A request that passes becomes a [`Work`], which can take
/// seconds, because a filter reads every object.
///
/// # Examples
///
/// ```
/// use fakedoor_core::{BaseUrl, BearerToken, Emulator, Entropy, Limits, UnixTime};
/// use fakedoor_graph::{Progress, Request, begin};
///
/// let entropy = Entropy::from([7; 32]);
/// let emulator = Emulator::new(BaseUrl::localhost(8443), Limits::default(), &entropy);
/// let request = Request {
///     method: "GET",
///     path: "/v1.0/me",
///     query: "",
///     body: b"",
///     content_type: None,
///     token: &BearerToken::default(),
///     consistency_level: None,
///     prefer: None,
///     client_request_id: None,
///     now: UnixTime::EPOCH,
/// };
/// let Progress::Done(reply) = begin(&emulator, &request, None) else {
///     unreachable!("a request without a token needs no work");
/// };
/// assert_eq!(reply.status(), Some(401));
/// assert!(reply.into_body().contains("Access token is empty."));
/// ```
#[must_use]
pub fn begin(emulator: &Emulator, request: &Request<'_>, limit: Option<LimitStatus>) -> Progress {
    let exchange = emulator.graph_exchange(request.token, request.now);
    let address = Address::parse(request.path);
    let refusal = match (exchange.caller(), limit) {
        (Err(error), _) => Some(GraphError::invalid_token(error)),
        (Ok(_), Some(status)) => Some(GraphError::emulator_limit(status, limit_text(status))),
        (Ok(_), None) => None,
    };
    let work = Box::new(Work {
        exchange,
        address,
        fault: None,
        stage: Stage::New,
    });
    match refusal {
        Some(error) => {
            let call = Call::new(emulator, request, &work.address, &work.exchange);
            Progress::Done(call.settle(Err(error.into()), None, None).into())
        }
        None => work.pending(None),
    }
}

/// Answers the question of a browser whether a page of another site may send a
/// request. It needs no token and uses up no fault.
#[must_use]
pub fn preflight(emulator: &Emulator, request: &Request<'_>) -> Reply {
    let exchange = emulator.graph_exchange(request.token, request.now);
    let address = Address::parse(request.path);
    Call::new(emulator, request, &address, &exchange).without_body(Some(200), None)
}

impl Work {
    const fn pending(self: Box<Self>, delay: Option<Duration>) -> Progress {
        Progress::Pending { work: self, delay }
    }

    /// Does the next part of the work for the same `request`. That is all of it,
    /// unless a fault asks for a delay, and one item of a batch.
    ///
    /// The first part takes the oldest injected fault that matches the request.
    /// Each part holds the lock of the tenant only while it copies pointers to
    /// objects and while it logs. `reserve` gets the size in bytes of the answer so far, with
    /// what a batch still holds of its items, and reserves that much in total.
    ///
    /// After a delay, the request has the time in `request`, at which its token
    /// is checked again.
    #[must_use]
    pub fn advance(
        mut self: Box<Self>,
        emulator: &Emulator,
        request: &Request<'_>,
        reserve: &mut dyn FnMut(usize) -> Room,
    ) -> Progress {
        let is_new = match self.stage {
            Stage::New => true,
            Stage::Delayed => {
                self.exchange = emulator.graph_exchange(request.token, request.now);
                false
            }
            Stage::Batch(mut batch) => {
                let id = self.exchange.request_id();
                let outcome = match batch.advance(emulator, request, id, reserve) {
                    Ok(()) if !batch.is_complete() => {
                        self.stage = Stage::Batch(batch);
                        return self.pending(None);
                    }
                    Ok(()) => Ok(Body::Json(batch.take_body())),
                    Err(error) => Err(error.into()),
                };
                let call = Call::new(emulator, request, &self.address, &self.exchange);
                let mut reply = Reply::from(call.settle(outcome, self.fault.as_ref(), None));
                reply.log_lines.splice(0..0, batch.into_log_lines());
                return Progress::Done(reply);
            }
        };
        let mut call = Call::new(emulator, request, &self.address, &self.exchange);
        if is_new {
            self.fault = self.exchange.take_fault(call.for_faults(call.place()));
            if let Some(fault) = &self.fault {
                if let Some(delay) = fault.delay() {
                    self.stage = Stage::Delayed;
                    return self.pending(Some(delay));
                }
                if fault.drops_connection() {
                    return Progress::Done(call.without_body(None, Some(fault)));
                }
            }
        }
        let fault = self.fault.as_ref();
        let is_failure = fault.and_then(AppliedFault::graph_error).is_some();
        let outcome = if call.place() == BatchPlace::Batch && !is_failure {
            match call.batch(reserve) {
                Ok(batch) => {
                    self.stage = Stage::Batch(batch);
                    return self.pending(None);
                }
                Err(error) => Err(error.into()),
            }
        } else {
            call.outcome(fault, reserve)
        };
        Progress::Done(call.settle(outcome, fault, None).into())
    }

    /// Whether the next part still reads the body of the request. A batch keeps
    /// what it needs of it.
    #[must_use]
    pub const fn needs_body(&self) -> bool {
        match self.stage {
            Stage::New | Stage::Delayed => true,
            Stage::Batch(_) => false,
        }
    }
}

/// A request with what its token and its address say.
pub(crate) struct Call<'a> {
    emulator: &'a Emulator,
    request: &'a Request<'a>,
    address: &'a Address,
    exchange: &'a GraphExchange,
    query: RawQuery,
    consistency: ConsistencyLevel,
    notes: Vec<Note>,
}

impl<'a> Call<'a> {
    pub(crate) fn new(
        emulator: &'a Emulator,
        request: &'a Request<'a>,
        address: &'a Address,
        exchange: &'a GraphExchange,
    ) -> Self {
        let query = RawQuery::parse(request.query);
        let consistency = ConsistencyLevel::from_header(request.consistency_level);
        Self {
            emulator,
            request,
            address,
            exchange,
            notes: query.notes(consistency),
            query,
            consistency,
        }
    }

    /// What a request that is no item of a batch has to do with one.
    fn place(&self) -> BatchPlace {
        match self.address.destination {
            Destination::Batch => BatchPlace::Batch,
            Destination::Known(_) | Destination::NotEmulated | Destination::Unknown(_) => {
                BatchPlace::Outside
            }
        }
    }

    /// What a fault compares with the request.
    pub(crate) fn for_faults(&self, place: BatchPlace) -> GraphCall {
        GraphCall {
            method: GraphMethod::parse(self.request.method),
            path: self.address.destination.template(),
            place,
        }
    }

    /// The caller, or the error for an invalid token or for a path that names
    /// another tenant.
    fn caller(&self) -> Result<&'a GraphCaller, GraphError> {
        let caller = self.exchange.caller().map_err(GraphError::invalid_token)?;
        let is_other_tenant = self
            .address
            .tenant
            .is_some_and(|tenant| tenant != caller.tenant());
        if is_other_tenant {
            return Err(GraphError::not_emulated_form(
                "a path with another tenant than that of the token",
            ));
        }
        Ok(caller)
    }

    fn batch(&self, reserve: &mut Reserve<'_>) -> Result<Batch, GraphError> {
        self.caller()?;
        if GraphMethod::parse(self.request.method) != Some(GraphMethod::Post) {
            return Err(GraphError::method_not_allowed());
        }
        if !self.request.query.is_empty() {
            return Err(GraphError::not_emulated_form("a query option of a batch"));
        }
        if !self.request.has_json() {
            return Err(GraphError::unreadable_json());
        }
        let batch = Batch::parse(self.request.body)?;
        reserve(batch.bytes()).check()?;
        Ok(batch)
    }

    /// The error of the `fault`, or else what the operation reads.
    pub(crate) fn outcome(
        &mut self,
        fault: Option<&AppliedFault>,
        reserve: &mut Reserve<'_>,
    ) -> Result<Body, Refusal> {
        match fault.and_then(AppliedFault::graph_error) {
            Some(injected) => Err(injected.into()),
            None => self.read(reserve).map_err(Refusal::from),
        }
    }

    /// Runs an operation that reads the directory. `reserve` gets the size of the
    /// body.
    fn read(&mut self, reserve: &mut Reserve<'_>) -> Result<Body, GraphError> {
        let caller = self.caller()?;
        let route = match &self.address.destination {
            Destination::Known(route) => route,
            Destination::Batch | Destination::NotEmulated => {
                return Err(GraphError::not_emulated("path", self.request.path));
            }
            Destination::Unknown(segment) => return Err(GraphError::unknown_segment(segment)),
        };
        let method = GraphMethod::parse(self.request.method)
            .filter(|method| !route.excludes(*method))
            .ok_or_else(GraphError::method_not_allowed)?;
        let lacks_operation = || {
            GraphError::not_emulated("operation", &operation_name(method, &route.full_template()))
        };
        let operation: &'static Operation = Tables::embedded()
            .operation(method, route.template())
            .ok_or_else(lacks_operation)?;
        let read = Read::of(method, route).ok_or_else(lacks_operation)?;
        let graph = self.emulator.graph_url();
        let success = read.run(
            operation,
            Context {
                exchange: self.exchange,
                caller,
                route,
                query: &self.query,
                consistency: self.consistency,
                has_legacy_search: self.query.has_search() && self.request.prefers("legacySearch"),
                root: &format!("{graph}/{VERSION}"),
                address: &format!("{graph}{}", encoded(self.request.path)),
                notes: &mut self.notes,
            },
        )?;
        let (body, length) = match success {
            Success::Json(json) => {
                let text = text_of(&json);
                let length = text.len();
                (Body::Json(text), length)
            }
            Success::Count(count) => (Body::Plain(count.to_string()), 0),
        };
        reserve(length).check()?;
        Ok(body)
    }

    /// Adds the request to a log, and returns the line for the process log.
    fn record(
        &self,
        status: Option<u16>,
        code: Option<&str>,
        fault: Option<&AppliedFault>,
        batch: Option<Guid>,
    ) -> Option<String> {
        let method = GraphMethod::parse(self.request.method);
        let query = &self.query;
        self.exchange.record(GraphRecord {
            method: self.request.method,
            path: self.request.path,
            operation: method
                .zip(self.address.destination.template())
                .map(|(method, template)| operation_name(method, &template)),
            client_request_id: self.client_request_id(),
            recognized: query.recognized_names().map(str::to_owned).collect(),
            unrecognized: query.unrecognized_names().map(str::to_owned).collect(),
            hidden: query.hidden_names(),
            status,
            error_code: code.map(str::to_owned),
            notes: self.notes.iter().map(|note| note.as_str()).collect(),
            fault,
            batch,
        })
    }

    fn client_request_id(&self) -> Option<Guid> {
        self.request.client_request_id.and_then(Guid::parse)
    }

    fn correlation(&self) -> Guid {
        self.client_request_id()
            .unwrap_or_else(|| self.exchange.request_id())
    }

    /// Records a request whose answer has no body, or no status either if the
    /// `fault` closes its connection.
    fn without_body(&self, status: Option<u16>, fault: Option<&AppliedFault>) -> Reply {
        let log_line = self.record(status, None, fault, None);
        Reply {
            status,
            headers: common_headers(self.exchange, self.correlation()),
            body: String::new(),
            log_lines: log_line.into_iter().collect(),
        }
    }

    /// Records the request, which can be an item of the `batch`, and gives its
    /// answer the headers.
    pub(crate) fn settle(
        &self,
        outcome: Result<Body, Refusal>,
        fault: Option<&AppliedFault>,
        batch: Option<Guid>,
    ) -> Answer {
        let correlation = self.correlation();
        let mut headers = common_headers(self.exchange, correlation);
        let (status, log_line, body) = match outcome {
            Ok(body) => {
                headers.push((HeaderName::ODataVersion, "4.0".into()));
                let media_type = match body {
                    Body::Json(_) => JSON_OF_SUCCESS,
                    Body::Plain(_) => TEXT,
                };
                headers.push((HeaderName::ContentType, media_type.into()));
                (200, self.record(Some(200), None, fault, batch), body)
            }
            Err(refusal) => {
                let status = refusal.status;
                let log_line = self.record(Some(status), Some(&refusal.code), fault, batch);
                headers.push((HeaderName::ContentType, JSON_OF_ERROR.into()));
                if let Some(seconds) = refusal.retry_after {
                    headers.push((HeaderName::RetryAfter, seconds.to_string().into()));
                }
                if status == 401 {
                    let challenge = challenge(self.emulator);
                    headers.push((HeaderName::WwwAuthenticate, challenge.into()));
                }
                let body = error_body(&refusal, self.exchange, correlation);
                (status, log_line, Body::Json(text_of(&body)))
            }
        };
        Answer {
            status,
            headers,
            body,
            log_line,
        }
    }
}

impl From<Answer> for Reply {
    fn from(answer: Answer) -> Self {
        let (Body::Json(body) | Body::Plain(body)) = answer.body;
        Self {
            status: Some(answer.status),
            headers: answer.headers,
            body,
            log_lines: answer.log_line.into_iter().collect(),
        }
    }
}

fn operation_name(method: GraphMethod, template: &str) -> String {
    format!("{} {template}", method.as_str())
}

#[expect(
    clippy::expect_used,
    reason = "the keys are texts and every value has a form in JSON"
)]
/// The text of a body, which takes no more memory than its length.
pub(crate) fn text_of(json: &Json) -> String {
    let mut text = serde_json::to_string(json).expect("the body is representable in JSON");
    text.shrink_to_fit();
    text
}

fn common_headers(
    exchange: &GraphExchange,
    correlation: Guid,
) -> Vec<(HeaderName, Cow<'static, str>)> {
    vec![
        (HeaderName::CacheControl, "no-cache".into()),
        (
            HeaderName::RequestId,
            exchange.request_id().to_string().into(),
        ),
        (HeaderName::ClientRequestId, correlation.to_string().into()),
        (HeaderName::Diagnostic, DIAGNOSTIC.into()),
        (HeaderName::ResourceUnit, "1".into()),
    ]
}

/// The value of `WWW-Authenticate`, which leads a client to the emulator.
fn challenge(emulator: &Emulator) -> String {
    format!(
        "Bearer realm=\"\", authorization_uri=\"{}/common/oauth2/authorize\", client_id=\"00000003-0000-0000-c000-000000000000\"",
        emulator.base_url()
    )
}

fn error_body(refusal: &Refusal, exchange: &GraphExchange, correlation: Guid) -> Json {
    let date = exchange.now().to_rfc3339();
    let inner = Fields::default()
        .with("date", date.trim_end_matches('Z'))
        .with("request-id", exchange.request_id().to_string())
        .with("client-request-id", correlation.to_string());
    let error = Fields::default()
        .with("code", refusal.code.as_ref())
        .with("message", refusal.message.as_ref())
        .with("innerError", inner);
    Fields::default().with("error", error).into()
}

const fn limit_text(status: LimitStatus) -> &'static str {
    match status {
        LimitStatus::BadRequest => "the body has to arrive complete.",
        LimitStatus::RequestTimeout => "the body took too long to arrive.",
        LimitStatus::ContentTooLarge => "the body is larger than the limit of the emulator.",
        LimitStatus::UriTooLong => {
            "the path and the query are longer than the limit of the emulator."
        }
        LimitStatus::ServiceUnavailable => {
            "other request bodies take all memory that the emulator has for them."
        }
    }
}
