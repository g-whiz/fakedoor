//! The emulator as a whole: its tenants, its limits, and the entry points of
//! the control API.

mod objects;
mod provisioning;
mod signing;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;

use crate::base_url::BaseUrl;
use crate::control::{ControlBody, ControlError, ControlErrorCode, List, Object, parse};
use crate::entropy::{Entropy, Generator};
use crate::error::{Aadsts, Failure, Ids};
use crate::fault::{AppliedFault, FaultSpec, Traits};
use crate::graph_permission::GraphPermissions;
use crate::id::{Guid, TenantId};
use crate::keys::KeyRing;
use crate::log::{Entry, Parameters};
use crate::page::StartPage;
use crate::reply::{Body, Outcome, Reply, Request};
use crate::tenant::{
    ClockAdvance, RESERVED_SEGMENTS, SeedSpec, Tenant, TenantPatch, TenantSpec, domain_conflict,
};
use crate::time::UnixTime;

pub use self::objects::Collection;
pub use self::provisioning::RunMode;

/// The limits on what an [`Emulator`] stores and on the delays of faults.
///
/// # Examples
///
/// ```
/// use fakedoor_core::Limits;
///
/// let limits = Limits::default().with_tenants(10);
/// assert_eq!(limits.tenants(), 10);
/// assert_eq!(limits.objects_per_tenant(), 10_000);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    tenants: usize,
    objects_per_tenant: usize,
    log_entries_per_tenant: usize,
    sign_ins_per_tenant: NonZeroUsize,
    injected_delay: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            tenants: 1000,
            objects_per_tenant: 10_000,
            log_entries_per_tenant: 1000,
            sign_ins_per_tenant: const { NonZeroUsize::new(10_000).unwrap() },
            injected_delay: Duration::from_secs(30),
        }
    }
}

impl Limits {
    /// Sets the number of tenants, 1,000 by default.
    #[must_use]
    pub const fn with_tenants(mut self, tenants: usize) -> Self {
        self.tenants = tenants;
        self
    }

    /// Sets the number of directory objects in a tenant, 10,000 by default.
    #[must_use]
    pub const fn with_objects_per_tenant(mut self, objects: usize) -> Self {
        self.objects_per_tenant = objects;
        self
    }

    /// Sets the number of entries in the request log of a tenant, 1,000 by
    /// default.
    #[must_use]
    pub const fn with_log_entries_per_tenant(mut self, entries: usize) -> Self {
        self.log_entries_per_tenant = entries;
        self
    }

    /// Sets the number of codes, of sessions, and of refresh tokens in a
    /// tenant, 10,000 each by default.
    #[must_use]
    pub const fn with_sign_ins_per_tenant(mut self, sign_ins: NonZeroUsize) -> Self {
        self.sign_ins_per_tenant = sign_ins;
        self
    }

    /// Sets the longest delay that a fault can ask for, 30 seconds by default.
    /// A limit below one millisecond allows no delay, and one above [`u32::MAX`]
    /// milliseconds has no further effect.
    #[must_use]
    pub const fn with_injected_delay(mut self, delay: Duration) -> Self {
        self.injected_delay = delay;
        self
    }

    /// The number of tenants.
    #[must_use]
    pub const fn tenants(self) -> usize {
        self.tenants
    }

    /// The number of directory objects in a tenant.
    #[must_use]
    pub const fn objects_per_tenant(self) -> usize {
        self.objects_per_tenant
    }

    /// The number of entries in the request log of a tenant.
    #[must_use]
    pub const fn log_entries_per_tenant(self) -> usize {
        self.log_entries_per_tenant
    }

    /// The number of codes, of sessions, and of refresh tokens in a tenant.
    #[must_use]
    pub const fn sign_ins_per_tenant(self) -> NonZeroUsize {
        self.sign_ins_per_tenant
    }

    /// The longest delay that a fault can ask for.
    #[must_use]
    pub const fn injected_delay(self) -> Duration {
        self.injected_delay
    }
}

/// The index of all tenants.
///
/// Every request takes its lock, so nothing slow happens under it. In
/// particular, no lock of a tenant is taken while it is held.
#[derive(Default)]
struct Directory {
    tenants: BTreeMap<TenantId, Arc<Mutex<Tenant>>>,
    domains: HashMap<String, TenantId>,
    domains_of: BTreeMap<TenantId, Vec<String>>,
}

impl Directory {
    /// Replaces the domains of the tenant `id`, or changes nothing if another
    /// tenant has one of them.
    fn set_domains(&mut self, id: TenantId, domains: Vec<String>) -> Result<(), ControlError> {
        let taken = domains
            .iter()
            .position(|domain| self.domains.get(domain).is_some_and(|owner| *owner != id));
        if let Some(index) = taken {
            return Err(domain_conflict(index));
        }
        self.release_domains(id);
        for domain in &domains {
            self.domains.insert(domain.clone(), id);
        }
        self.domains_of.insert(id, domains);
        Ok(())
    }

    fn release_domains(&mut self, id: TenantId) {
        for domain in self.domains_of.remove(&id).unwrap_or_default() {
            self.domains.remove(&domain);
        }
    }

    fn remove(&mut self, id: TenantId) -> Option<Arc<Mutex<Tenant>>> {
        self.release_domains(id);
        self.tenants.remove(&id)
    }
}

/// An emulator of Microsoft Entra ID, without a clock, a source of entropy, or
/// HTTP.
///
/// The caller passes in the real time with each request, and entropy when it
/// creates the emulator or a tenant. Methods take `&self`, and requests to
/// different tenants do not wait for each other.
///
/// # Examples
///
/// ```
/// use fakedoor_core::{BaseUrl, Emulator, Entropy, Limits, UnixTime};
///
/// let entropy = Entropy::from([7; 32]);
/// let emulator = Emulator::new(BaseUrl::localhost(8443), Limits::default(), &entropy);
/// let created = emulator.create_tenant(br#"{"domains": ["alpha.test"]}"#, &entropy, UnixTime::EPOCH)?;
/// assert!(created.into_string().contains("https://localhost:8443/"));
/// # Ok::<(), fakedoor_core::ControlError>(())
/// ```
pub struct Emulator {
    base_url: BaseUrl,
    graph_url: BaseUrl,
    limits: Limits,
    graph_permissions: GraphPermissions,
    graph_paths: HashSet<String>,
    keys: KeyRing,
    directory: RwLock<Directory>,
    generator: Mutex<Generator>,
}

impl fmt::Debug for Emulator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Emulator")
            .field("base_url", &self.base_url)
            .field("graph_url", &self.graph_url)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// Locks `mutex`. The state stays usable after a panic, because every change
/// is checked before it is stored. The members of a new group, the owners of an
/// object, and the grants of a consent are stored one by one, and any part of
/// them is valid. A tenant has
/// no faults while it compares them with a request, so a panic there loses
/// them.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The result of one request, before its body exists.
pub(crate) struct Exchange<T> {
    ids: Ids,
    client_request_id: Option<Guid>,
    now: UnixTime,
    outcome: Result<T, Failure>,
    log_line: Option<String>,
}

/// The failure that an injected fault puts in place of the usual outcome.
pub(crate) fn injected_failure(request: &Request<'_>) -> Option<Failure> {
    request.fault.and_then(AppliedFault::failure).cloned()
}

impl<T: Outcome> Exchange<T> {
    pub(crate) fn into_reply(self, body: impl FnOnce(T) -> Body) -> Reply {
        Reply::new(
            self.ids,
            self.client_request_id,
            self.now,
            self.outcome.map(body),
            self.log_line,
        )
    }
}

impl Emulator {
    /// Creates an emulator without tenants at `base_url`.
    ///
    /// `entropy` serves the identifiers in answers to requests that name no
    /// tenant.
    #[must_use]
    pub fn new(base_url: BaseUrl, limits: Limits, entropy: &Entropy) -> Self {
        Self {
            graph_url: base_url.clone(),
            base_url,
            limits,
            graph_permissions: GraphPermissions::default(),
            graph_paths: HashSet::new(),
            keys: KeyRing::load(),
            directory: RwLock::default(),
            generator: Mutex::new(Generator::from_entropy(entropy)),
        }
    }

    /// Sets the public address of Microsoft Graph, which is that of the emulator
    /// by default.
    #[must_use]
    pub fn with_graph_url(mut self, url: BaseUrl) -> Self {
        self.graph_url = url;
        self
    }

    /// Sets the permissions of Microsoft Graph that tenants know. Without them, a
    /// tenant knows none, so nothing can be granted for Microsoft Graph.
    #[must_use]
    pub fn with_graph_permissions(mut self, permissions: GraphPermissions) -> Self {
        self.graph_permissions = permissions;
        self
    }

    /// Sets the path templates of Microsoft Graph that a fault can name. Without
    /// them, no fault can name a path.
    #[must_use]
    pub fn with_graph_paths(mut self, paths: impl IntoIterator<Item = String>) -> Self {
        self.graph_paths = paths.into_iter().collect();
        self
    }

    /// The public address of the emulator.
    #[must_use]
    pub const fn base_url(&self) -> &BaseUrl {
        &self.base_url
    }

    /// The public address of Microsoft Graph.
    #[must_use]
    pub const fn graph_url(&self) -> &BaseUrl {
        &self.graph_url
    }

    pub(crate) const fn keys(&self) -> &KeyRing {
        &self.keys
    }

    /// Draws an identifier for a request that names no tenant.
    pub(crate) fn draw_guid(&self) -> Guid {
        let mut generator = lock(&self.generator);
        generator.guid()
    }

    /// Finds a tenant by its GUID or by one of its domains.
    pub(crate) fn find_tenant(&self, segment: &str) -> Option<Arc<Mutex<Tenant>>> {
        let directory = self
            .directory
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let id = match Guid::parse(segment) {
            Some(guid) => TenantId(guid),
            None => *directory.domains.get(&segment.to_ascii_lowercase())?,
        };
        directory.tenants.get(&id).map(Arc::clone)
    }

    /// Runs `decide` for one request, unless an injected fault replaces the
    /// outcome, and records it.
    pub(crate) fn exchange<T: Outcome>(
        &self,
        request: &Request<'_>,
        parameters: Parameters,
        client_request_id: Option<&str>,
        decide: impl FnOnce(Option<&mut Tenant>, UnixTime) -> Result<T, Failure>,
    ) -> Exchange<T> {
        self.exchange_in(
            request.tenant,
            request,
            parameters,
            client_request_id,
            |tenant, now| match injected_failure(request) {
                Some(failure) => Err(failure),
                None => decide(tenant, now),
            },
        )
    }

    /// Runs `decide` for one request and records the outcome.
    ///
    /// `decide` gets the tenant that `segment` names, if it exists, and the
    /// emulated time. It also has to carry out the failure of an injected
    /// fault. The lock of the tenant is released before this function returns.
    pub(crate) fn exchange_in<T: Outcome>(
        &self,
        segment: &str,
        request: &Request<'_>,
        parameters: Parameters,
        client_request_id: Option<&str>,
        decide: impl FnOnce(Option<&mut Tenant>, UnixTime) -> Result<T, Failure>,
    ) -> Exchange<T> {
        let client_request_id = request
            .client_request_id
            .and_then(Guid::parse)
            .or_else(|| client_request_id.and_then(Guid::parse));
        let draw = |generator: &mut Generator| Ids {
            trace: generator.guid(),
            correlation: client_request_id.unwrap_or_else(|| generator.guid()),
        };
        if let Some(tenant) = self.find_tenant(segment) {
            let mut tenant = lock(&tenant);
            let now = tenant.now(request.now);
            let ids = draw(&mut tenant.generator);
            let outcome = decide(Some(&mut tenant), now);
            tenant
                .log
                .push(Entry::new(request, parameters, ids, now, &outcome));
            return Exchange {
                ids,
                client_request_id,
                now,
                outcome,
                log_line: None,
            };
        }
        let ids = {
            let mut generator = lock(&self.generator);
            draw(&mut generator)
        };
        let outcome = decide(None, request.now);
        let entry = Entry::new(request, parameters, ids, request.now, &outcome);
        Exchange {
            ids,
            client_request_id,
            now: request.now,
            outcome,
            log_line: serde_json::to_string(&entry).ok(),
        }
    }

    /// Takes the oldest fault of the tenant `segment` that matches the traits,
    /// which `traits` reads only if the tenant has a fault.
    pub(crate) fn take_matching_fault(
        &self,
        segment: &str,
        request: &Request<'_>,
        traits: impl FnOnce(&Tenant) -> Option<Traits>,
    ) -> Option<AppliedFault> {
        let tenant = self.find_tenant(segment)?;
        let mut tenant = lock(&tenant);
        if tenant.faults.is_empty() {
            return None;
        }
        let traits = traits(&tenant)?;
        tenant.take_fault(request, &traits)
    }

    /// Answers a request that has no parameters of its own.
    fn settle(&self, request: &Request<'_>, outcome: Result<Body, Failure>) -> Reply {
        let mut parameters = Parameters::default();
        parameters.add_names(&request.query, &["client-request-id"]);
        self.exchange(
            request,
            parameters,
            request.query.get("client-request-id"),
            |_, _| outcome,
        )
        .into_reply(|body| body)
    }

    fn fail(&self, request: &Request<'_>, failure: Failure) -> Reply {
        self.settle(request, Err(failure))
    }

    /// Answers a request to the base URL itself with the start page.
    #[must_use]
    pub fn start_page(&self, request: &Request<'_>) -> Reply {
        let base_url = self.base_url.to_string();
        self.settle(request, Ok(Body::StartPage(StartPage { base_url })))
    }

    /// Answers a request to an endpoint that Entra ID has and the emulator
    /// does not, with an error that names the path.
    #[must_use]
    pub fn unmodelled_path(&self, request: &Request<'_>) -> Reply {
        self.fail(
            request,
            Failure::unmodelled("invalid_request", path_feature(request)),
        )
    }

    /// Answers a request to a path that no endpoint has.
    #[must_use]
    pub fn unknown_path(&self, request: &Request<'_>) -> Reply {
        self.fail(request, Failure::UnknownPath)
    }

    /// Answers a request whose method the endpoint does not have.
    #[must_use]
    pub fn method_not_allowed(&self, request: &Request<'_>) -> Reply {
        self.fail(request, Failure::MethodNotAllowed)
    }

    /// Answers any method but POST and OPTIONS at the token endpoint.
    #[must_use]
    pub fn token_method(&self, request: &Request<'_>) -> Reply {
        let method = request.method.to_owned();
        self.fail(request, Failure::TokenMethod { method })
    }

    /// Answers the OPTIONS request that a browser sends before a cross-origin
    /// request.
    #[must_use]
    pub fn preflight(&self, request: &Request<'_>) -> Reply {
        self.exchange(request, Parameters::default(), None, |_, _| Ok(Body::Empty))
            .into_reply(|body| body)
    }

    /// Creates the tenants of a seed file, `{"tenants": [...]}`.
    ///
    /// Each entry has the format of the body for [`Emulator::create_tenant`].
    /// The random values of each tenant derive from `entropy`. `now` is the real
    /// time, at which every object is created.
    ///
    /// # Errors
    ///
    /// Returns the first fault, with the name of its field. The tenants before
    /// it exist then.
    pub fn load_seed(
        &self,
        json: &[u8],
        entropy: &Entropy,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        let seed: SeedSpec = parse(json)?;
        let mut generator = Generator::from_entropy(entropy);
        for (index, Object(spec)) in seed.tenants.into_iter().enumerate() {
            self.insert_tenant(spec, &generator.entropy(), now)
                .map_err(|error| error.within(&format!("tenants[{index}]")))?;
        }
        Ok(())
    }

    /// Creates a tenant from JSON and returns it with everything in it,
    /// including generated secrets. `now` is real time.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid JSON, an identifier or domain that is in
    /// use, or a reached limit. No tenant is created then.
    pub fn create_tenant(
        &self,
        json: &[u8],
        entropy: &Entropy,
        now: UnixTime,
    ) -> Result<ControlBody, ControlError> {
        self.insert_tenant(parse(json)?, entropy, now)
    }

    fn insert_tenant(
        &self,
        spec: TenantSpec,
        entropy: &Entropy,
        now: UnixTime,
    ) -> Result<ControlBody, ControlError> {
        let tenant = Tenant::from_spec(
            spec,
            entropy,
            self.limits,
            self.graph_permissions.clone(),
            now,
        )?;
        let body = ControlBody::new(&tenant.created_view(&self.base_url.to_string()));
        let id = tenant.id;
        let domains = tenant.settings.domains.clone();
        let tenant = Arc::new(Mutex::new(tenant));
        let mut directory = self
            .directory
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if directory.tenants.len() >= self.limits.tenants {
            return Err(ControlError::new(
                ControlErrorCode::LimitExceeded,
                format!(
                    "the emulator holds the limit of {} tenants",
                    self.limits.tenants
                ),
            ));
        }
        if directory.tenants.contains_key(&id) {
            return Err(ControlError::conflict("id", "another tenant has this ID"));
        }
        directory.set_domains(id, domains)?;
        directory.tenants.insert(id, tenant);
        Ok(body)
    }

    /// Lists the tenants without the objects in them.
    #[must_use]
    pub fn tenants(&self) -> ControlBody {
        let tenants: Vec<_> = {
            let directory = self
                .directory
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            directory.tenants.values().map(Arc::clone).collect()
        };
        let base = self.base_url.to_string();
        let value = tenants
            .iter()
            .map(|tenant| {
                let tenant = lock(tenant);
                tenant.view(&base)
            })
            .collect();
        ControlBody::new(&List { value })
    }

    /// Returns the tenant with the GUID `tenant`, without the objects in it.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant does not exist.
    pub fn tenant(&self, tenant: &str) -> Result<ControlBody, ControlError> {
        let base = self.base_url.to_string();
        self.with_tenant(tenant, |tenant| Ok(ControlBody::new(&tenant.view(&base))))
    }

    /// Changes the name, the domains, or another setting of a tenant.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant does not exist, or for a change that is
    /// invalid. The tenant is unchanged then.
    pub fn update_tenant(&self, tenant: &str, json: &[u8]) -> Result<ControlBody, ControlError> {
        let patch: TenantPatch = parse(json)?;
        let shared = self.shared_tenant(tenant)?;
        let mut tenant = lock(&shared);
        let settings = tenant.changed_settings(patch)?;
        {
            let mut directory = self
                .directory
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let current = directory.tenants.get(&tenant.id);
            if !current.is_some_and(|current| Arc::ptr_eq(current, &shared)) {
                return Err(ControlError::not_found("tenant"));
            }
            directory.set_domains(tenant.id, settings.domains.clone())?;
        }
        tenant.settings = settings;
        Ok(ControlBody::new(&tenant.view(&self.base_url.to_string())))
    }

    /// Deletes a tenant with everything in it.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant does not exist.
    pub fn delete_tenant(&self, tenant: &str) -> Result<(), ControlError> {
        let removed = {
            let mut directory = self
                .directory
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            Guid::parse(tenant).and_then(|id| directory.remove(TenantId(id)))
        };
        removed
            .map(drop)
            .ok_or_else(|| ControlError::not_found("tenant"))
    }

    /// The tenant with the GUID `tenant`, which the control API names by
    /// nothing else.
    fn shared_tenant(&self, tenant: &str) -> Result<Arc<Mutex<Tenant>>, ControlError> {
        Guid::parse(tenant)
            .and_then(|_| self.find_tenant(tenant))
            .ok_or_else(|| ControlError::not_found("tenant"))
    }

    fn with_tenant<T>(
        &self,
        tenant: &str,
        run: impl FnOnce(&mut Tenant) -> Result<T, ControlError>,
    ) -> Result<T, ControlError> {
        let tenant = self.shared_tenant(tenant)?;
        let mut tenant = lock(&tenant);
        run(&mut tenant)
    }

    /// Returns the emulated time of a tenant at the real time `now`, and its
    /// offset in seconds.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant does not exist.
    pub fn clock(&self, tenant: &str, now: UnixTime) -> Result<ControlBody, ControlError> {
        self.with_tenant(tenant, |tenant| {
            Ok(ControlBody::new(&tenant.clock_view(now)))
        })
    }

    /// Moves the emulated clock of a tenant forward by the `seconds` in
    /// `json`.
    ///
    /// A deleted object whose deletion is then 30 days old is deleted
    /// permanently.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant does not exist, or for a number of
    /// seconds that is negative or passes the year 9999.
    pub fn advance_clock(
        &self,
        tenant: &str,
        json: &[u8],
        now: UnixTime,
    ) -> Result<ControlBody, ControlError> {
        let advance: ClockAdvance = parse(json)?;
        self.with_tenant(tenant, |tenant| {
            tenant.advance_clock(&advance, now)?;
            Ok(ControlBody::new(&tenant.clock_view(now)))
        })
    }

    /// Creates a fault, which applies to the next requests that match it, and
    /// returns it.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant does not exist, for an invalid fault, and
    /// for a reached limit.
    pub fn create_fault(&self, tenant: &str, json: &[u8]) -> Result<ControlBody, ControlError> {
        let spec: FaultSpec = parse(json)?;
        self.with_tenant(tenant, |tenant| {
            Ok(ControlBody::new(
                tenant.create_fault(spec, &self.graph_paths)?,
            ))
        })
    }

    /// Lists the faults of a tenant that still apply to requests, oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant does not exist.
    pub fn faults(&self, tenant: &str) -> Result<ControlBody, ControlError> {
        self.with_tenant(tenant, |tenant| Ok(ControlBody::new(&tenant.faults.view())))
    }

    /// Deletes every fault of a tenant.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant does not exist.
    pub fn clear_faults(&self, tenant: &str) -> Result<(), ControlError> {
        self.with_tenant(tenant, |tenant| {
            tenant.faults.clear();
            Ok(())
        })
    }

    /// Returns the request log of a tenant, oldest entry first.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant does not exist.
    pub fn requests(&self, tenant: &str) -> Result<ControlBody, ControlError> {
        self.with_tenant(tenant, |tenant| Ok(ControlBody::new(&tenant.log.view())))
    }

    /// Empties the request log of a tenant.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant does not exist.
    pub fn clear_requests(&self, tenant: &str) -> Result<(), ControlError> {
        self.with_tenant(tenant, |tenant| {
            tenant.log.clear();
            Ok(())
        })
    }
}

fn path_feature(request: &Request<'_>) -> String {
    format!("path '{}'", request.path)
}

/// The tenant of a request, or the error for a path segment that names none.
pub(crate) fn require_tenant<'a>(
    tenant: Option<&'a mut Tenant>,
    request: &Request<'_>,
) -> Result<&'a mut Tenant, Failure> {
    tenant.ok_or_else(|| {
        let segment = request.tenant;
        if RESERVED_SEGMENTS.contains(&segment) {
            Failure::unmodelled("invalid_request", path_feature(request))
        } else {
            Aadsts::TenantNotFound {
                tenant: segment.to_owned(),
            }
            .into()
        }
    })
}

#[cfg(test)]
mod tests {
    use std::sync::PoisonError;

    use super::{Collection, Emulator, Limits, lock};
    use crate::base_url::BaseUrl;
    use crate::control::ControlErrorCode;
    use crate::entropy::Entropy;
    use crate::time::UnixTime;

    const TENANT: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

    fn emulator() -> Emulator {
        let entropy = Entropy::from([7; 32]);
        Emulator::new(BaseUrl::localhost(8443), Limits::default(), &entropy)
    }

    #[test]
    fn invalid_tenant_is_refused_while_another_request_holds_the_index() {
        let emulator = emulator();
        let _index = emulator
            .directory
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let json = br#"{"applications": [{"appRoles": [{"value": "a"}, {"value": "a"}]}]}"#;
        let error = emulator
            .create_tenant(json, &Entropy::from([8; 32]), UnixTime::EPOCH)
            .expect_err("two roles have the same value");
        assert_eq!(error.code(), ControlErrorCode::Conflict);
    }

    #[test]
    fn invalid_json_is_refused_while_another_request_holds_the_tenant() {
        let emulator = emulator();
        let json = format!(r#"{{"id": "{TENANT}"}}"#);
        emulator
            .create_tenant(json.as_bytes(), &Entropy::from([8; 32]), UnixTime::EPOCH)
            .expect("the tenant is created");
        let shared = emulator.shared_tenant(TENANT).expect("the tenant exists");
        let _tenant = lock(&shared);
        let applications = Collection::Applications;
        for refused in [
            emulator.create(TENANT, applications, b"{", UnixTime::EPOCH),
            emulator.update(TENANT, applications, TENANT, b"{", UnixTime::EPOCH),
            emulator.advance_clock(TENANT, b"{", UnixTime::EPOCH),
            emulator.update_tenant(TENANT, b"{"),
        ] {
            let error = refused.expect_err("the JSON is cut off");
            assert_eq!(error.code(), ControlErrorCode::InvalidRequest);
        }
    }

    #[test]
    fn tenant_refuses_a_fault_beyond_the_limit_or_with_an_id_in_use() {
        let emulator = emulator();
        let json = format!(r#"{{"id": "{TENANT}"}}"#);
        emulator
            .create_tenant(json.as_bytes(), &Entropy::from([8; 32]), UnixTime::EPOCH)
            .expect("the tenant is created");
        let fault = format!(r#"{{"id": "{TENANT}", "outcome": {{"status": 500}}}}"#);
        let create = |json: &str| emulator.create_fault(TENANT, json.as_bytes());
        create(&fault).expect("the fault is valid");
        let error = create(&fault).expect_err("the ID is in use");
        assert_eq!(error.code(), ControlErrorCode::Conflict);
        let fault = r#"{"outcome": {"status": 500}}"#;
        for _ in 1..1000 {
            create(fault).expect("there is room");
        }
        let error = create(fault).expect_err("the limit is reached");
        assert_eq!(error.code(), ControlErrorCode::LimitExceeded);
        emulator.clear_faults(TENANT).expect("the tenant exists");
        create(fault).expect("there is room again");
    }
}
