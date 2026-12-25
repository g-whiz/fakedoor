//! The emulator as a whole: its tenants, its limits, and the entry points of
//! the control API.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use crate::base_url::BaseUrl;
use crate::control::{ControlBody, ControlError, ControlErrorCode, List, Object, parse};
use crate::entropy::{Entropy, Generator};
use crate::error::{Aadsts, Failure, Ids, Presentation};
use crate::fault::{AppliedFault, FaultSpec, Traits};
use crate::id::{ClientId, Guid, ObjectId, TenantId};
use crate::keys::KeyRing;
use crate::log::{Entry, Parameters};
use crate::model::{
    AppRoleAssignmentSpec, Application, ApplicationSpec, Secrets, ServicePrincipalSpec,
};
use crate::reply::{Body, Reply, Request};
use crate::tenant::{ClockAdvance, SeedSpec, Tenant, TenantPatch, TenantSpec, domain_conflict};
use crate::time::UnixTime;

const RESERVED_SEGMENTS: [&str; 3] = ["common", "organizations", "consumers"];

/// The largest numbers of objects that an [`Emulator`] stores.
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
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            tenants: 1000,
            objects_per_tenant: 10_000,
            log_entries_per_tenant: 1000,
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
}

/// A kind of directory object that the control API manages in a tenant.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Collection {
    /// Applications, addressed by `appId`.
    Applications,
    /// Service principals, addressed by `appId`.
    ServicePrincipals,
    /// App role assignments, addressed by `id`. They cannot be updated.
    AppRoleAssignments,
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
/// use fakedoor_core::{BaseUrl, Emulator, Entropy, Limits};
///
/// let entropy = Entropy::from([7; 32]);
/// let emulator = Emulator::new(BaseUrl::localhost(8443), Limits::default(), &entropy);
/// let created = emulator.create_tenant(br#"{"domains": ["alpha.test"]}"#, &entropy)?;
/// assert!(created.into_string().contains("https://localhost:8443/"));
/// # Ok::<(), fakedoor_core::ControlError>(())
/// ```
pub struct Emulator {
    base_url: BaseUrl,
    limits: Limits,
    keys: KeyRing,
    directory: RwLock<Directory>,
    generator: Mutex<Generator>,
}

impl fmt::Debug for Emulator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Emulator")
            .field("base_url", &self.base_url)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// Locks `mutex`. The state stays usable after a panic, because every change
/// is checked in full before the first part of it is stored.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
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

impl<T> Exchange<T> {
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
            base_url,
            limits,
            keys: KeyRing::load(),
            directory: RwLock::default(),
            generator: Mutex::new(Generator::from_entropy(entropy)),
        }
    }

    /// The public address of the emulator.
    #[must_use]
    pub const fn base_url(&self) -> &BaseUrl {
        &self.base_url
    }

    pub(crate) const fn keys(&self) -> &KeyRing {
        &self.keys
    }

    /// Finds a tenant by its GUID or by one of its domains.
    fn find_tenant(&self, segment: &str) -> Option<Arc<Mutex<Tenant>>> {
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

    /// Runs `decide` for one request and records the outcome.
    ///
    /// `decide` gets the tenant that the request names, if it exists, and the
    /// emulated time. The lock of the tenant is released before this function
    /// returns.
    pub(crate) fn exchange<T>(
        &self,
        request: &Request<'_>,
        parameters: Parameters,
        client_request_id: Option<&str>,
        decide: impl FnOnce(Option<&mut Tenant>, UnixTime) -> Result<T, Failure>,
    ) -> Exchange<T> {
        let client_request_id = request
            .client_request_id
            .or(client_request_id)
            .and_then(Guid::parse);
        let draw = |generator: &mut Generator| Ids {
            trace: generator.guid(),
            correlation: client_request_id.unwrap_or_else(|| generator.guid()),
        };
        if let Some(tenant) = self.find_tenant(request.tenant) {
            let mut tenant = lock(&tenant);
            let now = tenant.now(request.now);
            let ids = draw(&mut tenant.generator);
            let outcome = match request.fault.and_then(AppliedFault::failure) {
                Some(failure) => Err(failure.clone()),
                None => decide(Some(&mut tenant), now),
            };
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
        let ids = draw(&mut lock(&self.generator));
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

    pub(crate) fn take_matching_fault(
        &self,
        request: &Request<'_>,
        traits: &Traits<'_>,
    ) -> Option<AppliedFault> {
        let tenant = self.find_tenant(request.tenant)?;
        lock(&tenant).take_fault(request, traits)
    }

    fn fail(&self, request: &Request<'_>, failure: Failure) -> Reply {
        let mut parameters = Parameters::default();
        parameters.add_names(&request.query, &["client-request-id"]);
        self.exchange::<Body>(
            request,
            parameters,
            request.query.get("client-request-id"),
            |_, _| Err(failure),
        )
        .into_reply(|body| body)
    }

    /// Answers a request to an endpoint that Entra ID has and the emulator
    /// does not, with an error that names the path.
    #[must_use]
    pub fn unmodelled_path(&self, request: &Request<'_>, presentation: Presentation) -> Reply {
        let failure = Failure::Unmodelled {
            error: "invalid_request",
            feature: path_feature(request),
            presentation,
        };
        self.fail(request, failure)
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
    /// The random values of each tenant derive from `entropy`.
    ///
    /// # Errors
    ///
    /// Returns the first fault, with the name of its field. The tenants before
    /// it exist then.
    pub fn load_seed(&self, json: &[u8], entropy: &Entropy) -> Result<(), ControlError> {
        let seed: SeedSpec = parse(json)?;
        let mut generator = Generator::from_entropy(entropy);
        for (index, Object(spec)) in seed.tenants.into_iter().enumerate() {
            self.insert_tenant(spec, &generator.entropy())
                .map_err(|error| error.within(&format!("tenants[{index}]")))?;
        }
        Ok(())
    }

    /// Creates a tenant from JSON and returns it with everything in it,
    /// including generated secrets.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid JSON, an identifier or domain that is in
    /// use, or a reached limit. No tenant is created then.
    pub fn create_tenant(
        &self,
        json: &[u8],
        entropy: &Entropy,
    ) -> Result<ControlBody, ControlError> {
        self.insert_tenant(parse(json)?, entropy)
    }

    fn insert_tenant(
        &self,
        spec: TenantSpec,
        entropy: &Entropy,
    ) -> Result<ControlBody, ControlError> {
        let tenant = Tenant::from_spec(spec, entropy, self.limits)?;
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
            .map(|tenant| serde_json::json!(lock(tenant).view(&base)))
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

    /// Changes the domains or the issuer of a tenant.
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

    /// Lists the objects of one kind in a tenant, without client secrets.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant does not exist.
    pub fn list(&self, tenant: &str, collection: Collection) -> Result<ControlBody, ControlError> {
        self.with_tenant(tenant, |tenant| {
            Ok(match collection {
                Collection::Applications => ControlBody::new(&tenant.applications()),
                Collection::ServicePrincipals => ControlBody::new(&tenant.service_principals()),
                Collection::AppRoleAssignments => ControlBody::new(&tenant.assignments()),
            })
        })
    }

    /// Creates an object in a tenant and returns it with its client secrets.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant does not exist, for an invalid object or
    /// one that contradicts another, and for a reached limit.
    pub fn create(
        &self,
        tenant: &str,
        collection: Collection,
        json: &[u8],
    ) -> Result<ControlBody, ControlError> {
        match collection {
            Collection::Applications => {
                let spec: ApplicationSpec = parse(json)?;
                self.with_tenant(tenant, |tenant| {
                    let application = tenant.create_application(spec)?;
                    Ok(ControlBody::new(&application.view(Secrets::Shown)))
                })
            }
            Collection::ServicePrincipals => {
                let spec: ServicePrincipalSpec = parse(json)?;
                self.with_tenant(tenant, |tenant| {
                    Ok(ControlBody::new(tenant.create_service_principal(&spec)?))
                })
            }
            Collection::AppRoleAssignments => {
                let spec: AppRoleAssignmentSpec = parse(json)?;
                self.with_tenant(tenant, |tenant| {
                    Ok(ControlBody::new(tenant.create_assignment(&spec)?))
                })
            }
        }
    }

    /// Returns one object of a tenant, without client secrets.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the object does not exist.
    pub fn get(
        &self,
        tenant: &str,
        collection: Collection,
        id: &str,
    ) -> Result<ControlBody, ControlError> {
        self.with_tenant(tenant, |tenant| {
            Ok(match collection {
                Collection::Applications => ControlBody::new(&Application::view(
                    tenant.application(client_id(id)?)?,
                    Secrets::Hidden,
                )),
                Collection::ServicePrincipals => {
                    ControlBody::new(tenant.service_principal(client_id(id)?)?)
                }
                Collection::AppRoleAssignments => {
                    ControlBody::new(tenant.assignment(object_id(id)?)?)
                }
            })
        })
    }

    /// Changes the properties of an object that `json` names, and returns the
    /// object. The response shows client secrets only if the change sets them.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the object does not exist, for a
    /// change that is invalid, and for a kind of object that cannot change.
    /// The object is unchanged then.
    pub fn update(
        &self,
        tenant: &str,
        collection: Collection,
        id: &str,
        json: &[u8],
    ) -> Result<ControlBody, ControlError> {
        match collection {
            Collection::Applications => {
                let spec: ApplicationSpec = parse(json)?;
                let secrets = if spec.sets_credentials() {
                    Secrets::Shown
                } else {
                    Secrets::Hidden
                };
                self.with_tenant(tenant, |tenant| {
                    let application = tenant.update_application(client_id(id)?, spec)?;
                    Ok(ControlBody::new(&application.view(secrets)))
                })
            }
            Collection::ServicePrincipals => {
                let spec: ServicePrincipalSpec = parse(json)?;
                self.with_tenant(tenant, |tenant| {
                    let principal = tenant.update_service_principal(client_id(id)?, &spec)?;
                    Ok(ControlBody::new(principal))
                })
            }
            Collection::AppRoleAssignments => Err(ControlError::new(
                ControlErrorCode::MethodNotAllowed,
                "an app role assignment cannot change",
            )),
        }
    }

    /// Deletes an object with the role assignments from and to it. Deleting an
    /// application also deletes its service principal.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the object does not exist.
    pub fn delete(
        &self,
        tenant: &str,
        collection: Collection,
        id: &str,
    ) -> Result<(), ControlError> {
        self.with_tenant(tenant, |tenant| match collection {
            Collection::Applications => tenant.delete_application(client_id(id)?),
            Collection::ServicePrincipals => tenant.delete_service_principal(client_id(id)?),
            Collection::AppRoleAssignments => tenant.delete_assignment(object_id(id)?),
        })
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
            Ok(ControlBody::new(tenant.create_fault(spec)?))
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

fn client_id(text: &str) -> Result<ClientId, ControlError> {
    Guid::parse(text)
        .map(ClientId)
        .ok_or_else(|| ControlError::not_found("object"))
}

fn object_id(text: &str) -> Result<ObjectId, ControlError> {
    Guid::parse(text)
        .map(ObjectId)
        .ok_or_else(|| ControlError::not_found("object"))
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
            .create_tenant(json, &Entropy::from([8; 32]))
            .expect_err("two roles have the same value");
        assert_eq!(error.code(), ControlErrorCode::Conflict);
    }

    #[test]
    fn invalid_json_is_refused_while_another_request_holds_the_tenant() {
        let emulator = emulator();
        let json = format!(r#"{{"id": "{TENANT}"}}"#);
        emulator
            .create_tenant(json.as_bytes(), &Entropy::from([8; 32]))
            .expect("the tenant is created");
        let shared = emulator.shared_tenant(TENANT).expect("the tenant exists");
        let _tenant = lock(&shared);
        let applications = Collection::Applications;
        for refused in [
            emulator.create(TENANT, applications, b"{"),
            emulator.update(TENANT, applications, TENANT, b"{"),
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
            .create_tenant(json.as_bytes(), &Entropy::from([8; 32]))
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
    }
}
