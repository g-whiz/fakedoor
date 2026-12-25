//! The state of one tenant and the changes that the control API makes to it.

mod agents;
mod consent;
mod history;
pub(crate) mod memberships;
mod people;
mod provisioning;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use aws_lc_rs::digest;
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::agent::{AgentIdentity, AgentIdentitySpec};
use crate::base_url::is_dns_name;
use crate::codes::Codes;
use crate::control::{ControlError, ControlErrorCode, List, Object, Property};
use crate::emulator::Limits;
use crate::entropy::{Entropy, Generator};
use crate::error::Aadsts;
use crate::fault::{AppliedFault, Fault, FaultSpec, Faults, Traits};
use crate::group::{Group, GroupSpec};
use crate::id::{ClientId, Guid, ObjectId, RoleId, TenantId};
use crate::keys::ActiveKey;
use crate::log::RequestLog;
use crate::model::{
    AppRoleAssignment, AppRoleAssignmentSpec, Application, ApplicationSpec, ApplicationView,
    MemberType, Secrets, ServicePrincipal, ServicePrincipalSpec,
};
use crate::permission::{
    MICROSOFT_GRAPH, Parties, PermissionGrant, PermissionGrantSpec, PermissionGrantView,
};
use crate::provisioning::Job;
use crate::refresh_tokens::RefreshTokens;
use crate::reply::Request;
use crate::session::SignIns;
use crate::time::UnixTime;
use crate::user::{User, UserSpec, UserView};

use self::history::History;
pub(crate) use self::provisioning::{OnDemandSpec, RunRequest};

/// The index of domains is shared by all tenants, so one tenant can hold only
/// a part of it.
const MOST_DOMAINS: usize = 1000;

/// The names in the place of a tenant in a path that never name one.
pub(crate) const RESERVED_SEGMENTS: [&str; 3] = ["common", "organizations", "consumers"];

/// The first segments of the paths of Microsoft Graph.
const GRAPH_SEGMENTS: [&str; 2] = ["v1.0", "beta"];

const MOST_RETURNED_CLAIMS: usize = 100;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub(crate) struct TenantSpec {
    id: Option<Guid>,
    domains: Vec<String>,
    v1_issuer: Option<String>,
    obo_copy_sid: Property<bool>,
    obo_cap_expiry: Property<bool>,
    seed: Option<u64>,
    users: Vec<Object<UserSpec>>,
    groups: Vec<Object<GroupSpec>>,
    applications: Vec<Object<ApplicationSpec>>,
    service_principals: Vec<Object<ServicePrincipalSpec>>,
    app_role_assignments: Vec<Object<AppRoleAssignmentSpec>>,
    #[serde(rename = "oauth2PermissionGrants")]
    permission_grants: Vec<Object<PermissionGrantSpec>>,
    agent_identities: Vec<Object<AgentIdentitySpec>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SeedSpec {
    pub(crate) tenants: Vec<Object<TenantSpec>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub(crate) struct TenantPatch {
    domains: Property<Vec<String>>,
    v1_issuer: Property<String>,
    obo_copy_sid: Property<bool>,
    obo_cap_expiry: Property<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClockAdvance {
    seconds: u64,
}

/// The default of [`Settings::obo_copy_sid`].
const COPIES_SID: bool = true;

/// The properties of a tenant that a change can replace.
pub(crate) struct Settings {
    pub(crate) domains: Vec<String>,
    pub(crate) v1_issuer: Option<String>,
    /// Whether On-Behalf-Of gives a token the `sid` of the assertion.
    pub(crate) obo_copy_sid: bool,
    /// Whether a token from On-Behalf-Of ends before the assertion.
    pub(crate) obo_cap_expiry: bool,
}

impl Settings {
    fn new(domains: Vec<String>, v1_issuer: Option<String>) -> Result<Self, ControlError> {
        if domains.len() > MOST_DOMAINS {
            return Err(ControlError::new(
                ControlErrorCode::LimitExceeded,
                format!("a tenant has at most {MOST_DOMAINS} domains"),
            ));
        }
        let mut seen = HashSet::new();
        for (index, domain) in domains.iter().enumerate() {
            let field = format!("domains[{index}]");
            let domain = domain.to_ascii_lowercase();
            if !is_dns_name(&domain) {
                return Err(ControlError::invalid(
                    field,
                    "expected a DNS name such as alpha.test",
                ));
            }
            if Guid::parse(&domain).is_some()
                || RESERVED_SEGMENTS.contains(&&*domain)
                || GRAPH_SEGMENTS.contains(&&*domain)
            {
                return Err(ControlError::invalid(
                    field,
                    "the first segment of a path has another meaning with this name",
                ));
            }
            if !seen.insert(domain) {
                return Err(domain_conflict(index));
            }
        }
        if v1_issuer
            .as_ref()
            .is_some_and(|issuer| issuer.is_empty() || issuer.contains(char::is_whitespace))
        {
            return Err(ControlError::invalid("v1Issuer", "expected a URI, or null"));
        }
        Ok(Self {
            domains: domains
                .into_iter()
                .map(|domain| domain.to_ascii_lowercase())
                .collect(),
            v1_issuer,
            obo_copy_sid: COPIES_SID,
            obo_cap_expiry: false,
        })
    }

    fn with_obo(mut self, copy_sid: Property<bool>, cap_expiry: Property<bool>) -> Self {
        match copy_sid {
            Property::Absent => {}
            Property::Null => self.obo_copy_sid = COPIES_SID,
            Property::Set(copies) => self.obo_copy_sid = copies,
        }
        cap_expiry.apply_to(&mut self.obo_cap_expiry);
        self
    }
}

/// The error for a `field` that has to name a service principal.
fn no_principal(field: &str) -> ControlError {
    ControlError::invalid(field, "no service principal has this object ID")
}

pub(crate) fn domain_conflict(index: usize) -> ControlError {
    ControlError::conflict(format!("domains[{index}]"), "the domain is in use")
}

pub(crate) struct Tenant {
    pub(crate) id: TenantId,
    pub(crate) settings: Settings,
    offset_seconds: u64,
    pub(crate) active_key: ActiveKey,
    pub(crate) generator: Generator,
    users: BTreeMap<ObjectId, User>,
    /// The object ID of the user with each user principal name, in lowercase.
    /// It leaves deleted users out.
    user_names: BTreeMap<String, ObjectId>,
    deleted_users: BTreeMap<ObjectId, User>,
    groups: BTreeMap<ObjectId, Group>,
    /// The groups of which each user or group is a direct member.
    groups_of: HashMap<ObjectId, BTreeSet<ObjectId>>,
    membership_count: usize,
    applications: BTreeMap<ClientId, Application>,
    graph: Application,
    service_principals: BTreeMap<ClientId, ServicePrincipal>,
    assignments: BTreeMap<ObjectId, AppRoleAssignment>,
    /// The client ID of the application with each Application ID URI.
    identifier_uris: HashMap<String, ClientId>,
    /// The client ID of the service principal with each object ID.
    principal_ids: HashMap<ObjectId, ClientId>,
    /// The principal, resource, and role of each assignment.
    assigned: HashSet<(ObjectId, ObjectId, RoleId)>,
    permission_grants: BTreeMap<ObjectId, PermissionGrant>,
    /// The object ID of the grant between each set of parties.
    granted: HashMap<Parties, ObjectId>,
    agent_identities: BTreeMap<ClientId, AgentIdentity>,
    object_ids: HashSet<ObjectId>,
    object_limit: usize,
    pub(crate) faults: Faults,
    /// The values of `claims` that faults returned, oldest first.
    returned_claims: VecDeque<Value>,
    pub(crate) sign_ins: SignIns,
    pub(crate) codes: Codes,
    pub(crate) refresh_tokens: RefreshTokens,
    /// The secret from which every pairwise subject derives.
    subject_secret: String,
    pub(crate) log: RequestLog,
    history: History,
    /// The provisioning job of each application that has one.
    jobs: BTreeMap<ClientId, Job>,
}

impl Tenant {
    pub(crate) fn from_spec(
        spec: TenantSpec,
        entropy: &Entropy,
        limits: Limits,
    ) -> Result<Self, ControlError> {
        let settings = Settings::new(spec.domains, spec.v1_issuer)?
            .with_obo(spec.obo_copy_sid, spec.obo_cap_expiry);
        let mut generator = spec
            .seed
            .map_or_else(|| Generator::from_entropy(entropy), Generator::from_seed);
        let id = TenantId(spec.id.unwrap_or_else(|| generator.guid()));
        let graph = Application::graph(MICROSOFT_GRAPH, ObjectId(generator.guid()));
        let subject_secret = generator.text::<32>();
        let identifier_uris = graph
            .identifier_uris
            .iter()
            .map(|uri| (uri.clone(), graph.app_id))
            .collect();
        let mut tenant = Self {
            id,
            settings,
            offset_seconds: 0,
            active_key: ActiveKey::default(),
            generator,
            users: BTreeMap::new(),
            user_names: BTreeMap::new(),
            deleted_users: BTreeMap::new(),
            groups: BTreeMap::new(),
            groups_of: HashMap::new(),
            membership_count: 0,
            applications: BTreeMap::new(),
            graph,
            service_principals: BTreeMap::new(),
            assignments: BTreeMap::new(),
            identifier_uris,
            principal_ids: HashMap::new(),
            assigned: HashSet::new(),
            permission_grants: BTreeMap::new(),
            granted: HashMap::new(),
            agent_identities: BTreeMap::new(),
            object_ids: HashSet::new(),
            object_limit: limits.objects_per_tenant(),
            faults: Faults::new(limits.injected_delay()),
            returned_claims: VecDeque::new(),
            sign_ins: SignIns::new(limits.sign_ins_per_tenant()),
            codes: Codes::new(limits.sign_ins_per_tenant()),
            refresh_tokens: RefreshTokens::new(limits.sign_ins_per_tenant()),
            subject_secret,
            log: RequestLog::new(limits.log_entries_per_tenant()),
            history: History::default(),
            jobs: BTreeMap::new(),
        };
        let names_graph = |Object(spec): &Object<ServicePrincipalSpec>| {
            spec.app_id.map(ClientId) == Some(MICROSOFT_GRAPH)
        };
        if !spec.service_principals.iter().any(names_graph) {
            tenant.create_service_principal(&ServicePrincipalSpec::for_app(MICROSOFT_GRAPH))?;
        }
        tenant.create_users(spec.users)?;
        tenant.create_groups(spec.groups)?;
        for (index, Object(application)) in spec.applications.into_iter().enumerate() {
            tenant
                .create_application(application)
                .map_err(|error| error.within(&format!("applications[{index}]")))?;
        }
        for (index, Object(principal)) in spec.service_principals.iter().enumerate() {
            tenant
                .create_service_principal(principal)
                .map_err(|error| error.within(&format!("servicePrincipals[{index}]")))?;
        }
        for (index, Object(assignment)) in spec.app_role_assignments.iter().enumerate() {
            tenant
                .create_assignment(assignment)
                .map_err(|error| error.within(&format!("appRoleAssignments[{index}]")))?;
        }
        for (index, Object(grant)) in spec.permission_grants.iter().enumerate() {
            tenant
                .create_permission_grant(grant)
                .map_err(|error| error.within(&format!("oauth2PermissionGrants[{index}]")))?;
        }
        for (index, Object(agent)) in spec.agent_identities.iter().enumerate() {
            tenant
                .create_agent_identity(agent)
                .map_err(|error| error.within(&format!("agentIdentities[{index}]")))?;
        }
        Ok(tenant)
    }

    /// The properties that the tenant would have after the changes in `patch`.
    pub(crate) fn changed_settings(&self, patch: TenantPatch) -> Result<Settings, ControlError> {
        let mut domains = self.settings.domains.clone();
        patch.domains.apply_to(&mut domains);
        let mut v1_issuer = self.settings.v1_issuer.clone();
        patch.v1_issuer.apply_to_option(&mut v1_issuer);
        let current = Settings {
            obo_copy_sid: self.settings.obo_copy_sid,
            obo_cap_expiry: self.settings.obo_cap_expiry,
            ..Settings::new(domains, v1_issuer)?
        };
        Ok(current.with_obo(patch.obo_copy_sid, patch.obo_cap_expiry))
    }

    /// The issuer of version 1.0 tokens.
    pub(crate) fn v1_issuer(&self) -> String {
        self.settings
            .v1_issuer
            .clone()
            .unwrap_or_else(|| format!("https://sts.windows.net/{}/", self.id))
    }

    /// The emulated time of the tenant at the real time `real`.
    pub(crate) fn now(&self, real: UnixTime) -> UnixTime {
        real.saturating_add(self.offset_seconds)
    }

    pub(crate) fn advance_clock(
        &mut self,
        advance: &ClockAdvance,
        real: UnixTime,
    ) -> Result<(), ControlError> {
        let offset = self
            .offset_seconds
            .checked_add(advance.seconds)
            .filter(|offset| real.checked_add(*offset).is_some())
            .ok_or_else(|| {
                ControlError::invalid("seconds", "the clock cannot pass the year 9999")
            })?;
        self.offset_seconds = offset;
        let expired = self.history.expired(offset);
        if !expired.is_empty() {
            self.purge_users(&expired);
        }
        Ok(())
    }

    pub(crate) fn clock_view(&self, real: UnixTime) -> ClockView {
        ClockView {
            now: self.now(real).to_rfc3339(),
            offset_seconds: self.offset_seconds,
        }
    }

    /// The SHA-256 of the secret of the tenant and `parts`, each of which has
    /// the same length.
    fn derived(&self, parts: &[Guid]) -> digest::Digest {
        let mut context = digest::Context::new(&digest::SHA256);
        context.update(self.subject_secret.as_bytes());
        for part in parts {
            context.update(part.to_string().as_bytes());
        }
        context.finish()
    }

    /// The pairwise subject of `user` for one application.
    pub(crate) fn subject(&self, user: ObjectId, application: ClientId) -> String {
        BASE64_URL_SAFE_NO_PAD.encode(self.derived(&[user.0, application.0]))
    }

    /// The `session_state` of a session, which each client sees with another
    /// value.
    pub(crate) fn session_state(&self, session_id: Guid, client: ClientId) -> Guid {
        let hash = self.derived(&[session_id, client.0]);
        let mut bytes = [0; 16];
        for (byte, hashed) in bytes.iter_mut().zip(hash.as_ref()) {
            *byte = *hashed;
        }
        Guid::from_random_bytes(bytes)
    }

    /// Finds the client of a request with its service principal.
    ///
    /// The error repeats only a GUID, because a client can send its secret in
    /// the place of its ID by mistake.
    pub(crate) fn client(
        &self,
        identifier: &str,
    ) -> Result<(&Application, &ServicePrincipal), Aadsts> {
        let application = Guid::parse(identifier)
            .and_then(|id| self.applications.get(&ClientId(id)))
            .ok_or_else(|| Aadsts::ApplicationNotFound {
                identifier: Guid::parse(identifier)
                    .map_or("unknown", |_| identifier)
                    .to_owned(),
                tenant: self.id,
            })?;
        let principal = self.service_principals.get(&application.app_id).ok_or(
            Aadsts::ServicePrincipalMissing {
                client: application.app_id,
                tenant: self.id,
            },
        )?;
        Ok((application, principal))
    }

    /// Fails if `count` more objects would exceed the limit of the tenant.
    fn check_room(&self, count: usize) -> Result<(), ControlError> {
        if self.object_ids.len().saturating_add(count) > self.object_limit {
            return Err(ControlError::new(
                ControlErrorCode::LimitExceeded,
                format!(
                    "the tenant holds the limit of {} objects",
                    self.object_limit
                ),
            ));
        }
        Ok(())
    }

    /// The ID that a request sends for a new object, or one that no object has.
    fn object_id(&mut self, sent: Option<Guid>) -> ObjectId {
        if let Some(id) = sent {
            return ObjectId(id);
        }
        loop {
            let id = ObjectId(self.generator.guid());
            if !self.object_ids.contains(&id) {
                return id;
            }
        }
    }

    /// The client ID that a request sends for a new object, or one that no
    /// application and no agent identity has.
    fn client_id(&mut self, sent: Option<Guid>) -> ClientId {
        if let Some(id) = sent {
            return ClientId(id);
        }
        loop {
            let id = ClientId(self.generator.guid());
            if !self.has_client_id(id) {
                return id;
            }
        }
    }

    fn has_client_id(&self, id: ClientId) -> bool {
        self.registration(id).is_some() || self.agent_identities.contains_key(&id)
    }

    /// The API whose service principal the field `resourceId` names.
    fn resource_of_principal(&self, id: ObjectId) -> Result<&Application, ControlError> {
        self.principal_ids
            .get(&id)
            .and_then(|app_id| self.registration(*app_id))
            .ok_or_else(|| no_principal("resourceId"))
    }

    fn reserve_object_id(&mut self, id: ObjectId) -> Result<(), ControlError> {
        self.check_room(1)?;
        if !self.object_ids.insert(id) {
            return Err(ControlError::conflict("id", "another object has this ID"));
        }
        Ok(())
    }

    /// The API that `identifier` names by its client ID or by an Application
    /// ID URI.
    pub(crate) fn resource(&self, identifier: &str) -> Option<(&Application, &ServicePrincipal)> {
        let application = self.registration(self.resource_id(identifier)?)?;
        Some((
            application,
            self.service_principals.get(&application.app_id)?,
        ))
    }

    /// The API that [`Tenant::resource`] finds, or the error for an unknown one.
    pub(crate) fn known_resource(
        &self,
        identifier: &str,
    ) -> Result<(&Application, &ServicePrincipal), Aadsts> {
        self.resource(identifier)
            .ok_or_else(|| Aadsts::ResourceNotFound {
                name: identifier.to_owned(),
                tenant: self.id,
            })
    }

    /// The client ID that a name of a resource stands for. A GUID stands for
    /// itself, whether or not an application has it.
    fn resource_id(&self, identifier: &str) -> Option<ClientId> {
        match Guid::parse(identifier) {
            Some(guid) => Some(ClientId(guid)),
            None => self.identifier_uris.get(identifier).copied(),
        }
    }

    pub(crate) fn create_fault(&mut self, spec: FaultSpec) -> Result<&Fault, ControlError> {
        self.faults.add(spec, &mut self.generator)
    }

    pub(crate) fn take_fault(
        &mut self,
        request: &Request<'_>,
        traits: &Traits,
    ) -> Option<AppliedFault> {
        let mut faults = std::mem::take(&mut self.faults);
        let applied = faults.take(
            traits,
            |wanted, sent| {
                let id = self.resource_id(wanted);
                wanted == sent || (id.is_some() && id == self.resource_id(sent))
            },
            || self.message_values(request, traits),
        );
        self.faults = faults;
        let claims = applied.as_ref().and_then(AppliedFault::claims);
        if let Some(claims) = claims.and_then(|claims| serde_json::from_str(claims).ok()) {
            self.remember_claims(claims);
        }
        applied
    }

    fn remember_claims(&mut self, claims: Value) {
        self.returned_claims.retain(|known| *known != claims);
        self.returned_claims.push_back(claims);
        if self.returned_claims.len() > MOST_RETURNED_CLAIMS {
            self.returned_claims.pop_front();
        }
    }

    /// Whether a fault returned `claims` to a client.
    pub(crate) fn has_returned(&self, claims: &Value) -> bool {
        self.returned_claims.contains(claims)
    }

    /// The values that the message of an injected error can hold.
    fn message_values(
        &self,
        request: &Request<'_>,
        traits: &Traits,
    ) -> Vec<(&'static str, String)> {
        let client = traits.app_id.map(ClientId);
        let resource = traits
            .resource
            .as_deref()
            .and_then(|sent| self.resource_id(sent));
        let name = |id: Option<ClientId>| {
            self.registration(id?)
                .map(|application| application.display_name.clone())
        };
        [
            ("client", client.map(|id| id.to_string())),
            ("client_name", name(client)),
            ("resource", resource.map(|id| id.to_string())),
            ("resource_name", name(resource)),
            ("requested", traits.resource.clone()),
            ("scope", traits.scope.clone()),
            ("grant_type", traits.grant_type.clone()),
            ("reply_address", traits.reply_address.clone()),
            ("response_type", traits.response_type.clone()),
            (
                "user",
                traits
                    .user_id
                    .and_then(|id| self.users.get(&ObjectId(id)))
                    .map(|user| user.principal_name.clone()),
            ),
            ("method", Some(request.method.to_owned())),
            ("tenant", Some(self.id.to_string())),
            ("now", Some(self.now(request.now).to_rfc3339())),
        ]
        .into_iter()
        .filter_map(|(name, value)| Some((name, value?)))
        .collect()
    }

    /// Whether `application` is Microsoft Graph.
    pub(crate) fn is_graph(&self, application: &Application) -> bool {
        application.app_id == self.graph.app_id
    }

    fn registration(&self, app_id: ClientId) -> Option<&Application> {
        self.applications
            .get(&app_id)
            .or_else(|| (app_id == self.graph.app_id).then_some(&self.graph))
    }

    /// The values of the app roles of `resource` that are assigned to the
    /// service principal or the user `principal`, or to a group of which a user
    /// is a direct member.
    pub(crate) fn assigned_roles(
        &self,
        principal: ObjectId,
        resource: &Application,
        resource_principal: ObjectId,
    ) -> Vec<String> {
        resource
            .app_roles
            .iter()
            .filter(|role| {
                self.with_direct_groups(principal).any(|holder| {
                    self.assigned
                        .contains(&(holder, resource_principal, role.id))
                })
            })
            .map(|role| role.value.clone())
            .collect()
    }

    /// Whether any application has registered a redirect URI that `address`
    /// matches.
    pub(crate) fn has_redirect_uri(&self, address: &str) -> bool {
        self.applications
            .values()
            .any(|application| application.redirect_uris.platform(address).is_some())
    }

    pub(crate) fn applications(&self) -> List<ApplicationView<'_>> {
        List {
            value: self
                .applications
                .values()
                .map(|application| application.view(&Secrets::Hidden))
                .collect(),
        }
    }

    pub(crate) fn application(&self, app_id: ClientId) -> Result<&Application, ControlError> {
        self.applications
            .get(&app_id)
            .ok_or_else(|| ControlError::not_found("application"))
    }

    pub(crate) fn create_application(
        &mut self,
        mut spec: ApplicationSpec,
    ) -> Result<&Application, ControlError> {
        let auto_approve_user = self.auto_approve_user(spec.take_auto_approve_user())?;
        let app_id = self.client_id(spec.app_id);
        let id = self.object_id(spec.id);
        let mut application = Application::from_spec(app_id, id, spec, &mut self.generator)?;
        auto_approve_user.apply_to_option(&mut application.auto_approve_user);
        self.refuse_taken_client_id(application.app_id)?;
        self.refuse_taken_identifier_uris(&application)?;
        self.reserve_object_id(application.id)?;
        self.index_identifier_uris(&application);
        Ok(self
            .applications
            .entry(application.app_id)
            .insert_entry(application)
            .into_mut())
    }

    /// Refuses the client ID of an application or of an agent identity.
    fn refuse_taken_client_id(&self, app_id: ClientId) -> Result<(), ControlError> {
        if self.has_client_id(app_id) {
            return Err(ControlError::conflict(
                "appId",
                "another application or agent identity has this client ID",
            ));
        }
        Ok(())
    }

    pub(crate) fn update_application(
        &mut self,
        app_id: ClientId,
        mut spec: ApplicationSpec,
    ) -> Result<&Application, ControlError> {
        let auto_approve_user = self.auto_approve_user(spec.take_auto_approve_user())?;
        let current = self
            .applications
            .get(&app_id)
            .ok_or_else(|| ControlError::not_found("application"))?;
        let mut updated = current.updated(spec, &mut self.generator)?;
        auto_approve_user.apply_to_option(&mut updated.auto_approve_user);
        self.refuse_taken_identifier_uris(&updated)?;
        self.refuse_loss_of_assigned_role(&updated)?;
        self.refuse_loss_of_granted_scope(&updated)?;
        if let Some(replaced) = self.applications.remove(&app_id) {
            self.unindex_identifier_uris(&replaced);
        }
        self.index_identifier_uris(&updated);
        Ok(self
            .applications
            .entry(app_id)
            .insert_entry(updated)
            .into_mut())
    }

    fn refuse_taken_identifier_uris(&self, application: &Application) -> Result<(), ControlError> {
        for (index, uri) in application.identifier_uris.iter().enumerate() {
            let owner = self.identifier_uris.get(uri);
            if owner.is_some_and(|owner| *owner != application.app_id) {
                return Err(ControlError::conflict(
                    format!("identifierUris[{index}]"),
                    "another application has this URI",
                ));
            }
        }
        Ok(())
    }

    fn index_identifier_uris(&mut self, application: &Application) {
        for uri in &application.identifier_uris {
            self.identifier_uris.insert(uri.clone(), application.app_id);
        }
    }

    fn unindex_identifier_uris(&mut self, application: &Application) {
        for uri in &application.identifier_uris {
            self.identifier_uris.remove(uri);
        }
    }

    fn refuse_loss_of_assigned_role(&self, updated: &Application) -> Result<(), ControlError> {
        let Some(principal) = self.service_principals.get(&updated.app_id) else {
            return Ok(());
        };
        let lost = self
            .assignments
            .values()
            .filter(|assignment| assignment.resource_id == principal.id)
            .filter(|assignment| assignment.app_role_id != RoleId::DEFAULT)
            .any(|assignment| {
                self.member_type(assignment.principal_id)
                    .is_none_or(|member| !updated.has_role_for(member, assignment.app_role_id))
            });
        if lost {
            return Err(ControlError::conflict(
                "appRoles",
                "an app role that is still assigned would be lost",
            ));
        }
        Ok(())
    }

    /// Removes the application with its service principal, the role assignments
    /// from and to it, and its agent identities.
    pub(crate) fn delete_application(&mut self, app_id: ClientId) -> Result<(), ControlError> {
        let application = self
            .applications
            .remove(&app_id)
            .ok_or_else(|| ControlError::not_found("application"))?;
        self.object_ids.remove(&application.id);
        self.jobs.remove(&app_id);
        self.unindex_identifier_uris(&application);
        self.remove_service_principal(app_id);
        self.remove_agents_of(app_id);
        self.codes.forget_client(app_id);
        self.refresh_tokens.forget_client(app_id);
        Ok(())
    }

    pub(crate) fn service_principals(&self) -> List<&ServicePrincipal> {
        List {
            value: self.service_principals.values().collect(),
        }
    }

    pub(crate) fn service_principal(
        &self,
        app_id: ClientId,
    ) -> Result<&ServicePrincipal, ControlError> {
        self.service_principals
            .get(&app_id)
            .ok_or_else(|| ControlError::not_found("service principal"))
    }

    pub(crate) fn create_service_principal(
        &mut self,
        spec: &ServicePrincipalSpec,
    ) -> Result<&ServicePrincipal, ControlError> {
        let app_id = spec
            .app_id
            .map(ClientId)
            .ok_or_else(|| ControlError::invalid("", "missing field `appId`"))?;
        if self.registration(app_id).is_none() {
            return Err(ControlError::invalid(
                "appId",
                "no application has this client ID",
            ));
        }
        if self.service_principals.contains_key(&app_id) {
            return Err(ControlError::conflict(
                "appId",
                "the application has a service principal",
            ));
        }
        let id = self.object_id(spec.id);
        let principal = ServicePrincipal::from_spec(app_id, id, spec);
        self.reserve_object_id(principal.id)?;
        self.principal_ids.insert(principal.id, app_id);
        Ok(self
            .service_principals
            .entry(app_id)
            .insert_entry(principal)
            .into_mut())
    }

    pub(crate) fn update_service_principal(
        &mut self,
        app_id: ClientId,
        spec: &ServicePrincipalSpec,
    ) -> Result<&ServicePrincipal, ControlError> {
        let principal = self
            .service_principals
            .get_mut(&app_id)
            .ok_or_else(|| ControlError::not_found("service principal"))?;
        principal.apply(spec)?;
        Ok(principal)
    }

    /// Removes the service principal with the role assignments from and to it.
    pub(crate) fn delete_service_principal(
        &mut self,
        app_id: ClientId,
    ) -> Result<(), ControlError> {
        self.service_principal(app_id)?;
        self.remove_service_principal(app_id);
        Ok(())
    }

    fn remove_service_principal(&mut self, app_id: ClientId) {
        let Some(principal) = self.service_principals.remove(&app_id) else {
            return;
        };
        self.object_ids.remove(&principal.id);
        self.principal_ids.remove(&principal.id);
        self.remove_references(&BTreeSet::from([principal.id]));
    }

    /// Removes the role assignments and the permission grants of or to the
    /// objects `ids`.
    fn remove_references(&mut self, ids: &BTreeSet<ObjectId>) {
        let object_ids = &mut self.object_ids;
        let assigned = &mut self.assigned;
        self.assignments.retain(|own_id, assignment| {
            let keep =
                !ids.contains(&assignment.principal_id) && !ids.contains(&assignment.resource_id);
            if !keep {
                object_ids.remove(own_id);
                assigned.remove(&assignment.key());
            }
            keep
        });
        let granted = &mut self.granted;
        self.permission_grants.retain(|own_id, grant| {
            let Parties {
                client,
                resource,
                user,
            } = grant.parties;
            let keep = !ids.contains(&client)
                && !ids.contains(&resource)
                && user.is_none_or(|user| !ids.contains(&user));
            if !keep {
                object_ids.remove(own_id);
                granted.remove(&grant.parties);
            }
            keep
        });
    }

    /// The kind of app role that the principal `id` can have, if it exists.
    fn member_type(&self, id: ObjectId) -> Option<MemberType> {
        if self.principal_ids.contains_key(&id) {
            Some(MemberType::Application)
        } else if self.users.contains_key(&id)
            || self.deleted_users.contains_key(&id)
            || self.groups.contains_key(&id)
        {
            Some(MemberType::User)
        } else {
            None
        }
    }

    pub(crate) fn assignments(&self) -> List<&AppRoleAssignment> {
        List {
            value: self.assignments.values().collect(),
        }
    }

    pub(crate) fn assignment(&self, id: ObjectId) -> Result<&AppRoleAssignment, ControlError> {
        self.assignments
            .get(&id)
            .ok_or_else(|| ControlError::not_found("app role assignment"))
    }

    pub(crate) fn create_assignment(
        &mut self,
        spec: &AppRoleAssignmentSpec,
    ) -> Result<&AppRoleAssignment, ControlError> {
        let assignment = AppRoleAssignment {
            id: self.object_id(spec.id),
            principal_id: ObjectId(spec.principal_id),
            resource_id: ObjectId(spec.resource_id),
            app_role_id: RoleId(spec.app_role_id),
        };
        let member = self
            .member_type(assignment.principal_id)
            .filter(|_| !self.deleted_users.contains_key(&assignment.principal_id))
            .ok_or_else(|| {
                ControlError::invalid(
                    "principalId",
                    "no user, group, or service principal has this object ID",
                )
            })?;
        let resource = self.resource_of_principal(assignment.resource_id)?;
        if !resource.has_role_for(member, assignment.app_role_id) {
            return Err(ControlError::invalid(
                "appRoleId",
                "the resource has no such app role for this kind of principal",
            ));
        }
        if self.assigned.contains(&assignment.key()) {
            return Err(ControlError::conflict(
                "appRoleId",
                "the principal has this app role",
            ));
        }
        self.reserve_object_id(assignment.id)?;
        self.assigned.insert(assignment.key());
        Ok(self
            .assignments
            .entry(assignment.id)
            .insert_entry(assignment)
            .into_mut())
    }

    pub(crate) fn delete_assignment(&mut self, id: ObjectId) -> Result<(), ControlError> {
        let assignment = self
            .assignments
            .remove(&id)
            .ok_or_else(|| ControlError::not_found("app role assignment"))?;
        self.assigned.remove(&assignment.key());
        self.object_ids.remove(&id);
        Ok(())
    }

    pub(crate) fn view(&self, base: &str) -> TenantView {
        TenantView {
            id: self.id,
            authority: format!("{base}/{}", self.id),
            domains: self.settings.domains.clone(),
            v1_issuer: self.settings.v1_issuer.clone(),
            obo_copy_sid: self.settings.obo_copy_sid,
            obo_cap_expiry: self.settings.obo_cap_expiry,
        }
    }

    /// The tenant with every object in it and their secrets, for the request
    /// that created them.
    pub(crate) fn created_view(&self, base: &str) -> CreatedTenantView<'_> {
        CreatedTenantView {
            tenant: self.view(base),
            users: self.users().value,
            groups: self.groups.values().collect(),
            applications: self
                .applications
                .values()
                .map(|application| application.view(&Secrets::New(Vec::new())))
                .collect(),
            service_principals: self.service_principals.values().collect(),
            app_role_assignments: self.assignments.values().collect(),
            permission_grants: self.permission_grants().value,
            agent_identities: self.agent_identities().value,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ClockView {
    now: String,
    offset_seconds: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TenantView {
    id: TenantId,
    authority: String,
    domains: Vec<String>,
    v1_issuer: Option<String>,
    obo_copy_sid: bool,
    obo_cap_expiry: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CreatedTenantView<'a> {
    #[serde(flatten)]
    tenant: TenantView,
    users: Vec<UserView<'a>>,
    groups: Vec<&'a Group>,
    applications: Vec<ApplicationView<'a>>,
    service_principals: Vec<&'a ServicePrincipal>,
    app_role_assignments: Vec<&'a AppRoleAssignment>,
    #[serde(rename = "oauth2PermissionGrants")]
    permission_grants: Vec<PermissionGrantView>,
    agent_identities: Vec<&'a AgentIdentity>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{MOST_RETURNED_CLAIMS, Tenant, TenantSpec};
    use crate::emulator::Limits;
    use crate::entropy::Entropy;

    #[test]
    fn only_the_oldest_claims_of_faults_are_forgotten_and_a_repetition_takes_no_place() {
        let entropy = Entropy::from([7; 32]);
        let mut tenant = Tenant::from_spec(TenantSpec::default(), &entropy, Limits::default())
            .expect("an empty tenant is valid");
        for number in 0..=MOST_RETURNED_CLAIMS {
            tenant.remember_claims(json!(number));
        }
        for _ in 0..=MOST_RETURNED_CLAIMS {
            tenant.remember_claims(json!(MOST_RETURNED_CLAIMS));
        }
        assert!(!tenant.has_returned(&json!(0)));
        for kept in [1, MOST_RETURNED_CLAIMS] {
            assert!(tenant.has_returned(&json!(kept)), "{kept}");
        }
    }
}
