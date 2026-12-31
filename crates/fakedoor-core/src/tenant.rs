//! The state of one tenant and the changes that the control API makes to it.

mod agents;
pub(crate) mod change_log;
mod consent;
mod deletion;
pub(crate) mod directory;
mod graph;
mod history;
pub(crate) mod memberships;
mod owners;
mod people;
mod provisioning;
mod roles;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use aws_lc_rs::digest;
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::agent::{AgentIdentity, AgentIdentitySpec};
use crate::base_url::{HTTPS_PORT, is_dns_name, split_authority};
use crate::claims_mapping::ClaimsMappingPolicy;
use crate::codes::Codes;
use crate::control::{ControlError, ControlErrorCode, List, Object, Property, json_value};
use crate::directory_role::{RoleAssignment, RoleAssignmentSpec};
use crate::emulator::Limits;
use crate::entropy::{Entropy, Generator};
use crate::error::Aadsts;
use crate::fault::{AppliedFault, Fault, FaultSpec, Faults, Traits};
use crate::graph_permission::GraphPermissions;
use crate::group::{Group, GroupSpec, GroupView};
use crate::id::{ClientId, Guid, ObjectId, RoleId, TenantId};
use crate::keys::ActiveKey;
use crate::log::RequestLog;
use crate::model::{
    AppRoleAssignment, AppRoleAssignmentSpec, Application, ApplicationSpec, ApplicationView,
    MemberType, Secrets, ServicePrincipal, ServicePrincipalSpec, ServicePrincipalView,
};
use crate::permission::{
    MICROSOFT_GRAPH, Parties, PermissionGrant, PermissionGrantSpec, PermissionGrantView,
};
use crate::provisioning::Job;
use crate::refresh_tokens::RefreshTokens;
use crate::reply::Request;
use crate::session::SignIns;
use crate::time::UnixTime;
use crate::user::{User, UserSpec, UserView, apply_text};

use self::deletion::changed_properties;
use self::directory::ObjectType;
use self::history::History;
use self::owners::Owners;
use self::people::SentOwners;
pub(crate) use self::provisioning::{OnDemandSpec, RunRequest};

/// The index of domains is shared by all tenants, so one tenant can hold only
/// a part of it.
const MOST_DOMAINS: usize = 1000;

/// The names in the place of a tenant in a path that never name one.
pub(crate) const RESERVED_SEGMENTS: [&str; 3] = ["common", "organizations", "consumers"];

/// The first segments of the paths of Microsoft Graph, which no tenant can have
/// as its domain.
pub const GRAPH_VERSIONS: [&str; 3] = ["v1.0", "beta", "v2"];

const MOST_RETURNED_CLAIMS: usize = 100;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub(crate) struct TenantSpec {
    id: Option<Guid>,
    display_name: Property<String>,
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
    role_assignments: Vec<Object<RoleAssignmentSpec>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SeedSpec {
    pub(crate) tenants: Vec<Object<TenantSpec>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub(crate) struct TenantPatch {
    display_name: Property<String>,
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

/// The name of a tenant without a name and without a domain.
const DEFAULT_DISPLAY_NAME: &str = "fakedoor";

/// The default of [`Settings::obo_copy_sid`].
const COPIES_SID: bool = true;

/// The properties of a tenant that a change can replace.
pub(crate) struct Settings {
    /// The name that the configuration sets, if it does.
    display_name: Option<String>,
    pub(crate) domains: Vec<String>,
    pub(crate) v1_issuer: Option<String>,
    /// Whether On-Behalf-Of gives a token the `sid` of the assertion.
    pub(crate) obo_copy_sid: bool,
    /// Whether a token from On-Behalf-Of ends before the assertion.
    pub(crate) obo_cap_expiry: bool,
}

impl Settings {
    pub(crate) fn has_domain(&self, domain: &str) -> bool {
        self.domains
            .iter()
            .any(|known| known.eq_ignore_ascii_case(domain))
    }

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
                || GRAPH_VERSIONS.contains(&&*domain)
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
            display_name: None,
            domains: domains
                .into_iter()
                .map(|domain| domain.to_ascii_lowercase())
                .collect(),
            v1_issuer,
            obo_copy_sid: COPIES_SID,
            obo_cap_expiry: false,
        })
    }

    fn with_display_name(mut self, name: Property<String>) -> Self {
        apply_text(name, &mut self.display_name);
        self
    }

    fn display_name(&self) -> &str {
        let domain = self.domains.first().map(String::as_str);
        self.display_name
            .as_deref()
            .or(domain)
            .unwrap_or(DEFAULT_DISPLAY_NAME)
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
    /// A shared pointer lets a reader keep the users after it gives the lock
    /// back, and so do those of the groups.
    users: BTreeMap<ObjectId, Arc<User>>,
    /// The object ID of the user with each user principal name, in lowercase.
    /// It leaves deleted users out.
    user_names: BTreeMap<String, ObjectId>,
    deleted_users: BTreeMap<ObjectId, Arc<User>>,
    groups: BTreeMap<ObjectId, Arc<Group>>,
    deleted_groups: BTreeMap<ObjectId, Arc<Group>>,
    /// The users and groups in each group, also the deleted ones and those of
    /// deleted groups, which come back with their memberships.
    members_of: HashMap<ObjectId, BTreeSet<ObjectId>>,
    /// The groups of which each user or group is a direct member, also the
    /// deleted ones.
    groups_of: HashMap<ObjectId, BTreeSet<ObjectId>>,
    membership_count: usize,
    owners: Owners,
    applications: BTreeMap<ClientId, Application>,
    /// The deleted applications, whose identifiers stay taken.
    deleted_applications: BTreeMap<ClientId, Application>,
    /// The client ID of the application with each object ID, also of the
    /// deleted ones.
    application_ids: HashMap<ObjectId, ClientId>,
    graph: Application,
    pub(crate) graph_permissions: GraphPermissions,
    service_principals: BTreeMap<ClientId, ServicePrincipal>,
    /// The deleted service principals, of which an application can have
    /// several.
    deleted_principals: BTreeMap<ObjectId, ServicePrincipal>,
    assignments: BTreeMap<ObjectId, AppRoleAssignment>,
    /// The client ID of the application with each Application ID URI, also of
    /// the deleted ones.
    identifier_uris: HashMap<String, ClientId>,
    /// The client ID of the service principal with each object ID. It leaves
    /// deleted ones out.
    principal_ids: HashMap<ObjectId, ClientId>,
    /// The principal, resource, and role of each assignment.
    assigned: HashSet<(ObjectId, ObjectId, RoleId)>,
    permission_grants: BTreeMap<ObjectId, PermissionGrant>,
    /// The object ID of the grant between each set of parties.
    granted: HashMap<Parties, ObjectId>,
    agent_identities: BTreeMap<ClientId, AgentIdentity>,
    role_assignments: BTreeMap<ObjectId, RoleAssignment>,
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
        graph_permissions: GraphPermissions,
        real: UnixTime,
    ) -> Result<Self, ControlError> {
        let settings = Settings::new(spec.domains, spec.v1_issuer)?
            .with_display_name(spec.display_name)
            .with_obo(spec.obo_copy_sid, spec.obo_cap_expiry);
        let mut fresh = Generator::from_entropy(entropy);
        let history = History::new(fresh.guid());
        let mut generator = spec.seed.map_or(fresh, Generator::from_seed);
        let id = TenantId(spec.id.unwrap_or_else(|| generator.guid()));
        let graph = Application::graph(
            MICROSOFT_GRAPH,
            ObjectId(generator.guid()),
            &graph_permissions,
            real,
        );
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
            deleted_groups: BTreeMap::new(),
            members_of: HashMap::new(),
            groups_of: HashMap::new(),
            membership_count: 0,
            owners: Owners::default(),
            applications: BTreeMap::new(),
            deleted_applications: BTreeMap::new(),
            application_ids: HashMap::new(),
            graph,
            graph_permissions,
            service_principals: BTreeMap::new(),
            deleted_principals: BTreeMap::new(),
            assignments: BTreeMap::new(),
            identifier_uris,
            principal_ids: HashMap::new(),
            assigned: HashSet::new(),
            permission_grants: BTreeMap::new(),
            granted: HashMap::new(),
            agent_identities: BTreeMap::new(),
            role_assignments: BTreeMap::new(),
            object_ids: HashSet::new(),
            object_limit: limits.objects_per_tenant(),
            faults: Faults::new(limits.injected_delay()),
            returned_claims: VecDeque::new(),
            sign_ins: SignIns::new(limits.sign_ins_per_tenant()),
            codes: Codes::new(limits.sign_ins_per_tenant()),
            refresh_tokens: RefreshTokens::new(limits.sign_ins_per_tenant()),
            subject_secret,
            log: RequestLog::new(limits.log_entries_per_tenant()),
            history,
            jobs: BTreeMap::new(),
        };
        let names_graph = |Object(spec): &Object<ServicePrincipalSpec>| {
            spec.app_id.map(ClientId) == Some(MICROSOFT_GRAPH)
        };
        if !spec.service_principals.iter().any(names_graph) {
            let graph = ServicePrincipalSpec::for_app(MICROSOFT_GRAPH);
            tenant.create_service_principal(graph, real)?;
        }
        tenant.create_users(spec.users, real)?;
        let owners = tenant.create_groups(spec.groups, real)?;
        tenant.create_registrations(spec.applications, spec.service_principals, owners, real)?;
        for (index, Object(assignment)) in spec.app_role_assignments.iter().enumerate() {
            tenant
                .create_assignment(assignment, real)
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
        for (index, Object(assignment)) in spec.role_assignments.iter().enumerate() {
            tenant
                .create_role_assignment(assignment)
                .map_err(|error| error.within(&format!("roleAssignments[{index}]")))?;
        }
        Ok(tenant)
    }

    /// Creates the applications and the service principals of a new tenant, and
    /// then sets the owners of every object, who can come later in the lists.
    /// `owners` holds those of the groups.
    fn create_registrations(
        &mut self,
        applications: Vec<Object<ApplicationSpec>>,
        principals: Vec<Object<ServicePrincipalSpec>>,
        mut owners: Vec<SentOwners>,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        for (index, Object(mut application)) in applications.into_iter().enumerate() {
            let field = format!("applications[{index}]");
            let sent = application.take_owners();
            let id = self
                .create_application(application, now)
                .map_err(|error| error.within(&field))?;
            owners.push((field, (ObjectType::Application, id), sent));
        }
        for (index, Object(mut principal)) in principals.into_iter().enumerate() {
            let field = format!("servicePrincipals[{index}]");
            let sent = principal.take_owners();
            let id = self
                .create_service_principal(principal, now)
                .map_err(|error| error.within(&field))?;
            owners.push((field, (ObjectType::ServicePrincipal, id), sent));
        }
        for (field, object, sent) in owners {
            let owners = self
                .changed_owners(object.1, sent, 0)
                .map_err(|error| error.within(&field))?;
            self.set_owners(object, owners, now);
        }
        Ok(())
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
            display_name: self.settings.display_name.clone(),
            ..Settings::new(domains, v1_issuer)?
        };
        Ok(current
            .with_display_name(patch.display_name)
            .with_obo(patch.obo_copy_sid, patch.obo_cap_expiry))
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
            self.purge(&expired, self.now(real));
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
        if !principal.account_enabled {
            return Err(Aadsts::ClientDisabled);
        }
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
        self.registration(id).is_some()
            || self.deleted_applications.contains_key(&id)
            || self.agent_identities.contains_key(&id)
    }

    /// The API whose service principal the field `resourceId` names.
    fn resource_of_principal(&self, id: ObjectId) -> Result<&Application, ControlError> {
        self.principal_by_id(id)
            .ok()
            .and_then(|principal| self.registration(principal.app_id))
            .ok_or_else(|| no_principal("resourceId"))
    }

    fn reserve_object_id(&mut self, id: ObjectId) -> Result<(), ControlError> {
        self.check_room(1)?;
        self.refuse_taken_id(id)?;
        self.object_ids.insert(id);
        Ok(())
    }

    fn refuse_taken_id(&self, id: ObjectId) -> Result<(), ControlError> {
        if self.object_ids.contains(&id) {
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

    /// The API that [`Tenant::resource`] finds, or the error for one that is
    /// unknown or disabled.
    pub(crate) fn known_resource(
        &self,
        identifier: &str,
    ) -> Result<(&Application, &ServicePrincipal), Aadsts> {
        let found = self
            .resource(identifier)
            .ok_or_else(|| Aadsts::ResourceNotFound {
                name: identifier.to_owned(),
                tenant: self.id,
            })?;
        found.1.check_enabled(identifier)?;
        Ok(found)
    }

    /// The client ID that a name of a resource stands for. A GUID stands for
    /// itself, whether or not an application has it.
    fn resource_id(&self, identifier: &str) -> Option<ClientId> {
        match Guid::parse(identifier) {
            Some(guid) => Some(ClientId(guid)),
            None => self.identifier_uris.get(identifier).copied(),
        }
    }

    pub(crate) fn create_fault(
        &mut self,
        spec: FaultSpec,
        graph_paths: &HashSet<String>,
    ) -> Result<&Fault, ControlError> {
        self.faults.add(spec, &mut self.generator, graph_paths)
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

    pub(super) fn application_view<'a>(
        &self,
        application: &'a Application,
        secrets: &Secrets,
    ) -> ApplicationView<'a> {
        application.view(secrets, self.owners(application.id))
    }

    fn application_views(&self, secrets: &Secrets) -> Vec<ApplicationView<'_>> {
        self.applications
            .values()
            .map(|application| self.application_view(application, secrets))
            .collect()
    }

    pub(crate) fn applications(&self) -> List<ApplicationView<'_>> {
        List {
            value: self.application_views(&Secrets::Hidden),
        }
    }

    pub(crate) fn application(&self, app_id: ClientId) -> Result<&Application, ControlError> {
        self.applications
            .get(&app_id)
            .ok_or_else(|| ControlError::not_found("application"))
    }

    /// The application with the object ID `id`, unless it is deleted.
    pub(crate) fn application_by_id(&self, id: ObjectId) -> Result<&Application, ControlError> {
        self.application_ids
            .get(&id)
            .and_then(|app_id| self.applications.get(app_id))
            .ok_or_else(|| ControlError::not_found("application"))
    }

    pub(crate) fn create_application(
        &mut self,
        mut spec: ApplicationSpec,
        now: UnixTime,
    ) -> Result<ObjectId, ControlError> {
        let auto_approve_user = self.auto_approve_user(spec.take_auto_approve_user(), None)?;
        let owners = spec.take_owners();
        let app_id = self.client_id(spec.app_id);
        let id = self.object_id(spec.id);
        let mut application = Application::from_spec(app_id, id, spec, &mut self.generator, now)?;
        auto_approve_user.apply_to_option(&mut application.auto_approve_user);
        self.refuse_unknown_graph_access(&application)?;
        self.refuse_taken_client_id(app_id)?;
        self.refuse_taken_identifier_uris(&application)?;
        let owners = self.changed_owners(id, owners, 0)?;
        self.reserve_object_id(id)?;
        self.index_identifier_uris(&application);
        self.application_ids.insert(id, app_id);
        self.applications.insert(app_id, application);
        let object = (ObjectType::Application, id);
        self.history.record_creation(object, now);
        self.set_owners(object, owners, now);
        Ok(id)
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
        id: ObjectId,
        mut spec: ApplicationSpec,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        let current = self.application_by_id(id)?.clone();
        let sent = spec.take_auto_approve_user();
        let auto_approve_user = self.auto_approve_user(sent, current.auto_approve_user)?;
        let owners = spec.take_owners();
        let mut updated = current.updated(spec, &mut self.generator, now)?;
        auto_approve_user.apply_to_option(&mut updated.auto_approve_user);
        self.refuse_unknown_graph_access(&updated)?;
        let form = |application: &Application| {
            json_value(&application.view(&Secrets::New(Vec::new()), Vec::new()))
        };
        let changed = changed_properties(&form(&current), &form(&updated));
        self.refuse_taken_identifier_uris(&updated)?;
        self.refuse_loss_of_assigned_role(&updated)?;
        self.refuse_loss_of_granted_scope(&updated)?;
        let owners = self.changed_owners(id, owners, 0)?;
        if let Some(replaced) = self.applications.remove(&updated.app_id) {
            self.unindex_identifier_uris(&replaced);
        }
        self.index_identifier_uris(&updated);
        self.applications.insert(updated.app_id, updated);
        let object = (ObjectType::Application, id);
        self.history.record_update(object, &changed, now);
        self.set_owners(object, owners, now);
        Ok(())
    }

    fn refuse_unknown_graph_access(&self, application: &Application) -> Result<(), ControlError> {
        for (index, access) in application.required_resource_access.iter().enumerate() {
            access
                .check(&self.graph_permissions)
                .map_err(|error| error.within(&format!("requiredResourceAccess[{index}]")))?;
        }
        Ok(())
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
        let principals = self.principal_ids_of(updated.app_id);
        let lost = self
            .assignments
            .values()
            .filter(|assignment| principals.contains(&assignment.resource_id))
            .filter(|assignment| assignment.app_role_id != RoleId::DEFAULT)
            .any(|assignment| {
                self.member_type(assignment.principal_id)
                    .is_none_or(|member| !updated.has_role_for(member, assignment.app_role_id))
            });
        if lost {
            return Err(ControlError::conflict(
                "appRoles",
                "an app role that is still assigned would be lost, and a deleted object can hold the assignment",
            ));
        }
        Ok(())
    }

    /// The object IDs of the service principals of an application, also of the
    /// deleted ones, whose assignments and grants can come back.
    pub(super) fn principal_ids_of(&self, app_id: ClientId) -> BTreeSet<ObjectId> {
        self.principals_of(app_id)
            .map(|principal| principal.id)
            .collect()
    }

    /// Removes the application, deleted or not, with its service principals, the
    /// role assignments from and to them, and its agent identities.
    pub(crate) fn delete_application(
        &mut self,
        app_id: ClientId,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        let application = self
            .applications
            .get(&app_id)
            .or_else(|| self.deleted_applications.get(&app_id))
            .ok_or_else(|| ControlError::not_found("application"))?;
        self.purge(&BTreeSet::from([application.id]), now);
        Ok(())
    }

    pub(super) fn principal_view<'a>(
        &self,
        principal: &'a ServicePrincipal,
    ) -> ServicePrincipalView<'a> {
        principal.view(self.owners(principal.id))
    }

    pub(crate) fn service_principals(&self) -> List<ServicePrincipalView<'_>> {
        List {
            value: self
                .service_principals
                .values()
                .map(|principal| self.principal_view(principal))
                .collect(),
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

    /// The policy for the tokens that follow the settings of `app_id`.
    pub(crate) fn claims_mapping_policy(&self, app_id: ClientId) -> Option<&ClaimsMappingPolicy> {
        self.service_principals
            .get(&app_id)?
            .claims_mapping_policy
            .as_ref()
    }

    /// Fails if `application` has a policy that cannot apply to a token with
    /// the claim `aud` of `audience`.
    pub(crate) fn check_claims_mapping(
        &self,
        application: &Application,
        audience: &str,
    ) -> Result<(), Aadsts> {
        if self.claims_mapping_policy(application.app_id).is_none() {
            return Ok(());
        }
        if !application.accepts_mapped_claims {
            return Err(Aadsts::OwnSigningKeyMissing);
        }
        if Guid::parse(audience) == Some(application.app_id.0) || self.is_on_own_domain(audience) {
            Ok(())
        } else {
            Err(Aadsts::MappedClaimsForOtherAudience)
        }
    }

    /// Whether the host of `uri` is a domain of the tenant or a subdomain.
    fn is_on_own_domain(&self, uri: &str) -> bool {
        let Some((scheme, rest)) = uri.split_once("://") else {
            return false;
        };
        let has_scheme = scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte));
        let Some((host, _, _)) = split_authority(rest, HTTPS_PORT).filter(|_| has_scheme) else {
            return false;
        };
        self.settings.has_domain(&host)
            || host
                .match_indices('.')
                .filter_map(|(dot, _)| host.get(dot + 1..))
                .any(|parent| self.settings.has_domain(parent))
    }

    /// The service principal with the object ID `id`, unless it is deleted.
    pub(crate) fn principal_by_id(&self, id: ObjectId) -> Result<&ServicePrincipal, ControlError> {
        self.principal_ids
            .get(&id)
            .and_then(|app_id| self.service_principals.get(app_id))
            .ok_or_else(|| ControlError::not_found("service principal"))
    }

    pub(crate) fn create_service_principal(
        &mut self,
        mut spec: ServicePrincipalSpec,
        now: UnixTime,
    ) -> Result<ObjectId, ControlError> {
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
        let owners = spec.take_owners();
        let id = self.object_id(spec.id);
        let principal = ServicePrincipal::from_spec(app_id, id, spec, now)?;
        let owners = self.changed_owners(id, owners, 0)?;
        self.reserve_object_id(id)?;
        self.principal_ids.insert(id, app_id);
        self.service_principals.insert(app_id, principal);
        let object = (ObjectType::ServicePrincipal, id);
        self.history.record_creation(object, now);
        self.set_owners(object, owners, now);
        Ok(id)
    }

    pub(crate) fn update_service_principal(
        &mut self,
        id: ObjectId,
        mut spec: ServicePrincipalSpec,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        let owners = spec.take_owners();
        let current = self.principal_by_id(id)?;
        let updated = current.updated(spec)?;
        let changed = changed_properties(&current.view(Vec::new()), &updated.view(Vec::new()));
        let owners = self.changed_owners(id, owners, 0)?;
        self.service_principals.insert(updated.app_id, updated);
        let object = (ObjectType::ServicePrincipal, id);
        self.history.record_update(object, &changed, now);
        self.set_owners(object, owners, now);
        Ok(())
    }

    /// Removes the service principal with the role assignments from and to it,
    /// or the deleted ones if the application has no other.
    pub(crate) fn delete_service_principal(
        &mut self,
        app_id: ClientId,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        let ids = match self.service_principals.get(&app_id) {
            Some(principal) => BTreeSet::from([principal.id]),
            None => self.principal_ids_of(app_id),
        };
        if ids.is_empty() {
            return Err(ControlError::not_found("service principal"));
        }
        self.purge(&ids, now);
        Ok(())
    }

    /// Removes the role assignments and the permission grants of or to the
    /// objects `ids`, and their directory roles.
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
        self.role_assignments.retain(|own_id, assignment| {
            let keep = !ids.contains(&assignment.principal_id);
            if !keep {
                object_ids.remove(own_id);
            }
            keep
        });
    }

    /// The kind of app role that the principal `id` can have, if it exists. It
    /// can be deleted.
    fn member_type(&self, id: ObjectId) -> Option<MemberType> {
        match self.object_type(id).or_else(|| self.deleted_type(id))? {
            ObjectType::User | ObjectType::Group => Some(MemberType::User),
            ObjectType::ServicePrincipal => Some(MemberType::Application),
            ObjectType::Application => None,
        }
    }

    /// Whether both sides of an assignment exist and are not deleted.
    fn is_visible(&self, assignment: &AppRoleAssignment) -> bool {
        [assignment.principal_id, assignment.resource_id]
            .into_iter()
            .all(|id| self.object_type(id).is_some())
    }

    pub(crate) fn assignments(&self) -> List<&AppRoleAssignment> {
        List {
            value: self
                .assignments
                .values()
                .filter(|assignment| self.is_visible(assignment))
                .collect(),
        }
    }

    pub(crate) fn assignment(&self, id: ObjectId) -> Result<&AppRoleAssignment, ControlError> {
        self.assignments
            .get(&id)
            .filter(|assignment| self.is_visible(assignment))
            .ok_or_else(|| ControlError::not_found("app role assignment"))
    }

    pub(crate) fn create_assignment(
        &mut self,
        spec: &AppRoleAssignmentSpec,
        now: UnixTime,
    ) -> Result<&AppRoleAssignment, ControlError> {
        spec.check_time()?;
        let assignment = AppRoleAssignment {
            id: self.object_id(spec.id),
            principal_id: ObjectId(spec.principal_id),
            resource_id: ObjectId(spec.resource_id),
            app_role_id: RoleId(spec.app_role_id),
            created: now,
        };
        let member = self
            .member_type(assignment.principal_id)
            .filter(|_| self.object_type(assignment.principal_id).is_some())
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
        let key = self.assignment(id)?.key();
        self.assignments.remove(&id);
        self.assigned.remove(&key);
        self.object_ids.remove(&id);
        Ok(())
    }

    pub(crate) fn view(&self, base: &str) -> TenantView {
        TenantView {
            id: self.id,
            display_name: self.settings.display_name().to_owned(),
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
            groups: self.groups().value,
            applications: self.application_views(&Secrets::New(Vec::new())),
            service_principals: self.service_principals().value,
            app_role_assignments: self.assignments.values().collect(),
            permission_grants: self.permission_grants().value,
            agent_identities: self.agent_identities().value,
            role_assignments: self.role_assignments().value,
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
    display_name: String,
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
    groups: Vec<GroupView<'a>>,
    applications: Vec<ApplicationView<'a>>,
    service_principals: Vec<ServicePrincipalView<'a>>,
    app_role_assignments: Vec<&'a AppRoleAssignment>,
    #[serde(rename = "oauth2PermissionGrants")]
    permission_grants: Vec<PermissionGrantView>,
    agent_identities: Vec<&'a AgentIdentity>,
    role_assignments: Vec<&'a RoleAssignment>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{Tenant, TenantSpec};
    use crate::emulator::Limits;
    use crate::entropy::Entropy;
    use crate::graph_permission::GraphPermissions;
    use crate::time::UnixTime;

    #[test]
    fn only_the_oldest_claims_of_faults_are_forgotten_and_a_repetition_takes_no_place() {
        let entropy = Entropy::from([7; 32]);
        let mut tenant = Tenant::from_spec(
            TenantSpec::default(),
            &entropy,
            Limits::default(),
            GraphPermissions::default(),
            UnixTime::EPOCH,
        )
        .expect("an empty tenant is valid");
        for number in 0..=100 {
            tenant.remember_claims(json!(number));
        }
        for _ in 0..=100 {
            tenant.remember_claims(json!(100));
        }
        assert!(!tenant.has_returned(&json!(0)));
        for kept in [1, 100] {
            assert!(tenant.has_returned(&json!(kept)), "{kept}");
        }
    }
}
