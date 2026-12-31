//! The provisioning jobs of a tenant, and the part of the directory that each
//! run gets as a snapshot.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::Deserialize;

use super::Tenant;
use crate::control::{ControlBody, ControlError, ControlErrorCode};
use crate::group::Group;
use crate::id::{ClientId, Guid, ObjectId};
use crate::provisioning::{
    Attribute, DirectReport, Goal, GroupSupport, Item, Job, JobScope, JobSettings, JobSpec, Link,
    Management, Manager, MappedValue, Member, MemberKind, Membership, ObjectKey, OutOfScope, Plan,
    PlanKind, Probe, ProvisioningRun, Resource, RestartSpec,
};
use crate::user::User;

const MOST_MEMBERS_ON_DEMAND: usize = 5;

/// The body of an on-demand request.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub(crate) struct OnDemandSpec {
    user_id: Option<Guid>,
    group_id: Option<Guid>,
    member_ids: Option<Vec<Guid>>,
}

/// What the control API asks a job to do.
#[derive(Debug)]
pub(crate) enum RunRequest {
    TestConnection,
    Cycle,
    OnDemand(OnDemandSpec),
}

/// The principals that bring themselves and their direct members into scope.
enum Scope {
    All,
    Assigned(HashSet<ObjectId>),
}

/// The directory as one job sees it.
struct Snapshot<'a> {
    tenant: &'a Tenant,
    job: &'a Job,
    settings: &'a JobSettings,
    scope: Scope,
}

fn no_job() -> ControlError {
    ControlError::not_found("provisioning job")
}

impl Tenant {
    pub(crate) fn put_job(
        &mut self,
        app_id: ClientId,
        spec: JobSpec,
    ) -> Result<ControlBody, ControlError> {
        self.application(app_id)?;
        if self.is_resting(app_id) {
            return Err(ControlError::not_found("service principal"));
        }
        let current = self.jobs.get(&app_id);
        if let Some(job) = current {
            job.refuse_while_running()?;
        }
        let settings = JobSettings::from_spec(spec, current.map(|job| &**job.settings()))?;
        let job = match self.jobs.entry(app_id) {
            std::collections::btree_map::Entry::Occupied(entry) => {
                let job = entry.into_mut();
                job.replace_settings(settings);
                job
            }
            std::collections::btree_map::Entry::Vacant(entry) => entry.insert(Job::new(settings)),
        };
        Ok(job.view())
    }

    /// Whether the job of `app_id` waits for a restore, because the application
    /// or its only service principal is deleted. Without the service principal
    /// nobody is assigned, and a cycle would disable every user at the target.
    fn is_resting(&self, app_id: ClientId) -> bool {
        self.deleted_applications.contains_key(&app_id)
            || (!self.service_principals.contains_key(&app_id)
                && self.principals_of(app_id).next().is_some())
    }

    pub(crate) fn job(&self, app_id: ClientId) -> Result<&Job, ControlError> {
        self.jobs
            .get(&app_id)
            .filter(|_| !self.is_resting(app_id))
            .ok_or_else(no_job)
    }

    /// The job of `app_id`, unless a run is in progress.
    fn idle_job(&mut self, app_id: ClientId) -> Result<&mut Job, ControlError> {
        self.job(app_id)?;
        let job = self.jobs.get_mut(&app_id).ok_or_else(no_job)?;
        job.refuse_while_running()?;
        Ok(job)
    }

    pub(crate) fn delete_job(&mut self, app_id: ClientId) -> Result<(), ControlError> {
        self.idle_job(app_id)?;
        self.jobs.remove(&app_id);
        Ok(())
    }

    pub(crate) fn restart_job(
        &mut self,
        app_id: ClientId,
        spec: &RestartSpec,
    ) -> Result<ControlBody, ControlError> {
        let job = self.idle_job(app_id)?;
        job.restart(spec.links());
        Ok(job.view())
    }

    pub(crate) fn start_run(
        &mut self,
        app_id: ClientId,
        request: &RunRequest,
    ) -> Result<ProvisioningRun, ControlError> {
        self.idle_job(app_id)?;
        let snapshot = Snapshot::new(self, app_id)?;
        let plan = snapshot.plan(request)?;
        let mut probes = Vec::new();
        for resource in snapshot.probed(request) {
            probes.push(Probe {
                resource,
                value: self.generator.guid(),
            });
        }
        let tenant = self.id;
        let job = self.idle_job(app_id)?;
        Ok(ProvisioningRun::start(tenant, app_id, job, plan, probes))
    }

    /// The job that `run` belongs to, if nobody deleted it since the start.
    /// The job can wait for a restore.
    fn job_of(&mut self, run: &ProvisioningRun) -> Result<&mut Job, ControlError> {
        self.jobs
            .get_mut(&run.application())
            .filter(|job| run.belongs_to(job))
            .ok_or_else(no_job)
    }

    /// Stores the findings of `run`. If the job waits for a restore, the run ends
    /// with its report, and the error keeps its next request from being sent.
    pub(crate) fn store_findings(&mut self, run: &mut ProvisioningRun) -> Result<(), ControlError> {
        let is_resting = self.is_resting(run.application());
        let job = self.job_of(run)?;
        if is_resting {
            run.stop(job);
            return Err(no_job());
        }
        run.teach(job);
        Ok(())
    }

    pub(crate) fn finish_run(
        &mut self,
        run: ProvisioningRun,
        report: ControlBody,
    ) -> Result<(), ControlError> {
        let app_id = run.application();
        let job = self.job_of(&run)?;
        run.finish(job, report);
        self.job(app_id).map(drop)
    }
}

impl<'a> Snapshot<'a> {
    fn new(tenant: &'a Tenant, app_id: ClientId) -> Result<Self, ControlError> {
        let job = tenant.job(app_id)?;
        let settings = job.settings();
        let scope = match settings.scope {
            JobScope::All => Scope::All,
            JobScope::Assigned => {
                let resource = tenant
                    .service_principals
                    .get(&app_id)
                    .map(|principal| principal.id);
                Scope::Assigned(
                    tenant
                        .assignments
                        .values()
                        .filter(|assignment| Some(assignment.resource_id) == resource)
                        .map(|assignment| assignment.principal_id)
                        .collect(),
                )
            }
        };
        Ok(Self {
            tenant,
            job,
            settings,
            scope,
        })
    }

    fn has_user(&self, id: ObjectId) -> bool {
        match &self.scope {
            Scope::All => true,
            Scope::Assigned(principals) => self
                .tenant
                .with_direct_groups(id)
                .any(|holder| principals.contains(&holder)),
        }
    }

    fn has_group(&self, id: ObjectId) -> bool {
        match &self.scope {
            Scope::All => true,
            Scope::Assigned(principals) => principals.contains(&id),
        }
    }

    fn plan(&self, request: &RunRequest) -> Result<Plan, ControlError> {
        match request {
            RunRequest::TestConnection => Ok(Self::plan_test()),
            RunRequest::Cycle => Ok(self.plan_cycle()),
            RunRequest::OnDemand(spec) => self.plan_on_demand(spec),
        }
    }

    /// The kinds of resources that a run probes for before its work.
    fn probed(&self, request: &RunRequest) -> Vec<Resource> {
        let is_test = matches!(request, RunRequest::TestConnection);
        let groups = (is_test && self.has_groups()).then_some(Resource::Group);
        std::iter::once(Resource::User).chain(groups).collect()
    }

    fn has_groups(&self) -> bool {
        self.settings.groups == GroupSupport::Provisioned
    }

    const fn plan_test() -> Plan {
        Plan {
            kind: PlanKind::TestConnection,
            items: Vec::new(),
            memberships: Vec::new(),
            direct_reports: BTreeMap::new(),
        }
    }

    fn plan_cycle(&self) -> Plan {
        let mut items = self.users();
        let mut memberships = Vec::new();
        if self.has_groups() {
            let groups = self.groups();
            let listed = groups.iter().map(|item| item.id).collect();
            memberships = self.memberships(&listed);
            items.extend(groups);
        }
        Plan {
            kind: PlanKind::Cycle {
                sequence: self.tenant.history.sequence(),
            },
            items,
            memberships,
            direct_reports: self.direct_reports(|_| true),
        }
    }

    fn plan_on_demand(&self, spec: &OnDemandSpec) -> Result<Plan, ControlError> {
        let (item, membership) = match (spec.user_id, spec.group_id, &spec.member_ids) {
            (Some(user), None, None) => (self.user_on_demand(ObjectId(user))?, None),
            (None, Some(_), _) if !self.has_groups() => {
                return Err(ControlError::invalid(
                    "groupId",
                    "the job does not provision groups",
                ));
            }
            (None, Some(group), members) => {
                let group = self.tenant.groups.get(&ObjectId(group)).ok_or_else(|| {
                    ControlError::invalid("groupId", "no group has this object ID")
                })?;
                let members = members.as_deref().unwrap_or_default();
                let membership = self.membership_on_demand(group, members)?;
                (self.group_on_demand(group), membership)
            }
            _ => {
                return Err(ControlError::invalid(
                    "",
                    "expected either userId, or groupId with optional memberIds",
                ));
            }
        };
        Ok(Plan {
            kind: PlanKind::OnDemand,
            direct_reports: self.direct_reports(|manager| {
                manager == item.id || !self.is_managed((Resource::User, manager))
            }),
            items: vec![item],
            memberships: membership.into_iter().collect(),
        })
    }

    /// The users by their manager, for the managers who can lose their resource
    /// in the run.
    fn direct_reports(
        &self,
        can_lose: impl Fn(ObjectId) -> bool,
    ) -> BTreeMap<ObjectId, Vec<DirectReport>> {
        let mut reports: BTreeMap<_, Vec<_>> = BTreeMap::new();
        if !self.settings.mappings(Resource::User).has_reference() {
            return reports;
        }
        for user in self.tenant.users.values() {
            if let Some(manager) = user.manager
                && can_lose(manager)
            {
                reports.entry(manager).or_default().push(DirectReport {
                    user: user.id,
                    is_in_scope: self.has_user(user.id),
                });
            }
        }
        for users in reports.values_mut() {
            users.sort_by_cached_key(|report| self.created(report.user));
        }
        reports
    }

    fn is_managed(&self, object: ObjectKey) -> bool {
        self.job
            .links()
            .get(&object)
            .is_some_and(|link| link.management == Management::Managed)
    }

    /// Whether an object that stays in scope needs work in the next cycle.
    fn is_due(&self, object: ObjectKey) -> bool {
        !self.is_managed(object) || self.is_new(object)
    }

    fn is_new(&self, object: ObjectKey) -> bool {
        self.job.needs_retry(object)
            || self
                .job
                .watermark()
                .is_none_or(|watermark| self.tenant.history.stamp(object.1).changed > watermark)
    }

    fn created(&self, id: ObjectId) -> u64 {
        self.tenant.history.stamp(id).created
    }

    /// The goal for an object that exists and is out of scope.
    fn goal_out_of_scope(&self, resource: Resource) -> Goal {
        match (self.settings.out_of_scope, resource) {
            (OutOfScope::Skip, _) => Goal::Skip,
            (OutOfScope::Deprovision, Resource::User) => Goal::Release,
            (OutOfScope::Deprovision, Resource::Group) => Goal::Remove,
        }
    }

    /// The links to resources of one kind that a cycle still looks after, in the
    /// order in which their objects were created.
    fn held(&self, resource: Resource) -> Vec<(ObjectId, &'a Link)> {
        let mut links: Vec<_> = self
            .job
            .links()
            .iter()
            .filter(|((kind, _), link)| {
                *kind == resource && link.management != Management::Released
            })
            .map(|((_, id), link)| (*id, link))
            .collect();
        links.sort_by_key(|(_, link)| link.created);
        links
    }

    /// The users of a cycle. Those that give up a name or a resource come
    /// first, because a new user can need the same one.
    fn users(&self) -> Vec<Item> {
        let mut items = Vec::new();
        for (id, link) in self.held(Resource::User) {
            if let Some(user) = self.tenant.users.get(&id) {
                if !self.has_user(id) {
                    items.push(self.user_item(user, self.goal_out_of_scope(Resource::User)));
                }
            } else if let Some(user) = self.tenant.deleted_users.get(&id) {
                if self.is_new((Resource::User, id)) {
                    items.push(self.user_item(user, Goal::Retire));
                }
            } else {
                items.push(removal(Resource::User, id, link));
            }
        }
        let mut provisioned: Vec<_> = self
            .tenant
            .users
            .values()
            .filter(|user| self.has_user(user.id) && self.is_due((Resource::User, user.id)))
            .map(|user| self.user_item(user, Goal::Provision))
            .collect();
        provisioned.sort_by_key(|item| item.created);
        items.extend(provisioned);
        items
    }

    fn user_item(&self, user: &User, goal: Goal) -> Item {
        let mappings = self.settings.mappings(Resource::User);
        let values = match goal {
            Goal::Release => vec![MappedValue::inactive()],
            Goal::Retire => mappings.evaluate(false, |attribute| match attribute {
                Attribute::UserPrincipalName => Some(deleted_name(user)),
                other => user.attribute(other),
            }),
            Goal::Provision | Goal::Remove | Goal::Skip => {
                mappings.evaluate(user.is_enabled, |attribute| user.attribute(attribute))
            }
        };
        Item {
            resource: Resource::User,
            id: user.id,
            created: self.created(user.id),
            goal,
            values,
            manager: match user.manager {
                _ if !mappings.has_reference() => Manager::Unmapped,
                Some(manager) => Manager::User(manager),
                None => Manager::Nobody,
            },
        }
    }

    fn user_on_demand(&self, id: ObjectId) -> Result<Item, ControlError> {
        let refused = |state| {
            ControlError::new(
                ControlErrorCode::NotSupportedOnDemand,
                format!("userId: the user {state}, which only a cycle provisions"),
            )
        };
        if self.tenant.deleted_users.contains_key(&id) {
            return Err(refused("is deleted"));
        }
        let user = self
            .tenant
            .users
            .get(&id)
            .ok_or_else(|| ControlError::invalid("userId", "no user has this object ID"))?;
        if !self.job.has_covered(self.tenant.history.stamp(id).restored) {
            return Err(refused("was restored"));
        }
        Ok(self.user_item(
            user,
            self.goal_on_demand((Resource::User, id), self.has_user(id)),
        ))
    }

    fn goal_on_demand(&self, object: ObjectKey, is_in_scope: bool) -> Goal {
        if is_in_scope {
            Goal::Provision
        } else if self.is_managed(object) {
            self.goal_out_of_scope(object.0)
        } else {
            Goal::Skip
        }
    }

    /// The groups of a cycle, in the same order as the users.
    fn groups(&self) -> Vec<Item> {
        let mut items = Vec::new();
        for (id, link) in self.held(Resource::Group) {
            match self.tenant.groups.get(&id) {
                Some(_) if self.has_group(id) => {}
                Some(group) => {
                    let goal = self.goal_out_of_scope(Resource::Group);
                    items.push(self.group_item(group, goal));
                }
                None => items.push(removal(Resource::Group, id, link)),
            }
        }
        let mut provisioned: Vec<_> = self
            .tenant
            .groups
            .values()
            .filter(|group| self.has_group(group.id) && self.is_due((Resource::Group, group.id)))
            .map(|group| self.group_item(group, Goal::Provision))
            .collect();
        provisioned.sort_by_key(|item| item.created);
        items.extend(provisioned);
        items
    }

    fn group_item(&self, group: &Group, goal: Goal) -> Item {
        let mappings = self.settings.mappings(Resource::Group);
        Item {
            resource: Resource::Group,
            id: group.id,
            created: self.created(group.id),
            goal,
            values: mappings.evaluate(true, |attribute| group.attribute(attribute)),
            manager: Manager::Unmapped,
        }
    }

    fn group_on_demand(&self, group: &Group) -> Item {
        let is_in_scope = self.has_group(group.id);
        let goal = self.goal_on_demand((Resource::Group, group.id), is_in_scope);
        self.group_item(group, goal)
    }

    /// A member of a group, or `None` for a deleted group, which is gone at the
    /// target.
    fn member(&self, id: ObjectId) -> Option<Member> {
        let kind = if self.tenant.groups.contains_key(&id) {
            MemberKind::Group
        } else if self.tenant.users.contains_key(&id) {
            MemberKind::User
        } else if self.tenant.deleted_users.contains_key(&id) {
            MemberKind::DeletedUser
        } else {
            return None;
        };
        Some(Member { id, kind })
    }

    /// The members of every group in scope, in the order in which the groups
    /// were created.
    fn memberships(&self, listed: &BTreeSet<ObjectId>) -> Vec<Membership> {
        if !self.settings.mappings(Resource::Group).has_reference() {
            return Vec::new();
        }
        let mut groups: Vec<_> = self
            .tenant
            .groups
            .values()
            .filter(|group| self.has_group(group.id))
            .collect();
        groups.sort_by_cached_key(|group| self.created(group.id));
        groups
            .into_iter()
            .map(|group| {
                let mut members: Vec<_> = group
                    .members
                    .iter()
                    .filter_map(|id| self.member(*id))
                    .collect();
                members.sort_by_cached_key(|member| self.created(member.id));
                Membership {
                    group: group.id,
                    members,
                    is_complete: true,
                    is_listed: listed.contains(&group.id),
                }
            })
            .collect()
    }

    /// The members of `group` that an on-demand request names, if the job
    /// provisions the group and its members.
    fn membership_on_demand(
        &self,
        group: &Group,
        members: &[Guid],
    ) -> Result<Option<Membership>, ControlError> {
        if members.len() > MOST_MEMBERS_ON_DEMAND {
            return Err(ControlError::invalid(
                "memberIds",
                "expected at most 5 members",
            ));
        }
        for (index, member) in members.iter().enumerate() {
            let id = ObjectId(*member);
            if !group.members.contains(&id) || self.member(id).is_none() {
                return Err(ControlError::invalid(
                    format!("memberIds[{index}]"),
                    "the group has no member with this object ID",
                ));
            }
        }
        let sends_members =
            self.has_group(group.id) && self.settings.mappings(Resource::Group).has_reference();
        let mut members: Vec<_> = members.iter().copied().map(ObjectId).collect();
        members.sort_by_cached_key(|member| self.created(*member));
        members.dedup();
        Ok(sends_members.then(|| Membership {
            group: group.id,
            members: members
                .into_iter()
                .filter_map(|id| self.member(id))
                .collect(),
            is_complete: false,
            is_listed: true,
        }))
    }
}

/// The work for an object that the directory no longer has.
fn removal(resource: Resource, id: ObjectId, link: &Link) -> Item {
    Item {
        resource,
        id,
        created: link.created,
        goal: Goal::Remove,
        values: Vec::new(),
        manager: Manager::Unmapped,
    }
}

/// The user principal name after a soft delete: the object ID without hyphens,
/// then the old name.
fn deleted_name(user: &User) -> String {
    let id = user.id.0.to_string().replace('-', "");
    format!("{id}{}", user.principal_name)
}
