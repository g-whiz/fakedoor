//! One run of a job: a state machine that plans a request, waits for its
//! outcome, and decides what comes next.

mod references;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use self::references::{Batch, ManagerTask, MembersTask};
use super::body::{self, Change, ShownManager};
use super::exchange::{
    Found, PlannedRequest, TargetOutcome, Unusable, Verdict, read_list, read_resource, read_total,
};
use super::job::{Finding, Job, JobSettings, Link, Management, SentMember};
use super::json::Json;
use super::mapping::{Scalar, active};
use super::path::AttributePath;
use super::plan::{DirectReport, Goal, Item, Manager, Membership, Plan, PlanKind, Probe};
use super::report::{
    Action, Code, Evidence, Exchange, Failure, Purpose, Reaction, ReactionKind, ReferenceOutcome,
    Report, RunKind,
};
use super::target_id::TargetId;
use super::{ObjectKey, Resource};
use crate::control::ControlBody;
use crate::form::encode;
use crate::id::{ClientId, Guid, ObjectId, TenantId};
use crate::secret::Secret;

const USER_NAME: &str = "userName";
const NEXT_CYCLE: &str = "the next cycle tries it again";
const NOT_FOUND: Option<u16> = Some(404);
const ANOTHER_MATCHES: &str = "another resource matches too";
const LINKED_TO_ANOTHER: &str = "the resource is linked to another object of the directory";

/// What is known about the members of a group, by their target ID.
type Members = BTreeMap<TargetId, SentMember>;

#[derive(Debug)]
enum Task {
    Probe(Probe),
    Object(Item),
    Manager(ManagerTask),
    Members(Membership),
}

/// What the outstanding request belongs to.
#[derive(Debug)]
enum Stage {
    Probe(Resource),
    Lookup(Item),
    Read(Item, TargetId),
    CheckName(Item, Update),
    Create(Item),
    Update(Item, Update),
    Delete(Item),
    ReadForManager(ManagerTask),
    /// The manager that the request sets, or `None` if it clears the manager.
    UpdateManager(ManagerTask, Option<TargetId>),
    UpdateMembers(MembersTask, Batch),
}

impl Stage {
    const fn object(&self) -> Option<ObjectKey> {
        match self {
            Self::Probe(_) => None,
            Self::Lookup(item)
            | Self::Read(item, _)
            | Self::CheckName(item, _)
            | Self::Create(item)
            | Self::Update(item, _)
            | Self::Delete(item) => Some(item.key()),
            Self::ReadForManager(task) | Self::UpdateManager(task, _) => {
                Some((Resource::User, task.user))
            }
            Self::UpdateMembers(task, _) => Some((Resource::Group, task.group)),
        }
    }
}

/// The changes for a resource that exists.
#[derive(Debug)]
struct Update {
    target_id: TargetId,
    changes: Vec<Change>,
    manager: ShownManager,
    name: NewName,
}

/// What is known about the `userName` that an update sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NewName {
    Usable,
    /// Another resource has it, so the update leaves it out and the user counts
    /// as failed.
    Taken,
}

#[derive(Debug)]
struct Pending {
    stage: Stage,
    purpose: Purpose,
    path: String,
    body: Option<Json>,
    request: PlannedRequest,
}

/// The next thing to do in a [`ProvisioningRun`].
#[derive(Debug)]
#[non_exhaustive]
pub enum Step {
    /// Send this request, then call [`ProvisioningRun::consume`].
    Send(PlannedRequest),
    /// The run has ended. Pass it to
    /// [`Emulator::finish_provisioning`](crate::Emulator::finish_provisioning).
    Done,
}

/// The error for an outcome that belongs to no request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NoRequestOutstanding;

impl fmt::Display for NoRequestOutstanding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the run waits for no outcome")
    }
}

impl std::error::Error for NoRequestOutstanding {}

/// One run of a provisioning job, which plans requests and holds no lock.
///
/// [`Emulator`](crate::Emulator) starts it. The caller alternates between
/// [`next_step`](Self::next_step) and [`consume`](Self::consume) and sends the requests
/// itself. Dropping the run frees the job for another run.
pub struct ProvisioningRun {
    tenant: TenantId,
    application: ClientId,
    /// The job points to this value for as long as the run exists.
    ticket: Arc<()>,
    number: u64,
    settings: Arc<JobSettings>,
    kind: PlanKind,
    links: BTreeMap<ObjectKey, Link>,
    /// The object that each linked resource belongs to.
    owners: BTreeMap<(Resource, TargetId), ObjectId>,
    direct_reports: BTreeMap<ObjectId, Vec<DirectReport>>,
    /// The users whose manager this run still has to look at.
    awaiting_manager: BTreeSet<ObjectId>,
    findings: Vec<Finding>,
    tasks: VecDeque<Task>,
    managers: VecDeque<Task>,
    memberships: VecDeque<Task>,
    pending: Option<Pending>,
    report: Report,
}

impl fmt::Debug for ProvisioningRun {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProvisioningRun")
            .field("tenant", &self.tenant)
            .field("application", &self.application)
            .field("number", &self.number)
            .finish_non_exhaustive()
    }
}

const fn reaction(
    action: ReactionKind,
    code: Option<Code>,
    evidence: Evidence,
    reason: String,
) -> Reaction {
    Reaction {
        action,
        code,
        evidence,
        reason,
    }
}

fn continued(evidence: Evidence, reason: &str) -> Reaction {
    reaction(ReactionKind::Continued, None, evidence, reason.to_owned())
}

/// The evidence for the usual answers. Only users appear in recordings of real
/// traffic.
const fn usual(resource: Resource) -> Evidence {
    match resource {
        Resource::User => Evidence::Observed,
        Resource::Group => Evidence::Documented,
    }
}

const fn failure(code: Code, status: Option<u16>) -> Failure {
    Failure {
        code,
        status,
        retry_after: None,
    }
}

impl ProvisioningRun {
    pub(crate) fn start(
        tenant: TenantId,
        application: ClientId,
        job: &mut Job,
        plan: Plan,
        probes: Vec<Probe>,
    ) -> Self {
        let ticket = Arc::new(());
        let kind = match (plan.kind, job.watermark()) {
            (PlanKind::TestConnection, _) => RunKind::TestConnection,
            (PlanKind::Cycle { .. }, None) => RunKind::Initial,
            (PlanKind::Cycle { .. }, Some(_)) => RunKind::Incremental,
            (PlanKind::OnDemand, _) => RunKind::OnDemand,
        };
        let links = if kind == RunKind::TestConnection {
            BTreeMap::new()
        } else {
            job.links().clone()
        };
        let owners = links
            .iter()
            .map(|((resource, id), link)| ((*resource, link.target_id.clone()), *id))
            .collect();
        Self {
            tenant,
            application,
            number: job.begin(&ticket),
            ticket,
            settings: Arc::clone(job.settings()),
            kind: plan.kind,
            links,
            owners,
            direct_reports: plan.direct_reports,
            awaiting_manager: plan
                .items
                .iter()
                .filter(|item| item.resource == Resource::User)
                .map(|item| item.id)
                .collect(),
            findings: Vec::new(),
            tasks: probes
                .into_iter()
                .map(Task::Probe)
                .chain(plan.items.into_iter().map(Task::Object))
                .collect(),
            managers: VecDeque::new(),
            memberships: plan.memberships.into_iter().map(Task::Members).collect(),
            pending: None,
            report: Report::new(kind),
        }
    }

    pub(crate) const fn tenant(&self) -> TenantId {
        self.tenant
    }

    pub(crate) const fn application(&self) -> ClientId {
        self.application
    }

    pub(crate) fn belongs_to(&self, job: &Job) -> bool {
        job.is_running(&self.ticket)
    }

    /// Moves what the run has learned so far into its job.
    pub(crate) fn teach(&mut self, job: &mut Job) {
        for finding in self.findings.drain(..) {
            job.learn(finding);
        }
    }

    /// The report of what the run has done so far.
    pub(crate) fn report(&self) -> ControlBody {
        self.report
            .to_json(self.number, self.settings.target.dialect())
    }

    /// Ends the run in its job before its next request, because the application
    /// was deleted. The object of that request has failed.
    pub(crate) fn stop(&mut self, job: &mut Job) {
        let code = Code::ApplicationDeleted;
        if let Some(object) = self.pending.take().and_then(|next| next.stage.object()) {
            self.fail(object, failure(code, None));
        }
        self.teach(job);
        self.report.stop(code);
        let report = self.report();
        job.finish(self.number, None, report);
    }

    /// Ends the run in its job. A run that stopped early leaves the watermark
    /// as it was.
    pub(crate) fn finish(mut self, job: &mut Job, report: ControlBody) {
        self.teach(job);
        let watermark = match self.kind {
            PlanKind::Cycle { sequence } if !self.report.is_stopped() => Some(sequence),
            PlanKind::Cycle { .. } | PlanKind::TestConnection | PlanKind::OnDemand => None,
        };
        job.finish(self.number, watermark, report);
    }

    /// Returns the request to send, or the end of the run. It returns the same
    /// request again until [`consume`](Self::consume) gets the outcome.
    pub fn next_step(&mut self) -> Step {
        loop {
            if let Some(pending) = &self.pending {
                return Step::Send(pending.request.clone());
            }
            if self.report.is_stopped() {
                return Step::Done;
            }
            let queues = [&mut self.tasks, &mut self.managers, &mut self.memberships];
            let Some(task) = queues.into_iter().find_map(VecDeque::pop_front) else {
                return Step::Done;
            };
            match task {
                Task::Probe(probe) => self.probe(probe),
                Task::Object(item) => self.begin(item),
                Task::Manager(task) => self.begin_manager(task),
                Task::Members(membership) => self.begin_members(membership),
            }
        }
    }

    /// Takes the outcome of the request that [`next_step`](Self::next_step) returned, and
    /// decides what follows.
    ///
    /// # Errors
    ///
    /// Returns an error if no request is outstanding.
    pub fn consume(&mut self, outcome: TargetOutcome) -> Result<(), NoRequestOutstanding> {
        let Pending {
            stage,
            purpose,
            path,
            body,
            request,
        } = self.pending.take().ok_or(NoRequestOutstanding)?;
        let status = outcome.status();
        let object = stage.object();
        let mut retry_after = None;
        let reaction = match outcome.judge(purpose, &self.settings.secret) {
            Verdict::Success(answer) => self.accept(stage, &answer, status),
            Verdict::Failure(failure, reason) => {
                retry_after.clone_from(&failure.retry_after);
                match stage {
                    Stage::UpdateMembers(task, batch) => {
                        self.refuse_members(task, batch, failure, reason)
                    }
                    Stage::Read(item, _) if status == NOT_FOUND => self.miss(item),
                    Stage::Delete(item) if status == NOT_FOUND => {
                        self.vanish(item.key());
                        self.finish_object(&item, Action::Deleted, ShownManager::Nobody);
                        continued(
                            Evidence::Assumed,
                            "the resource was gone already, which counts as deleted",
                        )
                    }
                    Stage::ReadForManager(task) if status == NOT_FOUND => {
                        self.vanish((Resource::User, task.user));
                        self.refuse(object, failure, "the resource disappeared during the run")
                    }
                    Stage::Probe(_)
                    | Stage::Lookup(_)
                    | Stage::Read(..)
                    | Stage::CheckName(..)
                    | Stage::Create(_)
                    | Stage::Update(..)
                    | Stage::Delete(_)
                    | Stage::ReadForManager(_)
                    | Stage::UpdateManager(..) => self.refuse(object, failure, reason),
                }
            }
        };
        let exchange = Exchange {
            index: 0,
            purpose,
            method: request.method,
            path,
            request_body: body,
            status,
            retry_after,
            reaction,
        };
        let body_bytes = request.body().map_or(0, str::len);
        self.report.add(exchange, body_bytes, object);
        Ok(())
    }

    fn send(
        &mut self,
        stage: Stage,
        purpose: Purpose,
        method: &'static str,
        path: String,
        body: Option<Json>,
    ) {
        let request = PlannedRequest {
            method,
            origin: self.settings.target.origin().clone(),
            target: self.settings.target.with_path(&path),
            authorization: Secret::new(format!("Bearer {}", self.settings.secret.reveal())),
            body: body
                .as_ref()
                .map(|body| ControlBody::new(body).into_string()),
            timeout: Duration::from_millis(self.settings.request_timeout_ms),
        };
        self.pending = Some(Pending {
            stage,
            purpose,
            path,
            body,
            request,
        });
    }

    fn probe(&mut self, probe: Probe) {
        let settings = Arc::clone(&self.settings);
        let path = lookup_path(
            probe.resource,
            settings.match_path(probe.resource),
            &probe.value.to_string(),
        );
        let stage = Stage::Probe(probe.resource);
        self.send(stage, Purpose::Probe, "GET", path, None);
    }

    /// Starts the work on `item`. Its link counts as managed from now on if the
    /// object is in scope, because a PATCH without a clear result can have
    /// enabled the user.
    fn begin(&mut self, item: Item) {
        self.findings.push(Finding::Retry(item.key()));
        if item.goal == Goal::Provision {
            self.set_management(item.key(), Management::Managed);
        }
        let link = self.links.get(&item.key());
        self.report
            .set_target(item.key(), link.map(|link| link.target_id.clone()));
        match (item.goal, link) {
            (Goal::Provision, None) => {
                self.look_up(item);
            }
            (Goal::Skip, _) | (Goal::Retire | Goal::Release | Goal::Remove, None) => {
                self.finish_object(&item, Action::Skipped, ShownManager::Nobody);
            }
            (Goal::Remove, Some(link)) if item.resource == Resource::Group => {
                let path = resource_path(item.resource, &link.target_id);
                self.send(Stage::Delete(item), Purpose::Delete, "DELETE", path, None);
            }
            (Goal::Provision | Goal::Retire | Goal::Release | Goal::Remove, Some(link)) => {
                let path = read_path(item.resource, &link.target_id);
                let stage = Stage::Read(item, link.target_id.clone());
                self.send(stage, Purpose::Read, "GET", path, None);
            }
        }
    }

    /// Plans the lookup of `item`, or fails it if it has no value to look up.
    /// Returns whether a request follows.
    fn look_up(&mut self, item: Item) -> bool {
        let settings = Arc::clone(&self.settings);
        let matching = settings.match_path(item.resource);
        let value = item
            .values
            .iter()
            .find(|mapped| mapped.path == *matching)
            .and_then(|mapped| mapped.value.as_ref())
            .and_then(Scalar::as_text);
        let has_value = value.is_some();
        match value {
            Some(value) => {
                let path = lookup_path(item.resource, matching, value);
                self.send(Stage::Lookup(item), Purpose::Lookup, "GET", path, None);
            }
            None => self.fail(item.key(), failure(Code::NoMatchingValue, None)),
        }
        has_value
    }

    fn create(&mut self, item: Item) {
        let body = body::creation(item.resource, &item.values);
        let path = item.resource.endpoint().to_owned();
        self.send(
            Stage::Create(item),
            Purpose::Create,
            "POST",
            path,
            Some(body),
        );
    }

    /// Plans what makes a resource of the target equal to the directory.
    fn align(&mut self, item: Item, target_id: TargetId, resource: &Value) {
        let difference = body::compare(&item.values, resource);
        self.report
            .set_not_cleared(item.key(), difference.not_cleared);
        let update = Update {
            target_id,
            changes: difference.changes,
            manager: body::manager_of(resource),
            name: NewName::Usable,
        };
        if update.changes.is_empty() {
            self.finish_object(&item, Action::Unchanged, update.manager);
            return;
        }
        let user_name = AttributePath::simple(USER_NAME);
        let new_name = update
            .changes
            .iter()
            .find(|change| item.resource == Resource::User && change.path == user_name)
            .and_then(|change| change.value.as_text());
        if let Some(name) = new_name {
            let path = lookup_path(item.resource, &user_name, name);
            let stage = Stage::CheckName(item, update);
            self.send(stage, Purpose::Lookup, "GET", path, None);
        } else {
            self.update(item, update);
        }
    }

    fn update(&mut self, item: Item, update: Update) {
        let body = body::update(self.settings.target.dialect(), &update.changes);
        let path = resource_path(item.resource, &update.target_id);
        let stage = Stage::Update(item, update);
        self.send(stage, Purpose::Update, "PATCH", path, Some(body));
    }

    /// Ends the work on `item`, except for its manager. That follows if the
    /// directory has a manager, or if the target shows one that it lacks.
    fn finish_object(&mut self, item: &Item, action: Action, shown: ShownManager) {
        self.report.set_action(item.key(), action);
        let is_managerless = item.manager == Manager::Unmapped
            || (item.manager == Manager::Nobody && shown.is(None));
        let has_manager_task = item.goal == Goal::Provision && !is_managerless;
        if has_manager_task {
            self.managers.push_back(Task::Manager(ManagerTask {
                user: item.id,
                wanted: item.manager,
                shown,
            }));
        } else {
            if item.resource == Resource::User {
                self.awaiting_manager.remove(&item.id);
            }
            self.findings.push(Finding::Settled(item.key()));
        }
        match item.goal {
            Goal::Release | Goal::Skip => self.set_management(item.key(), Management::Released),
            Goal::Retire => self.set_management(item.key(), Management::Retired),
            Goal::Provision | Goal::Remove => {}
        }
    }

    fn set_management(&mut self, object: ObjectKey, management: Management) {
        if let Some(link) = self.links.get(&object)
            && link.management != management
        {
            let link = Link {
                management,
                ..link.clone()
            };
            self.link(object, link);
        }
    }

    fn link(&mut self, object: ObjectKey, link: Link) {
        let (resource, id) = object;
        self.report.set_target(object, Some(link.target_id.clone()));
        self.findings.push(Finding::Linked(object, link.clone()));
        self.owners.insert((resource, link.target_id.clone()), id);
        self.links.insert(object, link);
    }

    /// Makes a resource available for `item`. The link of an object that left
    /// the scope or was deleted gives way, and any other link of another object
    /// stays, which returns `None`.
    ///
    /// Returns the members that a group can have already. Nobody told the
    /// target about them for `item`, so they are unconfirmed.
    fn claim(&mut self, item: &Item, target_id: &TargetId) -> Option<Members> {
        let owner = self.owners.get(&(item.resource, target_id.clone()));
        let Some(owner) = owner.copied().filter(|owner| *owner != item.id) else {
            return Some(Members::new());
        };
        let owner = (item.resource, owner);
        let link = self.links.get(&owner)?;
        if link.management == Management::Managed {
            return None;
        }
        let mut members = link.members.clone();
        for member in members.values_mut() {
            member.is_confirmed = false;
        }
        self.lose(owner);
        Some(members)
    }

    fn link_new(&mut self, item: &Item, target_id: TargetId, members: Members) {
        self.link(
            item.key(),
            Link {
                target_id,
                management: Management::Managed,
                created: item.created,
                members,
            },
        );
    }

    fn unlink(&mut self, object: ObjectKey) {
        if let Some(link) = self.links.remove(&object) {
            self.owners.remove(&(object.0, link.target_id));
        }
        self.findings.push(Finding::Unlinked(object));
    }

    /// Forgets the resource of an object, which the target no longer has. A user
    /// is then no member of any group there.
    fn vanish(&mut self, object: ObjectKey) {
        if object.0 == Resource::User
            && let Some(link) = self.links.get(&object)
        {
            let target_id = link.target_id.clone();
            let first = (Resource::Group, ObjectId(Guid::from_u128(0)));
            let holders: Vec<_> = self
                .links
                .range(first..)
                .filter(|(_, group)| group.members.contains_key(&target_id))
                .map(|((_, group), _)| *group)
                .collect();
            for group in holders {
                self.set_member(group, target_id.clone(), None);
            }
        }
        self.lose(object);
    }

    /// Forgets the link of an object whose resource is gone or belongs to
    /// another object now. The users with this manager still have the old
    /// target ID there, so each of them is due, also after a time out of scope.
    fn lose(&mut self, object: ObjectKey) {
        self.unlink(object);
        let (Resource::User, id) = object else {
            return;
        };
        for DirectReport { user, is_in_scope } in
            self.direct_reports.get(&id).cloned().unwrap_or_default()
        {
            self.findings.push(Finding::Retry((Resource::User, user)));
            let is_cycle = self.kind != PlanKind::OnDemand;
            if is_in_scope && is_cycle && self.awaiting_manager.insert(user) {
                self.managers.push_back(Task::Manager(ManagerTask {
                    user,
                    wanted: Manager::User(id),
                    shown: ShownManager::Unread,
                }));
            }
        }
    }

    fn fail(&mut self, object: ObjectKey, failure: Failure) {
        self.report.fail(object, failure);
        self.findings.push(Finding::Retry(object));
    }

    /// Reacts to an answer that ends the work on `object`, or the run.
    fn refuse(&mut self, object: Option<ObjectKey>, failure: Failure, reason: &str) -> Reaction {
        self.refuse_until(object, failure, reason, NEXT_CYCLE)
    }

    /// Does the same as [`Self::refuse`], where `next` says when the object gets
    /// another try.
    fn refuse_until(
        &mut self,
        object: Option<ObjectKey>,
        failure: Failure,
        reason: &str,
        next: &str,
    ) -> Reaction {
        let code = failure.code;
        if let Some(object) = object {
            self.fail(object, failure);
            if code != Code::Unauthorized {
                return reaction(
                    ReactionKind::ObjectFailed,
                    Some(code),
                    Evidence::Assumed,
                    format!("{reason}, so the object failed and {next}"),
                );
            }
        }
        self.report.stop(code);
        reaction(
            ReactionKind::RunStopped,
            Some(code),
            Evidence::Assumed,
            format!("{reason}, so the run stopped"),
        )
    }

    fn accept(&mut self, stage: Stage, answer: &[u8], status: Option<u16>) -> Reaction {
        match stage {
            Stage::Probe(resource) => self.accept_probe(resource, answer, status),
            Stage::Lookup(item) => self.accept_lookup(item, answer, status),
            Stage::Read(item, target_id) => self.accept_read(item, target_id, answer, status),
            Stage::CheckName(item, update) => self.accept_name(item, update, answer, status),
            Stage::Create(item) => self.accept_creation(&item, answer, status),
            Stage::Update(item, update) => self.accept_update(&item, update),
            Stage::Delete(item) => {
                self.vanish(item.key());
                self.finish_object(&item, Action::Deleted, ShownManager::Nobody);
                continued(usual(item.resource), "the target deleted the resource")
            }
            Stage::ReadForManager(task) => match self.read(answer) {
                Ok((_, resource)) => {
                    let shown = body::manager_of(&resource);
                    self.update_manager(ManagerTask { shown, ..task });
                    continued(
                        Evidence::Observed,
                        "the user exists, so the manager is compared",
                    )
                }
                Err(why) => self.refuse_body(Some((Resource::User, task.user)), status, why),
            },
            Stage::UpdateManager(task, sent) => {
                let user = (Resource::User, task.user);
                self.report.mark_updated(user);
                let (manager, outcome) = match task.wanted {
                    Manager::User(id) if sent.is_none() => {
                        self.report
                            .add_reference(user, Some(id), ReferenceOutcome::Deferred);
                        return continued(
                            Evidence::Assumed,
                            "the target no longer shows another person as the manager",
                        );
                    }
                    Manager::User(id) => (Some(id), ReferenceOutcome::Added),
                    Manager::Nobody | Manager::Unmapped => (None, ReferenceOutcome::Removed),
                };
                self.report.add_reference(user, manager, outcome);
                self.findings.push(Finding::Settled(user));
                continued(Evidence::Observed, "the target accepted the manager")
            }
            Stage::UpdateMembers(task, batch) => {
                self.store_members(task.group, batch);
                self.report.mark_updated((Resource::Group, task.group));
                self.update_members(task);
                continued(Evidence::Documented, "the target accepted the members")
            }
        }
    }

    fn list(&self, answer: &[u8]) -> Result<Found, Unusable> {
        read_list(answer, &self.settings.secret)
    }

    fn read(&self, answer: &[u8]) -> Result<(TargetId, Value), Unusable> {
        read_resource(answer, &self.settings.secret)
    }

    fn accept_probe(&mut self, resource: Resource, answer: &[u8], status: Option<u16>) -> Reaction {
        match (read_total(answer), self.kind) {
            (Ok(0), _) => continued(
                usual(resource),
                "the target answered the lookup of a random value, so the credentials work",
            ),
            (Ok(_), PlanKind::TestConnection) => self.refuse(
                None,
                failure(Code::InvalidResponse, status),
                "the target found a resource for a random value",
            ),
            (Ok(_), PlanKind::Cycle { .. } | PlanKind::OnDemand) => continued(
                Evidence::Assumed,
                "the target found a resource for a random value, which only a test connection \
                 refuses",
            ),
            (Err(why), _) => self.refuse_body(None, status, why),
        }
    }

    fn accept_lookup(&mut self, item: Item, answer: &[u8], status: Option<u16>) -> Reaction {
        let object = Some(item.key());
        match self.list(answer) {
            Ok(Found::Nothing) => {
                let evidence = usual(item.resource);
                self.create(item);
                continued(evidence, "the lookup found nothing, so a POST follows")
            }
            Ok(Found::One {
                target_id,
                resource,
            }) => {
                let Some(members) = self.claim(&item, &target_id) else {
                    return self.refuse_match(object, status, LINKED_TO_ANOTHER);
                };
                self.link_new(&item, target_id.clone(), members);
                self.align(item, target_id, &resource);
                continued(
                    Evidence::Documented,
                    "the lookup found one resource, which is linked and compared",
                )
            }
            Ok(Found::Several) => self.refuse_match(object, status, ANOTHER_MATCHES),
            Err(why) => self.refuse_body(object, status, why),
        }
    }

    fn accept_read(
        &mut self,
        item: Item,
        target_id: TargetId,
        answer: &[u8],
        status: Option<u16>,
    ) -> Reaction {
        let object = Some(item.key());
        let (_, resource) = match self.read(answer) {
            Ok(read) => read,
            Err(why) => return self.refuse_body(object, status, why),
        };
        let evidence = usual(item.resource);
        if item.goal == Goal::Remove {
            let path = resource_path(item.resource, &target_id);
            self.send(Stage::Delete(item), Purpose::Delete, "DELETE", path, None);
            return continued(evidence, "the resource exists, so a DELETE follows");
        }
        self.align(item, target_id, &resource);
        continued(
            evidence,
            "the resource exists and is compared with the directory",
        )
    }

    fn accept_name(
        &mut self,
        item: Item,
        update: Update,
        answer: &[u8],
        status: Option<u16>,
    ) -> Reaction {
        let object = Some(item.key());
        match self.list(answer) {
            Ok(Found::Nothing) => {
                self.update(item, update);
                continued(
                    Evidence::Observed,
                    "no resource has the new userName, so a PATCH follows",
                )
            }
            Ok(Found::One { target_id, .. }) if target_id == update.target_id => {
                self.update(item, update);
                continued(
                    Evidence::Assumed,
                    "only the resource itself has the new userName, so a PATCH follows",
                )
            }
            Ok(Found::One { .. } | Found::Several) => {
                self.update_under_old_name(item, update, status)
            }
            Err(why) => self.refuse_body(object, status, why),
        }
    }

    /// Fails a user whose new name is taken, but still sends the other changes,
    /// so that nobody can sign in with a resource that should be disabled.
    fn update_under_old_name(
        &mut self,
        item: Item,
        mut update: Update,
        status: Option<u16>,
    ) -> Reaction {
        let object = item.key();
        let user_name = AttributePath::simple(USER_NAME);
        update.changes.retain(|change| change.path != user_name);
        update.name = NewName::Taken;
        let reaction = self.refuse_until(
            Some(object),
            failure(Code::AmbiguousMatch, status),
            "another resource has the new userName, which is not sent",
            match item.goal {
                Goal::Retire => "only an initial cycle tries it again",
                Goal::Provision | Goal::Release | Goal::Remove | Goal::Skip => NEXT_CYCLE,
            },
        );
        if update.changes.is_empty() {
            self.finish_under_old_name(&item);
        } else {
            self.update(item, update);
        }
        reaction
    }

    /// Ends the work on a user who keeps the old name. A deleted one is disabled
    /// then, which is all that matters, so no later cycle has to try again.
    fn finish_under_old_name(&mut self, item: &Item) {
        if item.goal == Goal::Retire {
            self.set_management(item.key(), Management::Retired);
            self.findings.push(Finding::Settled(item.key()));
        }
    }

    fn accept_creation(&mut self, item: &Item, answer: &[u8], status: Option<u16>) -> Reaction {
        let object = Some(item.key());
        let target_id = match self.read(answer) {
            Ok((target_id, _)) => target_id,
            Err(why) => {
                return self.refuse(object, failure(Code::MissingId, status), why.reason());
            }
        };
        let Some(members) = self.claim(item, &target_id) else {
            return self.refuse_match(object, status, LINKED_TO_ANOTHER);
        };
        self.link_new(item, target_id, members);
        self.finish_object(item, Action::Created, ShownManager::Nobody);
        continued(
            usual(item.resource),
            "the target created the resource, which is linked",
        )
    }

    fn accept_update(&mut self, item: &Item, update: Update) -> Reaction {
        if update.name == NewName::Taken {
            self.finish_under_old_name(item);
            return continued(
                Evidence::Assumed,
                "the target accepted the changes other than the userName",
            );
        }
        let disables = update
            .changes
            .iter()
            .any(|change| change.path == active() && change.value == Scalar::Flag(false));
        let action = if disables {
            Action::Disabled
        } else {
            Action::Updated
        };
        self.finish_object(item, action, update.manager);
        continued(usual(item.resource), "the target accepted the change")
    }

    fn refuse_body(
        &mut self,
        object: Option<ObjectKey>,
        status: Option<u16>,
        why: Unusable,
    ) -> Reaction {
        self.refuse(object, failure(Code::InvalidResponse, status), why.reason())
    }

    fn refuse_match(
        &mut self,
        object: Option<ObjectKey>,
        status: Option<u16>,
        reason: &str,
    ) -> Reaction {
        self.refuse(object, failure(Code::AmbiguousMatch, status), reason)
    }

    /// Reacts to a 404 for the resource that is linked to `item`.
    fn miss(&mut self, item: Item) -> Reaction {
        let relinked = |evidence, reason: &str| {
            reaction(ReactionKind::Relinked, None, evidence, reason.to_owned())
        };
        self.vanish(item.key());
        self.report.set_target(item.key(), None);
        if item.goal != Goal::Provision {
            self.finish_object(&item, Action::Skipped, ShownManager::Nobody);
            return relinked(
                Evidence::Assumed,
                "the linked resource is gone already, so nothing is left to do",
            );
        }
        let evidence = match item.resource {
            Resource::User => Evidence::Observed,
            Resource::Group => Evidence::Assumed,
        };
        if !self.look_up(item) {
            return reaction(
                ReactionKind::ObjectFailed,
                Some(Code::NoMatchingValue),
                Evidence::Assumed,
                "the linked resource is gone, and the object has no value to look it up by"
                    .to_owned(),
            );
        }
        relinked(
            evidence,
            "the linked resource is gone, so the object is looked up again",
        )
    }
}

fn lookup_path(resource: Resource, attribute: &AttributePath, value: &str) -> String {
    let filter = encode(&format!("{attribute} eq {}", Value::from(value)));
    let endpoint = resource.endpoint();
    match resource {
        Resource::User => format!("{endpoint}?filter={filter}"),
        Resource::Group => format!("{endpoint}?excludedAttributes=members&filter={filter}"),
    }
}

fn resource_path(resource: Resource, target_id: &TargetId) -> String {
    format!("{}/{}", resource.endpoint(), target_id.segment())
}

fn read_path(resource: Resource, target_id: &TargetId) -> String {
    let path = resource_path(resource, target_id);
    match resource {
        Resource::User => path,
        Resource::Group => format!("{path}?excludedAttributes=members"),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{lookup_path, resource_path};
    use crate::form::Form;
    use crate::provisioning::Resource;
    use crate::provisioning::path::AttributePath;
    use crate::provisioning::target_id::TargetId;

    proptest! {
        #[test]
        fn filter_decodes_to_the_same_value(value in "[ -~\u{e9}\u{1f6aa}]{1,30}") {
            let path = lookup_path(Resource::User, &AttributePath::simple("userName"), &value);
            let query = path.strip_prefix("/Users?").expect("the path has a query");
            prop_assert!(query.bytes().all(|byte| byte.is_ascii_alphanumeric()
                || b"-._~%=".contains(&byte)));
            let form = Form::parse(query.as_bytes());
            let filter = form.get("filter").expect("the filter is present");
            let text = filter.strip_prefix("userName eq ").expect("the operator is eq");
            prop_assert_eq!(serde_json::from_str::<String>(text)?, value);
        }
    }

    #[test]
    fn target_id_stays_one_segment() {
        let id = |text| TargetId::new(text).expect("the ID is short");
        assert_eq!(
            resource_path(Resource::User, &id("a/b c")),
            "/Users/a%2Fb%20c"
        );
    }
}
