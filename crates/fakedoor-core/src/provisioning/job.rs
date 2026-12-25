//! The provisioning job of one application: its settings, and what it
//! remembers between runs.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Weak};

use serde::{Deserialize, Serialize};

use super::mapping::{MappingSpec, Mappings};
use super::path::AttributePath;
use super::target::TargetUrl;
use super::target_id::TargetId;
use super::{ObjectKey, Resource};
use crate::control::{ControlBody, ControlError, ControlErrorCode, Object};
use crate::id::ObjectId;
use crate::secret::Secret;

const MOST_REPORTS: usize = 20;
/// The size of all stored reports together. The last report is always kept.
const MOST_REPORT_BYTES: usize = 32 * 1024 * 1024;
const MEMBERS_PER_PATCH: std::ops::RangeInclusive<usize> = 1..=100;
const REQUEST_TIMEOUT_MS: std::ops::RangeInclusive<u64> = 100..=120_000;

/// Which users and groups a job provisions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum JobScope {
    /// Those with an app role assignment, and the direct members of an assigned
    /// group.
    #[default]
    Assigned,
    All,
}

/// Whether the target is told that an object left the scope of the job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutOfScope {
    Deprovision,
    Skip,
}

/// Whether a job provisions groups besides users.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GroupSupport {
    Provisioned,
    Off,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct JobSpec {
    tenant_url: String,
    secret_token: Option<Secret>,
    #[serde(default)]
    scope: JobScope,
    matching: Option<Object<MatchingSpec>>,
    provision_groups: Option<bool>,
    mappings: Option<Object<MappingsSpec>>,
    #[serde(default)]
    skip_out_of_scope_deletions: bool,
    members_per_patch: Option<usize>,
    request_timeout_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct MatchingSpec {
    users: Option<String>,
    groups: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct MappingsSpec {
    users: Option<Vec<Object<MappingSpec>>>,
    groups: Option<Vec<Object<MappingSpec>>>,
}

/// The settings of a job after every check.
#[derive(Clone, Debug)]
pub(crate) struct JobSettings {
    pub(super) target: TargetUrl,
    pub(super) secret: Secret,
    pub(crate) scope: JobScope,
    pub(crate) groups: GroupSupport,
    pub(crate) out_of_scope: OutOfScope,
    pub(super) members_per_patch: usize,
    pub(super) request_timeout_ms: u64,
    user_match: AttributePath,
    group_match: AttributePath,
    user_mappings: Mappings,
    group_mappings: Mappings,
}

impl JobSettings {
    /// Checks `spec`, whose secret can be missing only if `current` has one for
    /// the same address.
    pub(crate) fn from_spec(spec: JobSpec, current: Option<&Self>) -> Result<Self, ControlError> {
        let target = TargetUrl::parse(spec.tenant_url)?;
        let secret = match (spec.secret_token, current) {
            (Some(secret), _) => secret,
            (None, Some(current)) if current.target == target => current.secret.clone(),
            (None, Some(_)) => {
                return Err(ControlError::invalid(
                    "secretToken",
                    "a change of tenantUrl needs the token again",
                ));
            }
            (None, None) => {
                return Err(ControlError::invalid(
                    "secretToken",
                    "missing, because a token that Entra ID issues and client credentials are not \
                     emulated for provisioning",
                ));
            }
        };
        let text = secret.reveal();
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(ControlError::invalid(
                "secretToken",
                "expected visible ASCII characters without a space",
            ));
        }
        if text.bytes().all(|byte| matches!(byte, b'"' | b'\\')) {
            return Err(ControlError::invalid(
                "secretToken",
                "expected a character other than a quotation mark and a backslash",
            ));
        }
        let Object(mappings) = spec.mappings.unwrap_or(Object(MappingsSpec::default()));
        let mappings_of = |specs: Option<Vec<_>>, resource, field| match specs {
            Some(specs) => Mappings::from_specs(specs, resource)
                .map_err(|error| error.within(field).within("mappings")),
            None => Ok(Mappings::defaults(resource)),
        };
        let user_mappings = mappings_of(mappings.users, Resource::User, "users")?;
        let group_mappings = mappings_of(mappings.groups, Resource::Group, "groups")?;
        let Object(matching) = spec.matching.unwrap_or(Object(MatchingSpec::default()));
        let match_of = |path: Option<String>, default: &str, mappings: &Mappings, field: &str| {
            AttributePath::parse(path.as_deref().unwrap_or(default))
                .filter(|path| mappings.maps_text_to(path))
                .ok_or_else(|| {
                    ControlError::invalid(field, "expected the path of a mapping with a text")
                        .within("matching")
                })
        };
        let user_match = match_of(matching.users, "userName", &user_mappings, "users")?;
        let group_match = match_of(matching.groups, "displayName", &group_mappings, "groups")?;
        let members_per_patch = spec.members_per_patch.unwrap_or(1);
        if !MEMBERS_PER_PATCH.contains(&members_per_patch) {
            return Err(ControlError::invalid(
                "membersPerPatch",
                "expected a number from 1 to 100",
            ));
        }
        let request_timeout_ms = spec.request_timeout_ms.unwrap_or(30_000);
        if !REQUEST_TIMEOUT_MS.contains(&request_timeout_ms) {
            return Err(ControlError::invalid(
                "requestTimeoutMs",
                "expected a number from 100 to 120000",
            ));
        }
        Ok(Self {
            target,
            secret,
            scope: spec.scope,
            groups: if spec.provision_groups.unwrap_or(true) {
                GroupSupport::Provisioned
            } else {
                GroupSupport::Off
            },
            out_of_scope: if spec.skip_out_of_scope_deletions {
                OutOfScope::Skip
            } else {
                OutOfScope::Deprovision
            },
            members_per_patch,
            request_timeout_ms,
            user_match,
            group_match,
            user_mappings,
            group_mappings,
        })
    }

    pub(crate) const fn mappings(&self, resource: Resource) -> &Mappings {
        match resource {
            Resource::User => &self.user_mappings,
            Resource::Group => &self.group_mappings,
        }
    }

    /// The attribute by which resources of the target are looked up.
    pub(super) const fn match_path(&self, resource: Resource) -> &AttributePath {
        match resource {
            Resource::User => &self.user_match,
            Resource::Group => &self.group_match,
        }
    }

    /// Whether the objects have to be provisioned from the start again after a
    /// change from `self` to `new`.
    fn needs_initial_cycle(&self, new: &Self) -> bool {
        let has_new_groups =
            self.groups == GroupSupport::Off && new.groups == GroupSupport::Provisioned;
        has_new_groups
            || self.scope != new.scope
            || self.user_mappings != new.user_mappings
            || self.group_mappings != new.group_mappings
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JobView<'a> {
    tenant_url: &'a str,
    secret_token_set: bool,
    scope: JobScope,
    matching: ByResource<String>,
    provision_groups: bool,
    mappings: ByResource<&'a Mappings>,
    skip_out_of_scope_deletions: bool,
    members_per_patch: usize,
    request_timeout_ms: u64,
}

#[derive(Serialize)]
struct ByResource<T> {
    users: T,
    groups: T,
}

/// How an object holds the resource that it is linked to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Management {
    /// No other object can take the resource.
    Managed,
    /// The object left the scope, and the target was told once.
    Released,
    /// The user is deleted softly, and the resource is disabled. The permanent
    /// deletion still deletes it.
    Retired,
}

/// What is known about a member of a group at the target.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SentMember {
    pub(crate) id: ObjectId,
    /// Whether the target answered that it has the member. Otherwise a request
    /// to add or to remove the member had no clear result.
    pub(crate) is_confirmed: bool,
}

/// The pair of a directory object and its resource at the target.
#[derive(Clone, Debug)]
pub(crate) struct Link {
    pub(crate) target_id: TargetId,
    pub(crate) management: Management,
    /// The place of the object in the order of creation.
    pub(crate) created: u64,
    /// The members that a group can have at the target. A resource that is gone
    /// is no longer among them.
    pub(crate) members: BTreeMap<TargetId, SentMember>,
}

impl Link {
    pub(super) fn set_member(&mut self, member: TargetId, sent: Option<SentMember>) {
        match sent {
            Some(sent) => {
                self.members.insert(member, sent);
            }
            None => {
                self.members.remove(&member);
            }
        }
    }
}

/// Something that a run learned and that outlives it.
#[derive(Debug)]
pub(super) enum Finding {
    Linked(ObjectKey, Link),
    Unlinked(ObjectKey),
    /// What was sent about this member of a group, if the target can have it.
    Member(ObjectId, TargetId, Option<SentMember>),
    /// Work on the object has started, so the next cycle has to process it
    /// unless [`Finding::Settled`] follows.
    Retry(ObjectKey),
    /// Every step for the object has ended, the manager included.
    Settled(ObjectKey),
}

/// A provisioning job with its state.
pub(crate) struct Job {
    settings: Arc<JobSettings>,
    links: BTreeMap<ObjectKey, Link>,
    retry: BTreeSet<ObjectKey>,
    /// The number of the last directory change that a cycle has covered.
    watermark: Option<u64>,
    /// The same number, which a restart does not clear.
    covered: u64,
    reports: VecDeque<(u64, ControlBody)>,
    last_run: u64,
    /// Points to a value that the current run owns, so that dropping the run
    /// frees the job.
    current: Weak<()>,
}

impl Job {
    pub(crate) fn new(settings: JobSettings) -> Self {
        Self {
            settings: Arc::new(settings),
            links: BTreeMap::new(),
            retry: BTreeSet::new(),
            watermark: None,
            covered: 0,
            reports: VecDeque::new(),
            last_run: 0,
            current: Weak::new(),
        }
    }

    pub(crate) const fn settings(&self) -> &Arc<JobSettings> {
        &self.settings
    }

    pub(crate) const fn links(&self) -> &BTreeMap<ObjectKey, Link> {
        &self.links
    }

    pub(crate) const fn watermark(&self) -> Option<u64> {
        self.watermark
    }

    /// Whether a cycle has covered the directory change with this number.
    pub(crate) const fn has_covered(&self, change: u64) -> bool {
        change <= self.covered
    }

    pub(crate) fn needs_retry(&self, key: ObjectKey) -> bool {
        self.retry.contains(&key)
    }

    pub(crate) fn refuse_while_running(&self) -> Result<(), ControlError> {
        if self.current.strong_count() > 0 {
            return Err(ControlError::new(
                ControlErrorCode::RunInProgress,
                "a run of the provisioning job is in progress",
            ));
        }
        Ok(())
    }

    pub(crate) fn replace_settings(&mut self, settings: JobSettings) {
        if !self.settings.target.has_same_address(&settings.target) {
            self.restart(Links::Reset);
        } else if self.settings.needs_initial_cycle(&settings) {
            self.restart(Links::Keep);
        }
        if self.settings.secret.reveal() != settings.secret.reveal() {
            self.forget_ids_that_reveal(&settings.secret);
            self.reports.clear();
        }
        self.settings = Arc::new(settings);
    }

    /// Removes the target IDs that a new token makes unusable, as they are when
    /// a response has them. The next cycle then processes every object, because
    /// anyone can refer to one whose link is gone.
    fn forget_ids_that_reveal(&mut self, token: &Secret) {
        let count = self.links.len();
        self.links.retain(|_, link| !link.target_id.reveals(token));
        if self.links.len() < count {
            self.restart(Links::Keep);
        }
        for link in self.links.values_mut() {
            link.members.retain(|member, _| !member.reveals(token));
        }
    }

    pub(crate) fn restart(&mut self, links: Links) {
        self.watermark = None;
        if links == Links::Reset {
            self.links.clear();
            self.retry.clear();
        }
    }

    /// Reserves the job for a new run and returns the number of the run.
    pub(super) fn begin(&mut self, ticket: &Arc<()>) -> u64 {
        self.current = Arc::downgrade(ticket);
        self.last_run = self.last_run.saturating_add(1);
        self.last_run
    }

    /// Whether the run with `ticket` belongs to this job, and not to one that
    /// was deleted meanwhile.
    pub(super) fn is_running(&self, ticket: &Arc<()>) -> bool {
        self.current.as_ptr() == Arc::as_ptr(ticket)
    }

    pub(super) fn learn(&mut self, finding: Finding) {
        match finding {
            Finding::Linked(id, link) => {
                self.links.insert(id, link);
            }
            Finding::Unlinked(id) => {
                self.links.remove(&id);
            }
            Finding::Member(group, member, sent) => {
                if let Some(link) = self.links.get_mut(&(Resource::Group, group)) {
                    link.set_member(member, sent);
                }
            }
            Finding::Retry(id) => {
                self.retry.insert(id);
            }
            Finding::Settled(id) => {
                self.retry.remove(&id);
            }
        }
    }

    pub(super) fn finish(&mut self, run: u64, watermark: Option<u64>, report: ControlBody) {
        self.current = Weak::new();
        if let Some(change) = watermark {
            self.watermark = watermark;
            self.covered = change;
        }
        self.reports.push_back((run, report));
        while self.reports.len() > 1
            && (self.reports.len() > MOST_REPORTS || self.report_bytes() > MOST_REPORT_BYTES)
        {
            self.reports.pop_front();
        }
    }

    fn report_bytes(&self) -> usize {
        self.reports
            .iter()
            .map(|(_, report)| report.byte_count())
            .sum()
    }

    pub(crate) fn report(&self, run: &str) -> Result<ControlBody, ControlError> {
        self.reports
            .iter()
            .find(|(number, _)| number.to_string() == run)
            .map(|(_, report)| report.clone())
            .ok_or_else(|| ControlError::not_found("run report"))
    }

    pub(crate) fn view(&self) -> ControlBody {
        let settings = &self.settings;
        ControlBody::new(&JobView {
            tenant_url: settings.target.as_configured(),
            secret_token_set: true,
            scope: settings.scope,
            matching: ByResource {
                users: settings.user_match.to_string(),
                groups: settings.group_match.to_string(),
            },
            provision_groups: settings.groups == GroupSupport::Provisioned,
            mappings: ByResource {
                users: &settings.user_mappings,
                groups: &settings.group_mappings,
            },
            skip_out_of_scope_deletions: settings.out_of_scope == OutOfScope::Skip,
            members_per_patch: settings.members_per_patch,
            request_timeout_ms: settings.request_timeout_ms,
        })
    }
}

/// What a restart does with the links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Links {
    Keep,
    Reset,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub(crate) struct RestartSpec {
    reset_links: bool,
}

impl RestartSpec {
    pub(crate) const fn links(&self) -> Links {
        if self.reset_links {
            Links::Reset
        } else {
            Links::Keep
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Job, JobSettings, JobSpec};
    use crate::control::{ControlBody, parse};

    #[test]
    fn large_reports_push_out_older_ones_and_the_last_report_stays() {
        let spec: JobSpec = parse(br#"{"tenantUrl": "https://app.example", "secretToken": "t"}"#)
            .expect("the job is valid");
        let mut job = Job::new(JobSettings::from_spec(spec, None).expect("the job is valid"));
        let report = |mebibytes: usize| ControlBody::new(&"x".repeat(mebibytes * 1024 * 1024));
        job.finish(1, None, report(15));
        job.finish(2, None, report(16));
        assert!(job.report("1").is_ok());
        job.finish(3, None, report(15));
        assert!(job.report("1").is_err());
        assert!(job.report("2").is_ok());
        job.finish(4, None, report(33));
        assert!(job.report("3").is_err());
        assert!(job.report("4").is_ok());
    }
}
