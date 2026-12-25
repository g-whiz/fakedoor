//! Outbound provisioning over SCIM: which requests Entra ID sends to an
//! application, in which order, and how it reacts to the answers.
//!
//! A [`ProvisioningRun`] plans one request after the other from a snapshot of
//! the directory. The caller sends each request and returns the outcome.

mod body;
mod exchange;
mod job;
mod json;
mod mapping;
mod path;
mod plan;
mod report;
mod run;
mod target;
mod target_id;

use serde::Serialize;

use crate::id::ObjectId;

pub(crate) use self::job::{
    GroupSupport, Job, JobScope, JobSettings, JobSpec, Link, Management, OutOfScope, RestartSpec,
};
pub(crate) use self::mapping::{Attribute, MappedValue};
pub(crate) use self::plan::{
    DirectReport, Goal, Item, Manager, Member, MemberKind, Membership, Plan, PlanKind, Probe,
};

pub use self::exchange::{PlannedRequest, TargetOutcome, TransportFailure};
pub use self::run::{NoRequestOutstanding, ProvisioningRun, Step};

/// A kind of SCIM resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Resource {
    User,
    Group,
}

/// Names one object of the directory for a job. An object ID alone is not
/// enough, because a new object of the other kind can reuse it after a deletion.
pub(crate) type ObjectKey = (Resource, ObjectId);

impl Resource {
    /// The name in `meta.resourceType`.
    const fn name(self) -> &'static str {
        match self {
            Self::User => "User",
            Self::Group => "Group",
        }
    }

    const fn endpoint(self) -> &'static str {
        match self {
            Self::User => "/Users",
            Self::Group => "/Groups",
        }
    }
}
