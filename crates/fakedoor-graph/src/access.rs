//! What the permissions of a token allow.

use fakedoor_core::GraphCaller;

use crate::tables::{
    Alternative, Coverage, NeededPermissions, Operation, Reach, Requirement, Support, Tables,
};

/// Permissions that show only some properties of a group, which Microsoft does
/// not list. The emulator shows every property for them.
const GROUP_PERMISSIONS: [&str; 4] = [
    "Group.ReadBasic.All",
    "GroupMember.Read.All",
    "GroupMember.ReadBasic.All",
    "GroupMember.ReadWrite.All",
];

#[derive(Clone, Copy)]
enum Shown {
    Everything,
    Covered(&'static Coverage),
}

/// The listed permissions of an operation that a token holds, of which each
/// covers at least one property.
pub(crate) struct Grants(Vec<(Reach, Shown)>);

/// The properties that a token can see in an object of one type.
#[derive(Clone)]
pub(crate) struct Visibility(Vec<Shown>);

impl Grants {
    /// The permissions of `caller` that count for `operation`. Whatever the
    /// tables do not name allows nothing.
    pub(crate) fn of(operation: &'static Operation, caller: &GraphCaller) -> Self {
        let Requirement::Permissions(permissions) = operation.requirement() else {
            return Self(Vec::new());
        };
        let held = |needed: &NeededPermissions| needed.are_held(caller.permissions());
        let grant = |alternative: Alternative<'static>| match alternative {
            Alternative::Full(needed) => held(needed).then_some((Reach::Every, Shown::Everything)),
            Alternative::Limited {
                needed,
                reach,
                coverage,
            } => held(needed)
                .then(|| shown(needed, coverage))
                .flatten()
                .map(|shown| (reach, shown)),
        };
        Self(if caller.user().is_some() {
            permissions.delegated().filter_map(grant).collect()
        } else {
            permissions.application().filter_map(grant).collect()
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// What the token sees in any object.
    pub(crate) fn for_every_object(&self) -> Option<Visibility> {
        self.reaching(|reach| match reach {
            Reach::Every => true,
            Reach::SignedInUser
            | Reach::OwnedByClient
            | Reach::AgentUsers
            | Reach::AgentUsersOfBlueprint
            | Reach::AgentIdentities
            | Reach::ExternalUsers => false,
        })
    }

    /// What the token sees in its own user, and in what belongs to that user.
    pub(crate) fn for_own_user(&self) -> Option<Visibility> {
        self.reaching(|reach| match reach {
            Reach::Every | Reach::SignedInUser => true,
            Reach::OwnedByClient
            | Reach::AgentUsers
            | Reach::AgentUsersOfBlueprint
            | Reach::AgentIdentities
            | Reach::ExternalUsers => false,
        })
    }

    fn reaching(&self, is_reached: impl Fn(Reach) -> bool) -> Option<Visibility> {
        let shown: Vec<_> = self
            .0
            .iter()
            .filter(|(reach, _)| is_reached(*reach))
            .map(|(_, shown)| *shown)
            .collect();
        (!shown.is_empty()).then_some(Visibility(shown))
    }
}

/// What a permission shows, or `None` if it certainly shows nothing that the
/// emulator holds.
fn shown(needed: &NeededPermissions, coverage: &'static Coverage) -> Option<Shown> {
    match coverage {
        Coverage::Everything => Some(Shown::Everything),
        Coverage::Unnamed => needed
            .names()
            .iter()
            .all(|name| GROUP_PERMISSIONS.contains(&name.as_str()))
            .then_some(Shown::Everything),
        Coverage::Properties(names) if names.is_empty() => None,
        Coverage::AllExcept(_) | Coverage::Properties(_) => Some(Shown::Covered(coverage)),
    }
}

impl Visibility {
    /// Joins what two sets of permissions show.
    #[must_use]
    pub(crate) fn or(mut self, other: Option<Self>) -> Self {
        self.0.extend(other.into_iter().flat_map(|other| other.0));
        self
    }

    /// Whether the token can see the property `name` of the type `type_name`.
    pub(crate) fn shows(&self, type_name: &str, name: &str) -> bool {
        let property = Tables::embedded()
            .graph_type(type_name)
            .and_then(|graph_type| graph_type.property(name));
        let Some(Support::Modelled(property)) = property else {
            return false;
        };
        self.0.iter().any(|shown| match shown {
            Shown::Everything => true,
            Shown::Covered(coverage) => coverage.covers(property),
        })
    }
}
