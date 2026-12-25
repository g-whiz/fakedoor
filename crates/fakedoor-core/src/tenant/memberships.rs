//! The claims about the groups of a user.

use std::collections::BTreeSet;

use serde::Serialize;

use super::Tenant;
use crate::id::ObjectId;
use crate::model::{Application, GroupMembershipClaims};

/// The most groups that a token lists. Above this number, the overage claims
/// replace the claim `groups` and name an address that returns the groups.
const MOST_GROUPS: usize = 200;

/// The claims about the groups of a user.
#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum GroupClaims {
    Listed {
        groups: BTreeSet<ObjectId>,
    },
    /// The user has more than [`MOST_GROUPS`].
    Overage {
        #[serde(rename = "_claim_names")]
        names: ClaimNames,
        #[serde(rename = "_claim_sources")]
        sources: ClaimSources,
    },
}

#[derive(Serialize)]
pub(crate) struct ClaimNames {
    groups: &'static str,
}

#[derive(Serialize)]
pub(crate) struct ClaimSources {
    src1: ClaimSource,
}

#[derive(Serialize)]
struct ClaimSource {
    endpoint: String,
}

impl Tenant {
    /// The claims about the groups of `user` in a token whose content
    /// `application` decides, if there is a group to show.
    pub(crate) fn group_claims(
        &self,
        user: ObjectId,
        application: &Application,
    ) -> Option<GroupClaims> {
        let groups = match application.group_membership_claims {
            GroupMembershipClaims::None => return None,
            GroupMembershipClaims::SecurityGroup | GroupMembershipClaims::All => {
                self.groups_with(user)
            }
            GroupMembershipClaims::ApplicationGroup => self.assigned_groups(user, application),
        };
        if groups.is_empty() {
            return None;
        }
        if groups.len() <= MOST_GROUPS {
            return Some(GroupClaims::Listed { groups });
        }
        Some(GroupClaims::Overage {
            names: ClaimNames { groups: "src1" },
            sources: ClaimSources {
                src1: ClaimSource {
                    endpoint: format!(
                        "https://graph.windows.net/{}/users/{}/getMemberObjects",
                        self.id, user.0
                    ),
                },
            },
        })
    }

    /// The groups that hold `user`, directly or through other groups, which
    /// can form a circle. The search ends when there are too many to list.
    fn groups_with(&self, user: ObjectId) -> BTreeSet<ObjectId> {
        let mut found = BTreeSet::new();
        let mut pending = vec![user];
        while let Some(member) = pending.pop() {
            for group in self.groups_of.get(&member).into_iter().flatten() {
                if found.insert(*group) {
                    pending.push(*group);
                }
                if found.len() > MOST_GROUPS {
                    return found;
                }
            }
        }
        found
    }

    /// The groups with `user` as a direct member that have a role of
    /// `application`, up to the first that is too many to list.
    fn assigned_groups(&self, user: ObjectId, application: &Application) -> BTreeSet<ObjectId> {
        let Some(principal) = self.service_principals.get(&application.app_id) else {
            return BTreeSet::new();
        };
        self.groups_of
            .get(&user)
            .into_iter()
            .flatten()
            .filter(|group| self.has_any_role(**group, application, principal.id))
            .take(MOST_GROUPS + 1)
            .copied()
            .collect()
    }
}
