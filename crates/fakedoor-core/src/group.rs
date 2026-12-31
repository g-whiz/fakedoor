//! The groups of a tenant and their members.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::control::{ControlError, Property};
use crate::id::{Guid, ObjectId};
use crate::lifetime::{Lifetime, SentTimes};
use crate::model::refuse_change;
use crate::provisioning::Attribute;
use crate::time::UnixTime;
use crate::user::apply_text;

const LONGEST_MAIL_NICKNAME: usize = 64;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub(crate) struct GroupSpec {
    pub(crate) id: Option<Guid>,
    display_name: Property<String>,
    description: Property<String>,
    mail_nickname: Property<String>,
    security_enabled: Property<bool>,
    mail_enabled: Property<bool>,
    members: Option<Vec<Guid>>,
    owners: Property<Vec<Guid>>,
    created_date_time: Property<String>,
    deleted_date_time: Property<String>,
}

/// The body of a request that adds a member.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MemberSpec {
    pub(crate) id: Guid,
}

/// A security group.
#[derive(Clone, Debug)]
pub(crate) struct Group {
    pub(crate) id: ObjectId,
    pub(crate) display_name: String,
    description: Option<String>,
    mail_nickname: Option<String>,
    mail_enabled: bool,
    /// The object IDs of users and groups, also of deleted ones, which come
    /// back with their memberships.
    pub(crate) members: BTreeSet<ObjectId>,
    pub(crate) lifetime: Lifetime,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GroupView<'a> {
    id: ObjectId,
    display_name: &'a str,
    description: Option<&'a str>,
    mail_nickname: Option<&'a str>,
    security_enabled: bool,
    mail_enabled: bool,
    owners: Vec<ObjectId>,
    #[serde(flatten)]
    lifetime: Lifetime,
}

/// A member as a list shows it.
#[derive(Serialize)]
pub(crate) struct MemberView<'a> {
    #[serde(rename = "@odata.type")]
    pub(crate) kind: &'static str,
    pub(crate) id: ObjectId,
    #[serde(rename = "displayName")]
    pub(crate) display_name: Option<&'a str>,
}

impl GroupSpec {
    /// Takes the members out, so that the caller can add them after every
    /// group exists.
    pub(crate) fn take_members(&mut self) -> Vec<Guid> {
        self.members.take().unwrap_or_default()
    }

    /// Takes the owners out, because only the tenant can find them.
    pub(crate) fn take_owners(&mut self) -> Property<Vec<Guid>> {
        std::mem::take(&mut self.owners)
    }

    fn take_times(&mut self) -> SentTimes {
        SentTimes {
            created: std::mem::take(&mut self.created_date_time),
            deleted: std::mem::take(&mut self.deleted_date_time),
        }
    }
}

impl Group {
    pub(crate) fn from_spec(
        id: ObjectId,
        mut spec: GroupSpec,
        now: UnixTime,
    ) -> Result<Self, ControlError> {
        spec.take_times().check_new()?;
        let mut group = Self {
            id,
            display_name: String::new(),
            description: None,
            mail_nickname: None,
            mail_enabled: false,
            members: BTreeSet::new(),
            lifetime: Lifetime::new(now),
        };
        group.apply(spec)?;
        Ok(group)
    }

    /// Returns a copy with the changes in `spec`, and leaves `self` as it is.
    pub(crate) fn updated(&self, mut spec: GroupSpec) -> Result<Self, ControlError> {
        refuse_change("id", spec.id, self.id.0)?;
        self.lifetime.refuse_change(&spec.take_times())?;
        if spec.members.is_some() {
            return Err(ControlError::invalid(
                "members",
                "the members have a path of their own",
            ));
        }
        let mut group = self.clone();
        group.apply(spec)?;
        Ok(group)
    }

    /// The group as JSON shows it. A deleted one is no longer enabled for
    /// security.
    pub(crate) fn view(&self, owners: Vec<ObjectId>) -> GroupView<'_> {
        GroupView {
            id: self.id,
            display_name: &self.display_name,
            description: self.description.as_deref(),
            mail_nickname: self.mail_nickname.as_deref(),
            security_enabled: self.lifetime.deleted.is_none(),
            mail_enabled: self.mail_enabled,
            owners,
            lifetime: self.lifetime,
        }
    }

    /// The value of an attribute that provisioning can send, or `None` for one
    /// that only users have.
    pub(crate) fn attribute(&self, attribute: Attribute) -> Option<String> {
        match attribute {
            Attribute::ObjectId => Some(self.id.0.to_string()),
            Attribute::DisplayName => Some(self.display_name.clone()),
            Attribute::BusinessPhones
            | Attribute::City
            | Attribute::Country
            | Attribute::Department
            | Attribute::EmployeeId
            | Attribute::GivenName
            | Attribute::JobTitle
            | Attribute::Mail
            | Attribute::MailNickname
            | Attribute::MobilePhone
            | Attribute::PostalCode
            | Attribute::PreferredLanguage
            | Attribute::State
            | Attribute::StreetAddress
            | Attribute::Surname
            | Attribute::UserPrincipalName => None,
        }
    }

    fn apply(&mut self, spec: GroupSpec) -> Result<(), ControlError> {
        if matches!(spec.security_enabled, Property::Set(false)) {
            return Err(ControlError::invalid(
                "securityEnabled",
                "expected true, because distribution lists are not emulated",
            ));
        }
        spec.display_name.apply_to(&mut self.display_name);
        spec.mail_enabled.apply_to(&mut self.mail_enabled);
        apply_text(spec.description, &mut self.description);
        apply_text(spec.mail_nickname, &mut self.mail_nickname);
        if self
            .mail_nickname
            .as_deref()
            .is_some_and(|nickname| !is_mail_nickname(nickname))
        {
            return Err(ControlError::invalid(
                "mailNickname",
                format!(
                    "expected at most {LONGEST_MAIL_NICKNAME} ASCII characters without a space, a control character, or any of @()\\[]\";:<>,"
                ),
            ));
        }
        Ok(())
    }
}

fn is_mail_nickname(text: &str) -> bool {
    text.len() <= LONGEST_MAIL_NICKNAME
        && text
            .chars()
            .all(|character| character.is_ascii_graphic() && !"@()\\[]\";:<>,".contains(character))
}
