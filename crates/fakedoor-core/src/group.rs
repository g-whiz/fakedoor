//! The groups of a tenant and their members.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::control::{ControlError, Property};
use crate::id::{Guid, ObjectId};
use crate::model::refuse_change;
use crate::provisioning::Attribute;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub(crate) struct GroupSpec {
    pub(crate) id: Option<Guid>,
    display_name: Property<String>,
    security_enabled: Property<bool>,
    mail_enabled: Property<bool>,
    members: Option<Vec<Guid>>,
}

/// The body of a request that adds a member.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MemberSpec {
    pub(crate) id: Guid,
}

/// A security group.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Group {
    pub(crate) id: ObjectId,
    pub(crate) display_name: String,
    security_enabled: bool,
    mail_enabled: bool,
    /// The object IDs of users and groups, also of deleted users, who come
    /// back with their memberships.
    #[serde(skip)]
    pub(crate) members: BTreeSet<ObjectId>,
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
}

impl Group {
    pub(crate) fn from_spec(id: ObjectId, spec: GroupSpec) -> Result<Self, ControlError> {
        let mut group = Self {
            id,
            display_name: String::new(),
            security_enabled: true,
            mail_enabled: false,
            members: BTreeSet::new(),
        };
        group.apply(spec)?;
        Ok(group)
    }

    /// Changes the properties that `spec` names, or nothing if one of them is
    /// invalid.
    pub(crate) fn update(&mut self, spec: GroupSpec) -> Result<(), ControlError> {
        refuse_change("id", spec.id, self.id.0)?;
        if spec.members.is_some() {
            return Err(ControlError::invalid(
                "members",
                "the members have a path of their own",
            ));
        }
        self.apply(spec)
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
        Ok(())
    }
}
