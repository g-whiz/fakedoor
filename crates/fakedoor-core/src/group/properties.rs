//! The properties of a group that Microsoft Graph shows.

use super::Group;
use crate::id::Guid;
use crate::time::UnixTime;

impl Group {
    /// The object ID.
    #[must_use]
    pub const fn id(&self) -> Guid {
        self.id.0
    }

    /// The display name.
    #[must_use]
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// The description.
    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// The mail nickname.
    #[must_use]
    pub fn mail_nickname(&self) -> Option<&str> {
        self.mail_nickname.as_deref()
    }

    /// The time at which the group was created.
    #[must_use]
    pub const fn created(&self) -> UnixTime {
        self.lifetime.created()
    }

    /// The time of the soft delete, for a deleted group.
    #[must_use]
    pub const fn deleted(&self) -> Option<UnixTime> {
        self.lifetime.deleted
    }

    /// Whether the group can grant access.
    #[must_use]
    pub const fn is_security_enabled(&self) -> bool {
        self.lifetime.deleted.is_none()
    }

    /// Whether the configuration marks the group as one for mail.
    #[must_use]
    pub const fn is_mail_enabled(&self) -> bool {
        self.mail_enabled
    }
}
