//! The times at which a directory object was created and deleted.

use serde::Serialize;

use crate::control::{ControlError, Property};
use crate::time::UnixTime;

/// The times of a directory object, which only the emulator sets.
#[derive(Clone, Copy, Debug, Serialize)]
pub(crate) struct Lifetime {
    #[serde(rename = "createdDateTime")]
    created: UnixTime,
    /// The time of the soft delete, for an object that can be restored.
    #[serde(rename = "deletedDateTime")]
    pub(crate) deleted: Option<UnixTime>,
}

/// The times that a request sends for an object.
#[derive(Debug, Default)]
pub(crate) struct SentTimes {
    pub(crate) created: Property<String>,
    pub(crate) deleted: Property<String>,
}

impl SentTimes {
    /// Checks the times of an object that does not exist yet, and drops them,
    /// so that an object can be created from a response that shows another.
    ///
    /// # Errors
    ///
    /// Returns an error for a time that is no time, and for a deletion, because
    /// the new object is not deleted.
    pub(crate) fn check_new(&self) -> Result<(), ControlError> {
        check_creation(&self.created)?;
        match self.deleted {
            Property::Absent | Property::Null => Ok(()),
            Property::Set(_) => Err(ControlError::invalid(
                "deletedDateTime",
                "expected null, because a new object is not deleted",
            )),
        }
    }
}

/// Checks the form of the creation time that a request sends for a new object,
/// and drops the time.
pub(crate) fn check_creation(sent: &Property<String>) -> Result<(), ControlError> {
    const FIELD: &str = "createdDateTime";
    match sent {
        Property::Absent => Ok(()),
        Property::Null => Err(ControlError::invalid(FIELD, "expected a time, or none")),
        Property::Set(text) => parse_time(FIELD, text).map(drop),
    }
}

/// Reads the time that a request sends in `field`.
pub(crate) fn parse_time(field: &str, text: &str) -> Result<UnixTime, ControlError> {
    UnixTime::parse_rfc3339(text).map_err(|reason| ControlError::invalid(field, reason.to_string()))
}

impl Lifetime {
    pub(crate) const fn new(created: UnixTime) -> Self {
        Self {
            created,
            deleted: None,
        }
    }

    pub(crate) const fn created(self) -> UnixTime {
        self.created
    }

    /// Refuses a change of either time.
    pub(crate) fn refuse_change(&self, sent: &SentTimes) -> Result<(), ControlError> {
        for (field, sent, current) in [
            ("createdDateTime", &sent.created, Some(self.created)),
            ("deletedDateTime", &sent.deleted, self.deleted),
        ] {
            let is_current = match sent {
                Property::Absent => true,
                Property::Null => current.is_none(),
                Property::Set(text) => Some(parse_time(field, text)?) == current,
            };
            if !is_current {
                return Err(ControlError::invalid(field, "the time cannot change"));
            }
        }
        Ok(())
    }
}
