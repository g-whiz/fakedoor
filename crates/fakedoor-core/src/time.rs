//! Seconds since the Unix epoch, as the caller or the emulated clock gives
//! them, and their two text forms.

use std::fmt;

use std::time::Duration;

use serde::{Serialize, Serializer};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const LAST_SECOND: u64 = 253_402_300_799;

/// A point in time in whole seconds since 1970-01-01, up to the end of the
/// year 9999.
///
/// The emulator never reads a clock, so its caller reads the real time and
/// passes it in as this type.
///
/// # Examples
///
/// ```
/// use fakedoor_core::UnixTime;
///
/// assert!(UnixTime::from_seconds(1_800_000_000).is_some());
/// assert!(UnixTime::from_seconds(u64::MAX).is_none());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixTime(u64);

impl UnixTime {
    /// 1970-01-01 at 00:00:00 in UTC.
    pub const EPOCH: Self = Self(0);

    pub(crate) const LAST: Self = Self(LAST_SECOND);

    /// Creates a time from `seconds` since the epoch, or returns `None` after
    /// the year 9999.
    #[must_use]
    pub const fn from_seconds(seconds: u64) -> Option<Self> {
        if seconds <= LAST_SECOND {
            Some(Self(seconds))
        } else {
            None
        }
    }

    /// The seconds since the epoch.
    #[must_use]
    pub const fn as_seconds(self) -> u64 {
        self.0
    }

    /// The seconds since the epoch, to compare with a time that has a fraction.
    pub(crate) const fn as_seconds_f64(self) -> f64 {
        Duration::from_secs(self.0).as_secs_f64()
    }

    pub(crate) fn checked_add(self, seconds: u64) -> Option<Self> {
        self.0.checked_add(seconds).and_then(Self::from_seconds)
    }

    pub(crate) fn saturating_add(self, seconds: u64) -> Self {
        self.checked_add(seconds).unwrap_or(Self::LAST)
    }

    /// Reads a time and leaves out its fraction of a second.
    pub(crate) fn parse_rfc3339(text: &str) -> Result<Self, InvalidTime> {
        let parsed = OffsetDateTime::parse(text, &Rfc3339)
            .ok()
            .ok_or(InvalidTime::Format)?;
        u64::try_from(parsed.unix_timestamp())
            .ok()
            .and_then(Self::from_seconds)
            .ok_or(InvalidTime::Range)
    }

    /// The form of `timestamp` in a protocol error, such as
    /// `2026-12-24 20:22:05Z`.
    pub(crate) fn to_error_timestamp(self) -> String {
        self.format(' ')
    }

    /// The form that JSON of the control API uses, such as
    /// `2026-12-24T20:22:05Z`.
    #[must_use]
    pub fn to_rfc3339(self) -> String {
        self.format('T')
    }

    #[expect(
        clippy::expect_used,
        reason = "the constructor keeps every value within the years 1970 to 9999"
    )]
    fn format(self, separator: char) -> String {
        let seconds = i64::try_from(self.0).expect("the last second fits in an i64");
        let moment = OffsetDateTime::from_unix_timestamp(seconds).expect("the year is in range");
        format!(
            "{:04}-{:02}-{:02}{separator}{:02}:{:02}:{:02}Z",
            moment.year(),
            u8::from(moment.month()),
            moment.day(),
            moment.hour(),
            moment.minute(),
            moment.second(),
        )
    }
}

impl Serialize for UnixTime {
    /// Writes the form of the control API, such as `2026-12-24T20:22:05Z`.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_rfc3339())
    }
}

impl std::error::Error for InvalidTime {}

/// Why a text is no time that the emulator can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InvalidTime {
    Format,
    Range,
}

impl fmt::Display for InvalidTime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Format => "expected a time such as 2026-12-24T20:22:05Z",
            Self::Range => "expected a time from the year 1970 to the year 9999",
        })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{InvalidTime, LAST_SECOND, UnixTime};

    proptest! {
        #[test]
        fn rfc3339_text_parses_to_the_same_time(seconds in 0..=LAST_SECOND) {
            let time = UnixTime::from_seconds(seconds).expect("the range is valid");
            prop_assert_eq!(UnixTime::parse_rfc3339(&time.to_rfc3339()), Ok(time));
        }
    }

    #[test]
    fn error_timestamp_has_a_space_and_no_fraction() {
        let time = UnixTime::from_seconds(1_798_143_725).expect("the time is valid");
        assert_eq!(time.to_error_timestamp(), "2026-12-24 20:22:05Z");
    }

    #[test]
    fn a_time_before_the_epoch_or_without_a_zone_does_not_parse() {
        for (text, reason) in [
            ("1969-12-31T23:59:59Z", InvalidTime::Range),
            ("2026-12-24T20:22:05", InvalidTime::Format),
        ] {
            assert_eq!(UnixTime::parse_rfc3339(text), Err(reason), "{text}");
        }
    }
}
