//! The properties of a user that Microsoft Graph shows.

use super::{User, UserType};
use crate::id::Guid;
use crate::time::UnixTime;

impl User {
    /// The object ID.
    #[must_use]
    pub const fn id(&self) -> Guid {
        self.id.0
    }

    /// The user principal name.
    #[must_use]
    pub fn principal_name(&self) -> &str {
        &self.principal_name
    }

    /// The configured mail nickname, or else the first part of the user
    /// principal name.
    #[must_use]
    pub fn mail_nickname(&self) -> &str {
        let local_part = self.principal_name.split('@').next().unwrap_or_default();
        self.mail_nickname.as_deref().unwrap_or(local_part)
    }

    /// Whether the user can sign in.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.is_enabled
    }

    /// The value of `userType`.
    #[must_use]
    pub const fn user_type(&self) -> &'static str {
        match self.kind {
            UserType::Member => "Member",
        }
    }

    /// The business phone numbers.
    #[must_use]
    pub fn business_phones(&self) -> &[String] {
        &self.business_phones
    }

    /// The display name.
    #[must_use]
    pub fn display_name(&self) -> Option<&str> {
        self.profile.display_name.as_deref()
    }

    /// The given name.
    #[must_use]
    pub fn given_name(&self) -> Option<&str> {
        self.profile.given_name.as_deref()
    }

    /// The surname.
    #[must_use]
    pub fn surname(&self) -> Option<&str> {
        self.profile.surname.as_deref()
    }

    /// The mail address.
    #[must_use]
    pub fn mail(&self) -> Option<&str> {
        self.profile.mail.as_deref()
    }

    /// The identifier of the employee.
    #[must_use]
    pub fn employee_id(&self) -> Option<&str> {
        self.profile.employee_id.as_deref()
    }

    /// The job title.
    #[must_use]
    pub fn job_title(&self) -> Option<&str> {
        self.profile.job_title.as_deref()
    }

    /// The department.
    #[must_use]
    pub fn department(&self) -> Option<&str> {
        self.profile.department.as_deref()
    }

    /// The preferred language, such as `en-CA`.
    #[must_use]
    pub fn preferred_language(&self) -> Option<&str> {
        self.profile.preferred_language.as_deref()
    }

    /// The street address.
    #[must_use]
    pub fn street_address(&self) -> Option<&str> {
        self.profile.street_address.as_deref()
    }

    /// The city.
    #[must_use]
    pub fn city(&self) -> Option<&str> {
        self.profile.city.as_deref()
    }

    /// The state or province.
    #[must_use]
    pub fn state(&self) -> Option<&str> {
        self.profile.state.as_deref()
    }

    /// The postal code.
    #[must_use]
    pub fn postal_code(&self) -> Option<&str> {
        self.profile.postal_code.as_deref()
    }

    /// The country.
    #[must_use]
    pub fn country(&self) -> Option<&str> {
        self.profile.country.as_deref()
    }

    /// The name of the company.
    #[must_use]
    pub fn company_name(&self) -> Option<&str> {
        self.profile.company_name.as_deref()
    }

    /// The location of the office.
    #[must_use]
    pub fn office_location(&self) -> Option<&str> {
        self.profile.office_location.as_deref()
    }

    /// The two letters of the country whose licences apply, such as `CA`.
    #[must_use]
    pub fn usage_location(&self) -> Option<&str> {
        self.profile.usage_location.as_deref()
    }

    /// The further mail addresses.
    #[must_use]
    pub fn other_mails(&self) -> &[String] {
        &self.other_mails
    }

    /// The time at which the user was created.
    #[must_use]
    pub const fn created(&self) -> UnixTime {
        self.lifetime.created()
    }

    /// The time of the soft delete, for a deleted user.
    #[must_use]
    pub const fn deleted(&self) -> Option<UnixTime> {
        self.lifetime.deleted
    }

    /// The mobile phone number.
    #[must_use]
    pub fn mobile_phone(&self) -> Option<&str> {
        self.profile.mobile_phone.as_deref()
    }
}
