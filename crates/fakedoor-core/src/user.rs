//! The users of a tenant: their JSON input, their validated form, and their
//! JSON output.

mod properties;

use std::fmt;

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use serde::de::value::MapAccessDeserializer;
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::control::{ControlError, Property};
use crate::extension::{ExtensionChanges, Extensions, WithoutExtensions, apply_extensions};
use crate::id::{Guid, ObjectId};
use crate::lifetime::{Lifetime, SentTimes};
use crate::model::refuse_change;
use crate::provisioning::Attribute;
use crate::session::Revocations;
use crate::time::UnixTime;

/// How a user signs in unless the configuration says otherwise.
const PASSWORD: &str = "pwd";

/// The kind of a user. Guests are not emulated.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
enum UserType {
    #[default]
    Member,
}

#[derive(Debug, Default, Deserialize)]
#[serde(
    deny_unknown_fields,
    rename_all = "camelCase",
    default,
    remote = "Self"
)]
pub(crate) struct UserSpec {
    pub(crate) id: Option<Guid>,
    user_principal_name: Property<String>,
    mail_nickname: Property<String>,
    account_enabled: Property<bool>,
    user_type: Property<UserType>,
    employee_id: Property<String>,
    display_name: Property<String>,
    given_name: Property<String>,
    surname: Property<String>,
    mail: Property<String>,
    job_title: Property<String>,
    department: Property<String>,
    manager: Property<Guid>,
    preferred_language: Property<String>,
    street_address: Property<String>,
    city: Property<String>,
    state: Property<String>,
    postal_code: Property<String>,
    country: Property<String>,
    business_phones: Property<Vec<String>>,
    mobile_phone: Property<String>,
    company_name: Property<String>,
    office_location: Property<String>,
    other_mails: Property<Vec<String>>,
    usage_location: Property<String>,
    created_date_time: Property<String>,
    deleted_date_time: Property<String>,
    amr: Property<Vec<String>>,
    #[serde(skip)]
    extensions: ExtensionChanges,
}

impl<'de> Deserialize<'de> for UserSpec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UserVisitor;

        impl<'de> Visitor<'de> for UserVisitor {
            type Value = UserSpec;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, fields: A) -> Result<UserSpec, A::Error> {
                let mut extensions = ExtensionChanges::new();
                let spec = UserSpec::deserialize(MapAccessDeserializer::new(WithoutExtensions {
                    fields,
                    changes: &mut extensions,
                }))?;
                Ok(UserSpec { extensions, ..spec })
            }
        }

        deserializer.deserialize_map(UserVisitor)
    }
}

/// The properties of a user that are plain text and can be absent.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Profile {
    pub(crate) display_name: Option<String>,
    pub(crate) given_name: Option<String>,
    pub(crate) surname: Option<String>,
    pub(crate) mail: Option<String>,
    employee_id: Option<String>,
    job_title: Option<String>,
    department: Option<String>,
    preferred_language: Option<String>,
    street_address: Option<String>,
    city: Option<String>,
    state: Option<String>,
    postal_code: Option<String>,
    country: Option<String>,
    mobile_phone: Option<String>,
    company_name: Option<String>,
    office_location: Option<String>,
    usage_location: Option<String>,
}

/// A person who can sign in.
#[derive(Clone, Debug)]
pub struct User {
    pub(crate) id: ObjectId,
    pub(crate) principal_name: String,
    /// The value that the configuration sets, if it does.
    mail_nickname: Option<String>,
    pub(crate) is_enabled: bool,
    kind: UserType,
    pub(crate) manager: Option<ObjectId>,
    business_phones: Vec<String>,
    other_mails: Vec<String>,
    /// The authentication methods that a token reports.
    pub(crate) amr: Vec<String>,
    pub(crate) profile: Profile,
    pub(crate) extensions: Extensions,
    pub(crate) revocations: Revocations,
    pub(crate) lifetime: Lifetime,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UserView<'a> {
    id: ObjectId,
    user_principal_name: &'a str,
    mail_nickname: &'a str,
    account_enabled: bool,
    user_type: UserType,
    #[serde(flatten)]
    profile: &'a Profile,
    manager: Option<ObjectId>,
    business_phones: &'a [String],
    other_mails: &'a [String],
    amr: &'a [String],
    #[serde(flatten)]
    extensions: &'a Extensions,
    #[serde(flatten)]
    lifetime: Lifetime,
}

impl UserSpec {
    /// Takes the manager out, so that the caller can set it after every user
    /// exists.
    pub(crate) fn take_manager(&mut self) -> Property<Guid> {
        std::mem::take(&mut self.manager)
    }

    /// A change of nothing but the user principal name.
    pub(crate) fn renamed(principal_name: String) -> Self {
        Self {
            user_principal_name: Property::Set(principal_name),
            ..Self::default()
        }
    }

    fn take_times(&mut self) -> SentTimes {
        SentTimes {
            created: std::mem::take(&mut self.created_date_time),
            deleted: std::mem::take(&mut self.deleted_date_time),
        }
    }
}

/// The longest user principal name in bytes, so that `login_hint` can carry any.
pub(crate) const LONGEST_PRINCIPAL_NAME: usize = 1024;

const MOST_OTHER_MAILS: usize = 250;
const LONGEST_OTHER_MAIL: usize = 250;
const LONGEST_COMPANY_NAME: usize = 64;

/// The form in which two user principal names are compared.
pub(crate) fn name_key(principal_name: &str) -> String {
    principal_name.to_lowercase()
}

impl User {
    pub(crate) fn from_spec(
        id: ObjectId,
        mut spec: UserSpec,
        now: UnixTime,
    ) -> Result<Self, ControlError> {
        spec.take_times().check_new()?;
        if !matches!(spec.user_principal_name, Property::Set(_)) {
            return Err(ControlError::invalid(
                "",
                "missing field `userPrincipalName`",
            ));
        }
        let mut user = Self {
            id,
            principal_name: String::new(),
            mail_nickname: None,
            is_enabled: true,
            kind: UserType::default(),
            manager: None,
            business_phones: Vec::new(),
            other_mails: Vec::new(),
            amr: vec![PASSWORD.to_owned()],
            profile: Profile::default(),
            extensions: Extensions::new(),
            revocations: Revocations::default(),
            lifetime: Lifetime::new(now),
        };
        user.apply(spec)?;
        Ok(user)
    }

    /// Returns a copy with the changes in `spec`, and leaves `self` as it is.
    pub(crate) fn updated(&self, mut spec: UserSpec) -> Result<Self, ControlError> {
        refuse_change("id", spec.id, self.id.0)?;
        self.lifetime.refuse_change(&spec.take_times())?;
        let mut user = self.clone();
        user.apply(spec)?;
        Ok(user)
    }

    fn apply(&mut self, spec: UserSpec) -> Result<(), ControlError> {
        spec.user_principal_name.apply_to(&mut self.principal_name);
        if self.principal_name.len() > LONGEST_PRINCIPAL_NAME {
            return Err(ControlError::invalid(
                "userPrincipalName",
                format!("expected at most {LONGEST_PRINCIPAL_NAME} bytes"),
            ));
        }
        if !is_principal_name(&self.principal_name) {
            return Err(ControlError::invalid(
                "userPrincipalName",
                "expected a name such as ada@alpha.test",
            ));
        }
        apply_text(spec.mail_nickname, &mut self.mail_nickname);
        match spec.account_enabled {
            Property::Absent => {}
            Property::Null => self.is_enabled = true,
            Property::Set(enabled) => self.is_enabled = enabled,
        }
        spec.user_type.apply_to(&mut self.kind);
        let mut manager = self.manager.map(|id| id.0);
        spec.manager.apply_to_option(&mut manager);
        self.manager = manager.map(ObjectId);
        spec.business_phones.apply_to(&mut self.business_phones);
        spec.other_mails.apply_to(&mut self.other_mails);
        check_other_mails(&self.other_mails)?;
        match spec.amr {
            Property::Absent => {}
            Property::Null => self.amr = vec![PASSWORD.to_owned()],
            Property::Set(methods) => {
                if methods.is_empty() || methods.iter().any(String::is_empty) {
                    return Err(ControlError::invalid(
                        "amr",
                        "expected at least one method such as pwd",
                    ));
                }
                self.amr = methods;
            }
        }
        let profile = &mut self.profile;
        for (change, value) in [
            (spec.display_name, &mut profile.display_name),
            (spec.given_name, &mut profile.given_name),
            (spec.surname, &mut profile.surname),
            (spec.mail, &mut profile.mail),
            (spec.employee_id, &mut profile.employee_id),
            (spec.job_title, &mut profile.job_title),
            (spec.department, &mut profile.department),
            (spec.preferred_language, &mut profile.preferred_language),
            (spec.street_address, &mut profile.street_address),
            (spec.city, &mut profile.city),
            (spec.state, &mut profile.state),
            (spec.postal_code, &mut profile.postal_code),
            (spec.country, &mut profile.country),
            (spec.mobile_phone, &mut profile.mobile_phone),
            (spec.company_name, &mut profile.company_name),
            (spec.office_location, &mut profile.office_location),
            (spec.usage_location, &mut profile.usage_location),
        ] {
            apply_text(change, value);
        }
        if let Some(name) = &profile.company_name
            && name.chars().count() > LONGEST_COMPANY_NAME
        {
            return Err(ControlError::invalid(
                "companyName",
                format!("expected at most {LONGEST_COMPANY_NAME} characters"),
            ));
        }
        if let Some(country) = &profile.usage_location
            && !(country.len() == 2 && country.bytes().all(|byte| byte.is_ascii_uppercase()))
        {
            return Err(ControlError::invalid(
                "usageLocation",
                "expected the two capital letters of a country, such as CA",
            ));
        }
        apply_extensions(spec.extensions, &mut self.extensions)
    }

    /// The opaque text that names the user in the claim `login_hint`, and that
    /// the authorize endpoint accepts in the parameter of that name.
    pub(crate) fn login_hint(&self) -> String {
        BASE64_URL_SAFE_NO_PAD.encode(self.id.0.to_string())
    }

    /// The value of an attribute that provisioning can send, of which a list
    /// gives its first entry.
    pub(crate) fn attribute(&self, attribute: Attribute) -> Option<String> {
        let profile = &self.profile;
        match attribute {
            Attribute::ObjectId => Some(self.id.0.to_string()),
            Attribute::UserPrincipalName => Some(self.principal_name.clone()),
            Attribute::MailNickname => Some(self.mail_nickname().to_owned()),
            Attribute::BusinessPhones => self.business_phones.first().cloned(),
            Attribute::City => profile.city.clone(),
            Attribute::Country => profile.country.clone(),
            Attribute::Department => profile.department.clone(),
            Attribute::DisplayName => profile.display_name.clone(),
            Attribute::EmployeeId => profile.employee_id.clone(),
            Attribute::GivenName => profile.given_name.clone(),
            Attribute::JobTitle => profile.job_title.clone(),
            Attribute::Mail => profile.mail.clone(),
            Attribute::MobilePhone => profile.mobile_phone.clone(),
            Attribute::PostalCode => profile.postal_code.clone(),
            Attribute::PreferredLanguage => profile.preferred_language.clone(),
            Attribute::State => profile.state.clone(),
            Attribute::StreetAddress => profile.street_address.clone(),
            Attribute::Surname => profile.surname.clone(),
        }
    }

    pub(crate) fn view(&self) -> UserView<'_> {
        UserView {
            id: self.id,
            user_principal_name: &self.principal_name,
            mail_nickname: self.mail_nickname(),
            account_enabled: self.is_enabled,
            user_type: self.kind,
            profile: &self.profile,
            manager: self.manager,
            business_phones: &self.business_phones,
            other_mails: &self.other_mails,
            amr: &self.amr,
            extensions: &self.extensions,
            lifetime: self.lifetime,
        }
    }
}

/// Applies a change to a text, of which an empty one counts as absent.
pub(crate) fn apply_text(change: Property<String>, value: &mut Option<String>) {
    change.apply_to_option(value);
    if value.as_ref().is_some_and(String::is_empty) {
        *value = None;
    }
}

fn check_other_mails(addresses: &[String]) -> Result<(), ControlError> {
    if addresses.len() > MOST_OTHER_MAILS {
        return Err(ControlError::invalid(
            "otherMails",
            format!("expected at most {MOST_OTHER_MAILS} addresses"),
        ));
    }
    let is_address = |address: &String| {
        !address.is_empty() && address.len() <= LONGEST_OTHER_MAIL && address.is_ascii()
    };
    addresses
        .iter()
        .position(|address| !is_address(address))
        .map_or(Ok(()), |index| {
            Err(ControlError::invalid(
                format!("otherMails[{index}]"),
                format!("expected 1 to {LONGEST_OTHER_MAIL} ASCII characters"),
            ))
        })
}

fn is_principal_name(name: &str) -> bool {
    name.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty()
            && !domain.is_empty()
            && !domain.contains('@')
            && !name.contains(|character: char| character.is_whitespace() || character.is_control())
    })
}
