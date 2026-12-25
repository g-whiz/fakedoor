//! The directory objects of a tenant: their JSON input, their validated form,
//! and their JSON output.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::certificate::{ClientCertificate, Thumbprint};
use crate::control::{ControlError, Object, Property};
use crate::entropy::Generator;
use crate::id::{ClientId, Guid, ObjectId, RoleId};
use crate::secret::Secret;
use crate::time::UnixTime;

const TOKEN_LIFETIME_SECONDS: std::ops::RangeInclusive<u32> = 600..=86_399;

/// Whether a response may show the client secrets of an application.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Secrets {
    Shown,
    Hidden,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub(crate) struct ApplicationSpec {
    app_id: Option<Guid>,
    id: Option<Guid>,
    display_name: Property<String>,
    identifier_uris: Property<Vec<String>>,
    sign_in_audience: Property<SignInAudience>,
    password_credentials: Property<Vec<Object<PasswordCredentialSpec>>>,
    key_credentials: Property<Vec<Object<KeyCredentialSpec>>>,
    api: Property<Object<ApiSpec>>,
    app_roles: Property<Vec<Object<AppRoleSpec>>>,
    optional_claims: Property<Object<OptionalClaimsSpec>>,
    access_token_lifetime_seconds: Property<u32>,
}

/// The accounts that can sign in. Only accounts of the own tenant exist.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
enum SignInAudience {
    #[default]
    #[serde(rename = "AzureADMyOrg")]
    OwnTenant,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
struct PasswordCredentialSpec {
    secret_text: Option<Secret>,
    end_date_time: Option<String>,
}

/// The certificate is not secret, but a private key could be sent in its place
/// by mistake.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct KeyCredentialSpec {
    key: Secret,
    end_date_time: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
struct ApiSpec {
    requested_access_token_version: Property<u8>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
struct OptionalClaimsSpec {
    access_token: Property<Vec<Object<OptionalClaim>>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AppRoleSpec {
    id: Option<Guid>,
    value: String,
    display_name: Option<String>,
    description: Option<String>,
    allowed_member_types: Option<Vec<MemberType>>,
    is_enabled: Option<bool>,
}

/// The kind of principal that an app role can be assigned to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
enum MemberType {
    User,
    Application,
}

/// The claims that an application can ask for in access tokens to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OptionalClaimName {
    Email,
    FamilyName,
    GivenName,
    Idtyp,
    Ipaddr,
    Upn,
    XmsCc,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum AdditionalProperty {
    IncludeUserToken,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct OptionalClaim {
    name: OptionalClaimName,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    additional_properties: Vec<AdditionalProperty>,
}

/// The version of the access tokens that an application accepts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum TokenVersion {
    #[default]
    V1,
    V2,
}

#[derive(Clone, Debug)]
struct PasswordCredential {
    secret: Secret,
    end: Option<UnixTime>,
}

#[derive(Clone, Debug)]
struct KeyCredential {
    certificate: ClientCertificate,
    end: Option<UnixTime>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AppRole {
    pub(crate) id: RoleId,
    pub(crate) value: String,
    display_name: String,
    description: String,
    allowed_member_types: Vec<MemberType>,
    is_enabled: bool,
}

/// The result of comparing a client secret with those of an application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SecretCheck {
    Valid,
    Expired,
    Wrong,
    NothingConfigured,
}

/// A registered application, which can be a client, an API, or both.
#[derive(Clone, Debug)]
pub(crate) struct Application {
    pub(crate) app_id: ClientId,
    pub(crate) id: ObjectId,
    pub(crate) display_name: String,
    pub(crate) identifier_uris: Vec<String>,
    sign_in_audience: SignInAudience,
    password_credentials: Vec<PasswordCredential>,
    key_credentials: Vec<KeyCredential>,
    pub(crate) token_version: TokenVersion,
    pub(crate) app_roles: Vec<AppRole>,
    roles_for_applications: HashSet<RoleId>,
    optional_access_token_claims: Vec<OptionalClaim>,
    pub(crate) token_lifetime_seconds: Option<u32>,
}

impl Application {
    pub(crate) fn from_spec(
        spec: ApplicationSpec,
        generator: &mut Generator,
    ) -> Result<Self, ControlError> {
        let app_id = ClientId(spec.app_id.unwrap_or_else(|| generator.guid()));
        let id = ObjectId(spec.id.unwrap_or_else(|| generator.guid()));
        let mut application = Self::empty(app_id, id);
        application.apply(spec, generator)?;
        Ok(application)
    }

    fn empty(app_id: ClientId, id: ObjectId) -> Self {
        Self {
            app_id,
            id,
            display_name: String::new(),
            identifier_uris: Vec::new(),
            sign_in_audience: SignInAudience::default(),
            password_credentials: Vec::new(),
            key_credentials: Vec::new(),
            token_version: TokenVersion::default(),
            app_roles: Vec::new(),
            roles_for_applications: HashSet::new(),
            optional_access_token_claims: Vec::new(),
            token_lifetime_seconds: None,
        }
    }

    /// An API of Microsoft that exists outside the tenant.
    pub(crate) fn external(
        app_id: ClientId,
        id: ObjectId,
        display_name: &str,
        identifier_uri: &str,
    ) -> Self {
        Self {
            display_name: display_name.to_owned(),
            identifier_uris: vec![identifier_uri.to_owned()],
            ..Self::empty(app_id, id)
        }
    }

    /// Returns a copy with the changes in `spec`, and leaves `self` as it is.
    pub(crate) fn updated(
        &self,
        spec: ApplicationSpec,
        generator: &mut Generator,
    ) -> Result<Self, ControlError> {
        refuse_change("appId", spec.app_id, self.app_id.0)?;
        refuse_change("id", spec.id, self.id.0)?;
        let mut application = self.clone();
        application.apply(spec, generator)?;
        Ok(application)
    }

    fn apply(
        &mut self,
        spec: ApplicationSpec,
        generator: &mut Generator,
    ) -> Result<(), ControlError> {
        spec.display_name.apply_to(&mut self.display_name);
        spec.identifier_uris.apply_to(&mut self.identifier_uris);
        validate_identifier_uris(&self.identifier_uris)?;
        spec.sign_in_audience.apply_to(&mut self.sign_in_audience);
        match spec.password_credentials {
            Property::Absent => {}
            Property::Null => self.password_credentials.clear(),
            Property::Set(credentials) => {
                self.password_credentials =
                    each("passwordCredentials", credentials, |Object(credential)| {
                        PasswordCredential::from_spec(credential, generator)
                    })?;
            }
        }
        match spec.key_credentials {
            Property::Absent => {}
            Property::Null => self.key_credentials.clear(),
            Property::Set(credentials) => {
                self.key_credentials =
                    each("keyCredentials", credentials, |Object(credential)| {
                        KeyCredential::from_spec(&credential)
                    })?;
                validate_key_credentials(&self.key_credentials)?;
            }
        }
        match spec.api {
            Property::Absent => {}
            Property::Null => self.token_version = TokenVersion::default(),
            Property::Set(Object(api)) => match api.requested_access_token_version {
                Property::Absent => {}
                Property::Null | Property::Set(1) => self.token_version = TokenVersion::V1,
                Property::Set(2) => self.token_version = TokenVersion::V2,
                Property::Set(_) => {
                    return Err(ControlError::invalid(
                        "api.requestedAccessTokenVersion",
                        "expected 1, 2, or null",
                    ));
                }
            },
        }
        match spec.app_roles {
            Property::Absent => {}
            Property::Null => self.set_app_roles(Vec::new())?,
            Property::Set(roles) => {
                let roles = each("appRoles", roles, |Object(role)| {
                    AppRole::from_spec(role, generator)
                })?;
                self.set_app_roles(roles)?;
            }
        }
        match spec.optional_claims {
            Property::Absent => {}
            Property::Null => self.optional_access_token_claims.clear(),
            Property::Set(Object(claims)) => match claims.access_token {
                Property::Absent => {}
                Property::Null => self.optional_access_token_claims.clear(),
                Property::Set(claims) => {
                    self.optional_access_token_claims =
                        claims.into_iter().map(|Object(claim)| claim).collect();
                }
            },
        }
        spec.access_token_lifetime_seconds
            .apply_to_option(&mut self.token_lifetime_seconds);
        if self
            .token_lifetime_seconds
            .is_some_and(|seconds| !TOKEN_LIFETIME_SECONDS.contains(&seconds))
        {
            return Err(ControlError::invalid(
                "accessTokenLifetimeSeconds",
                "expected a number from 600 to 86399, or null",
            ));
        }
        Ok(())
    }

    fn set_app_roles(&mut self, roles: Vec<AppRole>) -> Result<(), ControlError> {
        validate_app_roles(&roles)?;
        self.roles_for_applications = roles
            .iter()
            .filter(|role| role.allowed_member_types.contains(&MemberType::Application))
            .map(|role| role.id)
            .collect();
        self.app_roles = roles;
        Ok(())
    }

    /// Whether the app role `id` exists and can be assigned to an application.
    pub(crate) fn has_role_for_applications(&self, id: RoleId) -> bool {
        self.roles_for_applications.contains(&id)
    }

    pub(crate) fn check_secret(&self, sent: &str, now: UnixTime) -> SecretCheck {
        if self.password_credentials.is_empty() && self.key_credentials.is_empty() {
            return SecretCheck::NothingConfigured;
        }
        let mut check = SecretCheck::Wrong;
        for credential in &self.password_credentials {
            if credential.secret.matches(sent) {
                if credential.end.is_none_or(|end| now < end) {
                    return SecretCheck::Valid;
                }
                check = SecretCheck::Expired;
            }
        }
        check
    }

    /// The certificate with all of `thumbprints`, if it can be used at the real
    /// time `real`.
    pub(crate) fn certificate(
        &self,
        thumbprints: &[Thumbprint],
        real: UnixTime,
    ) -> Option<&ClientCertificate> {
        self.key_credentials
            .iter()
            .filter(|credential| credential.end.is_none_or(|end| real < end))
            .map(|credential| &credential.certificate)
            .filter(|certificate| certificate.is_in_date(real))
            .find(|certificate| thumbprints.iter().all(|sent| certificate.has(*sent)))
    }

    pub(crate) fn wants_claim(&self, name: OptionalClaimName) -> bool {
        self.optional_access_token_claims
            .iter()
            .any(|claim| claim.name == name)
    }

    pub(crate) fn view(&self, secrets: Secrets) -> ApplicationView<'_> {
        ApplicationView {
            app_id: self.app_id,
            id: self.id,
            display_name: &self.display_name,
            identifier_uris: &self.identifier_uris,
            sign_in_audience: self.sign_in_audience,
            password_credentials: self
                .password_credentials
                .iter()
                .map(|credential| PasswordCredentialView {
                    secret_text: match secrets {
                        Secrets::Shown => Some(credential.secret.reveal()),
                        Secrets::Hidden => None,
                    },
                    end_date_time: credential.end.map(UnixTime::to_rfc3339),
                })
                .collect(),
            key_credentials: self
                .key_credentials
                .iter()
                .map(|credential| {
                    let [x5t, x5t_s256] = credential.certificate.thumbprints();
                    KeyCredentialView {
                        x5t,
                        x5t_s256,
                        end_date_time: credential.end.map(UnixTime::to_rfc3339),
                    }
                })
                .collect(),
            api: ApiView {
                requested_access_token_version: match self.token_version {
                    TokenVersion::V1 => 1,
                    TokenVersion::V2 => 2,
                },
            },
            app_roles: &self.app_roles,
            optional_claims: OptionalClaimsView {
                access_token: &self.optional_access_token_claims,
            },
            access_token_lifetime_seconds: self.token_lifetime_seconds,
        }
    }
}

impl ApplicationSpec {
    /// Whether the change sets new credentials, so that its response may show
    /// them.
    pub(crate) fn sets_credentials(&self) -> bool {
        matches!(self.password_credentials, Property::Set(_))
    }
}

impl PasswordCredential {
    fn from_spec(
        spec: PasswordCredentialSpec,
        generator: &mut Generator,
    ) -> Result<Self, ControlError> {
        let secret = spec
            .secret_text
            .unwrap_or_else(|| Secret::new(generator.text::<30>()));
        if secret.is_empty() {
            return Err(ControlError::invalid("secretText", "expected text"));
        }
        Ok(Self {
            secret,
            end: parse_end(spec.end_date_time.as_deref())?,
        })
    }
}

impl KeyCredential {
    fn from_spec(spec: &KeyCredentialSpec) -> Result<Self, ControlError> {
        Ok(Self {
            certificate: ClientCertificate::parse(spec.key.reveal())
                .map_err(|reason| ControlError::invalid("key", reason))?,
            end: parse_end(spec.end_date_time.as_deref())?,
        })
    }
}

fn parse_end(text: Option<&str>) -> Result<Option<UnixTime>, ControlError> {
    text.map(|text| {
        UnixTime::parse_rfc3339(text).ok_or_else(|| {
            ControlError::invalid(
                "endDateTime",
                "expected a time such as 2026-12-24T20:22:05Z",
            )
        })
    })
    .transpose()
}

fn validate_key_credentials(credentials: &[KeyCredential]) -> Result<(), ControlError> {
    let mut seen = HashSet::new();
    for (index, credential) in credentials.iter().enumerate() {
        if !seen.insert(credential.certificate.id()) {
            return Err(ControlError::conflict(
                format!("keyCredentials[{index}].key"),
                "the certificate appears twice",
            ));
        }
    }
    Ok(())
}

impl AppRole {
    fn from_spec(spec: AppRoleSpec, generator: &mut Generator) -> Result<Self, ControlError> {
        if spec.value.is_empty() || spec.value.contains(char::is_whitespace) {
            return Err(ControlError::invalid(
                "value",
                "expected text without spaces",
            ));
        }
        if spec.is_enabled == Some(false) {
            return Err(ControlError::invalid(
                "isEnabled",
                "expected true, because disabled roles are not emulated",
            ));
        }
        let allowed_member_types = spec
            .allowed_member_types
            .unwrap_or_else(|| vec![MemberType::User, MemberType::Application]);
        if allowed_member_types.is_empty() {
            return Err(ControlError::invalid(
                "allowedMemberTypes",
                "expected at least one of `User` and `Application`",
            ));
        }
        Ok(Self {
            id: RoleId(spec.id.unwrap_or_else(|| generator.guid())),
            value: spec.value,
            display_name: spec.display_name.unwrap_or_default(),
            description: spec.description.unwrap_or_default(),
            allowed_member_types,
            is_enabled: true,
        })
    }
}

fn validate_identifier_uris(uris: &[String]) -> Result<(), ControlError> {
    let mut seen = HashSet::new();
    for (index, uri) in uris.iter().enumerate() {
        let field = format!("identifierUris[{index}]");
        let has_scheme = uri
            .split_once(':')
            .is_some_and(|(scheme, rest)| !scheme.is_empty() && !rest.is_empty());
        if !has_scheme || uri.contains(char::is_whitespace) {
            return Err(ControlError::invalid(
                field,
                "expected a URI such as api://orders",
            ));
        }
        if !seen.insert(uri) {
            return Err(ControlError::conflict(field, "the URI appears twice"));
        }
    }
    Ok(())
}

fn validate_app_roles(roles: &[AppRole]) -> Result<(), ControlError> {
    let mut ids = HashSet::new();
    let mut values = HashSet::new();
    for (index, role) in roles.iter().enumerate() {
        let field = if !ids.insert(role.id) {
            "id"
        } else if !values.insert(&role.value) {
            "value"
        } else {
            continue;
        };
        return Err(ControlError::conflict(
            format!("appRoles[{index}].{field}"),
            "another role of the application has it",
        ));
    }
    Ok(())
}

/// Converts every item of the array `field`, and names the item at fault.
fn each<S, T>(
    field: &str,
    specs: Vec<S>,
    mut convert: impl FnMut(S) -> Result<T, ControlError>,
) -> Result<Vec<T>, ControlError> {
    specs
        .into_iter()
        .enumerate()
        .map(|(index, spec)| {
            convert(spec).map_err(|error| error.within(&format!("{field}[{index}]")))
        })
        .collect()
}

/// Refuses an identifier in a change unless it repeats the current one.
fn refuse_change(field: &str, sent: Option<Guid>, current: Guid) -> Result<(), ControlError> {
    if sent.is_none_or(|sent| sent == current) {
        Ok(())
    } else {
        Err(ControlError::invalid(field, "the identifier cannot change"))
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ApplicationView<'a> {
    app_id: ClientId,
    id: ObjectId,
    display_name: &'a str,
    identifier_uris: &'a [String],
    sign_in_audience: SignInAudience,
    password_credentials: Vec<PasswordCredentialView<'a>>,
    key_credentials: Vec<KeyCredentialView>,
    api: ApiView,
    app_roles: &'a [AppRole],
    optional_claims: OptionalClaimsView<'a>,
    access_token_lifetime_seconds: Option<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PasswordCredentialView<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_text: Option<&'a str>,
    end_date_time: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KeyCredentialView {
    x5t: String,
    #[serde(rename = "x5t#S256")]
    x5t_s256: String,
    end_date_time: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApiView {
    requested_access_token_version: u8,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OptionalClaimsView<'a> {
    access_token: &'a [OptionalClaim],
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub(crate) struct ServicePrincipalSpec {
    pub(crate) app_id: Option<Guid>,
    id: Option<Guid>,
    app_role_assignment_required: Property<bool>,
}

/// The presence of an application in the tenant, which role assignments and
/// tokens refer to.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ServicePrincipal {
    pub(crate) app_id: ClientId,
    pub(crate) id: ObjectId,
    pub(crate) app_role_assignment_required: bool,
}

impl ServicePrincipalSpec {
    pub(crate) fn for_app(app_id: ClientId) -> Self {
        Self {
            app_id: Some(app_id.0),
            ..Self::default()
        }
    }
}

impl ServicePrincipal {
    pub(crate) fn from_spec(
        app_id: ClientId,
        spec: &ServicePrincipalSpec,
        generator: &mut Generator,
    ) -> Self {
        let mut required = false;
        spec.app_role_assignment_required.apply_to(&mut required);
        Self {
            app_id,
            id: ObjectId(spec.id.unwrap_or_else(|| generator.guid())),
            app_role_assignment_required: required,
        }
    }

    pub(crate) fn apply(&mut self, spec: &ServicePrincipalSpec) -> Result<(), ControlError> {
        refuse_change("appId", spec.app_id, self.app_id.0)?;
        refuse_change("id", spec.id, self.id.0)?;
        spec.app_role_assignment_required
            .apply_to(&mut self.app_role_assignment_required);
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct AppRoleAssignmentSpec {
    pub(crate) id: Option<Guid>,
    pub(crate) principal_id: Guid,
    pub(crate) resource_id: Guid,
    pub(crate) app_role_id: Guid,
}

/// An app role of a resource that is assigned to a principal.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AppRoleAssignment {
    pub(crate) id: ObjectId,
    pub(crate) principal_id: ObjectId,
    pub(crate) resource_id: ObjectId,
    pub(crate) app_role_id: RoleId,
}

impl AppRoleAssignment {
    /// What no two assignments share.
    pub(crate) fn key(&self) -> (ObjectId, ObjectId, RoleId) {
        (self.principal_id, self.resource_id, self.app_role_id)
    }
}
