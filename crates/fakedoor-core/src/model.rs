//! The directory objects of a tenant: their JSON input, their validated form,
//! and their JSON output.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use serde::de::IntoDeserializer;
use serde::{Deserialize, Deserializer, Serialize};

use crate::certificate::{ClientCertificate, Thumbprint};
use crate::claims_mapping::{ClaimsMappingPolicy, PolicySpec};
use crate::client_auth::ClientAuthentication;
use crate::control::{ControlError, Object, Property};
use crate::entropy::Generator;
use crate::error::Aadsts;
use crate::extension::ExtensionName;
use crate::graph_permission::{ApplicationGraphPermission, GraphPermissions};
use crate::id::{ClientId, Guid, ObjectId, RoleId, ScopeId};
use crate::lifetime::{Lifetime, SentTimes, check_creation, parse_time};
use crate::permission::{
    MICROSOFT_GRAPH, PermissionScope, PermissionScopeSpec, PreAuthorizedApplication,
    RequiredResourceAccess, RequiredResourceAccessSpec, validate_scopes,
};
use crate::redirect_uri::{Platform, PlatformSpec, RedirectUris};
use crate::secret::Secret;
use crate::time::UnixTime;

/// The Application ID URI of Microsoft Graph.
pub(crate) const GRAPH_URI: &str = "https://graph.microsoft.com";

/// The number of characters of a secret that its hint shows.
const HINT_LENGTH: usize = 3;

/// The number of characters after which the name of a certificate is cut.
const LONGEST_CERTIFICATE_NAME: usize = 90;

/// The most extensions that an application can ask for.
const MOST_EXTENSION_CLAIMS: usize = 10;

const TOKEN_LIFETIME_SECONDS: std::ops::RangeInclusive<u32> = 600..=86_399;

/// The client secrets of an application that a response may show.
pub(crate) enum Secrets {
    Hidden,
    /// All but those whose credentials have these IDs, which existed before.
    New(Vec<Guid>),
}

impl Secrets {
    fn show(&self, key_id: Guid) -> bool {
        match self {
            Self::Hidden => false,
            Self::New(kept) => !kept.contains(&key_id),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub(crate) struct ApplicationSpec {
    pub(crate) app_id: Option<Guid>,
    pub(crate) id: Option<Guid>,
    display_name: Property<String>,
    identifier_uris: Property<Vec<String>>,
    sign_in_audience: Property<SignInAudience>,
    password_credentials: Property<Vec<Object<PasswordCredentialSpec>>>,
    key_credentials: Property<Vec<Object<KeyCredentialSpec>>>,
    web: Property<Object<PlatformSpec>>,
    public_client: Property<Object<PlatformSpec>>,
    spa: Property<Object<PlatformSpec>>,
    required_resource_access: Property<Vec<Object<RequiredResourceAccessSpec>>>,
    api: Property<Object<ApiSpec>>,
    app_roles: Property<Vec<Object<AppRoleSpec>>>,
    group_membership_claims: Property<GroupMembershipClaims>,
    optional_claims: Property<Object<OptionalClaimsSpec>>,
    access_token_lifetime_seconds: Property<u32>,
    auto_approve_user: Property<String>,
    owners: Property<Vec<Guid>>,
    created_date_time: Property<String>,
    deleted_date_time: Property<String>,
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
    key_id: Option<Guid>,
    secret_text: Option<Secret>,
    display_name: Option<String>,
    hint: Option<Secret>,
    start_date_time: Option<String>,
    end_date_time: Option<String>,
}

/// The certificate is not secret, but a private key could be sent in its place
/// by mistake.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct KeyCredentialSpec {
    key: Option<Secret>,
    x5t: Option<String>,
    #[serde(rename = "x5t#S256")]
    x5t_s256: Option<String>,
    display_name: Option<String>,
    start_date_time: Option<String>,
    end_date_time: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
struct ApiSpec {
    requested_access_token_version: Property<u8>,
    #[serde(rename = "oauth2PermissionScopes")]
    permission_scopes: Property<Vec<Object<PermissionScopeSpec>>>,
    pre_authorized_applications: Property<Vec<Object<PreAuthorizedApplication>>>,
    accept_mapped_claims: Property<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
struct OptionalClaimsSpec {
    access_token: Property<Vec<Object<OptionalClaim<AccessTokenClaim>>>>,
    id_token: Property<Vec<Object<OptionalClaim<IdTokenClaim>>>>,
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
pub(crate) enum MemberType {
    /// A user or a group.
    User,
    Application,
}

/// The claims that an application can ask for in access tokens to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AccessTokenClaim {
    Email,
    FamilyName,
    GivenName,
    Idtyp,
    Ipaddr,
    Upn,
    XmsCc,
    XmsEdov,
}

/// The claims that an application can ask for in ID tokens to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum IdTokenClaim {
    AuthTime,
    Email,
    FamilyName,
    GivenName,
    Ipaddr,
    LoginHint,
    Sid,
    Upn,
    XmsEdov,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum AdditionalProperty {
    /// Puts `idtyp` into the tokens of users too.
    IncludeUserToken,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct OptionalClaim<N> {
    name: ClaimName<N>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<ClaimSource>,
    /// Shown again without an effect.
    #[serde(
        default,
        deserialize_with = "false_if_null",
        skip_serializing_if = "std::ops::Not::not"
    )]
    essential: bool,
    #[serde(default = "Vec::new", skip_serializing_if = "Vec::is_empty")]
    additional_properties: Vec<AdditionalProperty>,
}

fn false_if_null<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

/// Where the value of an extension comes from.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum ClaimSource {
    User,
}

/// The name of an optional claim, of which `N` has those that are no extension.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
enum ClaimName<N> {
    Known(N),
    Extension(ExtensionName),
}

impl<'de, N: Deserialize<'de>> Deserialize<'de> for ClaimName<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        match ExtensionName::recognize(&text)? {
            Some(name) => Ok(Self::Extension(name)),
            None => N::deserialize(text.into_deserializer()).map(Self::Known),
        }
    }
}

impl<N> OptionalClaim<N> {
    fn extension(&self) -> Option<&ExtensionName> {
        match &self.name {
            ClaimName::Extension(name) => Some(name),
            ClaimName::Known(_) => None,
        }
    }

    /// Checks the claim, for which `application` asks, and adds it to
    /// `extensions` if it is one.
    fn check<'a>(
        &'a self,
        application: ClientId,
        has_property: bool,
        extensions: &mut BTreeSet<&'a ExtensionName>,
    ) -> Result<(), ControlError> {
        if !has_property && !self.additional_properties.is_empty() {
            return Err(ControlError::invalid(
                "additionalProperties",
                "expected none, because only idtyp in an access token has one",
            ));
        }
        let Some(name) = self.extension() else {
            return match self.source {
                None => Ok(()),
                Some(ClaimSource::User) => Err(ControlError::invalid(
                    "source",
                    "expected null, because the claim is no extension",
                )),
            };
        };
        if self.source.is_none() {
            return Err(ControlError::invalid(
                "source",
                "expected `user`, because the claim is an extension",
            ));
        }
        if !name.belongs_to(application) {
            return Err(ControlError::invalid(
                "name",
                "expected an extension of the application itself",
            ));
        }
        extensions.insert(name);
        if extensions.len() > MOST_EXTENSION_CLAIMS {
            return Err(ControlError::invalid(
                "name",
                format!("an application has at most {MOST_EXTENSION_CLAIMS} extensions as claims"),
            ));
        }
        Ok(())
    }
}

/// The version of the access tokens that an application accepts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum TokenVersion {
    #[default]
    V1,
    V2,
}

/// The groups that the tokens for an application show.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) enum GroupMembershipClaims {
    #[default]
    None,
    SecurityGroup,
    /// The groups that are assigned to the application.
    ApplicationGroup,
    /// The same as [`GroupMembershipClaims::SecurityGroup`], because every
    /// group of a tenant is a security group.
    All,
}

#[derive(Clone, Debug)]
struct PasswordCredential {
    key_id: Guid,
    secret: Secret,
    display_name: Option<String>,
    start: UnixTime,
    end: Option<UnixTime>,
}

#[derive(Clone, Debug)]
struct KeyCredential {
    certificate: ClientCertificate,
    display_name: Option<String>,
    start: UnixTime,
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
    pub(crate) redirect_uris: RedirectUris,
    pub(crate) required_resource_access: Vec<RequiredResourceAccess>,
    pub(crate) token_version: TokenVersion,
    pub(crate) permission_scopes: Arc<[PermissionScope]>,
    pre_authorized_applications: Vec<PreAuthorizedApplication>,
    /// Whether a claims mapping policy can apply without a signing key of the
    /// application's own.
    pub(crate) accepts_mapped_claims: bool,
    pub(crate) app_roles: Arc<[AppRole]>,
    assignable_roles: Arc<HashSet<(RoleId, MemberType)>>,
    pub(crate) group_membership_claims: GroupMembershipClaims,
    optional_access_token_claims: Vec<OptionalClaim<AccessTokenClaim>>,
    optional_id_token_claims: Vec<OptionalClaim<IdTokenClaim>>,
    pub(crate) token_lifetime_seconds: Option<u32>,
    /// The user whom the authorize endpoint signs in without a page.
    pub(crate) auto_approve_user: Option<ObjectId>,
    pub(crate) lifetime: Lifetime,
}

impl Application {
    pub(crate) fn from_spec(
        app_id: ClientId,
        id: ObjectId,
        mut spec: ApplicationSpec,
        generator: &mut Generator,
        now: UnixTime,
    ) -> Result<Self, ControlError> {
        spec.take_times().check_new()?;
        let mut application = Self::empty(app_id, id, now);
        application.apply(spec, generator, now)?;
        Ok(application)
    }

    fn empty(app_id: ClientId, id: ObjectId, created: UnixTime) -> Self {
        Self {
            app_id,
            id,
            display_name: String::new(),
            identifier_uris: Vec::new(),
            sign_in_audience: SignInAudience::default(),
            password_credentials: Vec::new(),
            key_credentials: Vec::new(),
            redirect_uris: RedirectUris::default(),
            required_resource_access: Vec::new(),
            token_version: TokenVersion::default(),
            permission_scopes: Arc::default(),
            pre_authorized_applications: Vec::new(),
            accepts_mapped_claims: false,
            app_roles: Arc::default(),
            assignable_roles: Arc::default(),
            group_membership_claims: GroupMembershipClaims::default(),
            optional_access_token_claims: Vec::new(),
            optional_id_token_claims: Vec::new(),
            token_lifetime_seconds: None,
            auto_approve_user: None,
            lifetime: Lifetime::new(created),
        }
    }

    /// Microsoft Graph, which exists outside the tenant.
    pub(crate) fn graph(
        app_id: ClientId,
        id: ObjectId,
        permissions: &GraphPermissions,
        created: UnixTime,
    ) -> Self {
        Self {
            display_name: "Microsoft Graph".to_owned(),
            identifier_uris: vec![GRAPH_URI.to_owned()],
            permission_scopes: permissions.scopes(),
            app_roles: permissions.roles(),
            assignable_roles: permissions.assignable_roles(),
            ..Self::empty(app_id, id, created)
        }
    }

    /// Returns a copy with the changes in `spec`, and leaves `self` as it is.
    pub(crate) fn updated(
        &self,
        mut spec: ApplicationSpec,
        generator: &mut Generator,
        now: UnixTime,
    ) -> Result<Self, ControlError> {
        refuse_change("appId", spec.app_id, self.app_id.0)?;
        refuse_change("id", spec.id, self.id.0)?;
        self.lifetime.refuse_change(&spec.take_times())?;
        let mut application = self.clone();
        application.apply(spec, generator, now)?;
        Ok(application)
    }

    fn apply(
        &mut self,
        spec: ApplicationSpec,
        generator: &mut Generator,
        now: UnixTime,
    ) -> Result<(), ControlError> {
        spec.display_name.apply_to(&mut self.display_name);
        spec.identifier_uris.apply_to(&mut self.identifier_uris);
        validate_identifier_uris(&self.identifier_uris)?;
        spec.sign_in_audience.apply_to(&mut self.sign_in_audience);
        match spec.password_credentials {
            Property::Absent => {}
            Property::Null => self.password_credentials.clear(),
            Property::Set(credentials) => {
                let current = std::mem::take(&mut self.password_credentials);
                self.password_credentials =
                    each("passwordCredentials", credentials, |Object(credential)| {
                        PasswordCredential::from_spec(credential, &current, generator, now)
                    })?;
                validate_password_credentials(&self.password_credentials)?;
            }
        }
        match spec.key_credentials {
            Property::Absent => {}
            Property::Null => self.key_credentials.clear(),
            Property::Set(credentials) => {
                let current = std::mem::take(&mut self.key_credentials);
                self.key_credentials =
                    each("keyCredentials", credentials, |Object(credential)| {
                        KeyCredential::from_spec(credential, &current, now)
                    })?;
                validate_key_credentials(&self.key_credentials)?;
            }
        }
        self.redirect_uris.apply(Platform::Web, spec.web)?;
        self.redirect_uris
            .apply(Platform::PublicClient, spec.public_client)?;
        self.redirect_uris.apply(Platform::Spa, spec.spa)?;
        self.redirect_uris.check()?;
        match spec.required_resource_access {
            Property::Absent => {}
            Property::Null => self.required_resource_access.clear(),
            Property::Set(accesses) => {
                self.required_resource_access =
                    each("requiredResourceAccess", accesses, |Object(access)| {
                        RequiredResourceAccess::from_spec(access)
                    })?;
            }
        }
        match spec.api {
            Property::Absent => {}
            Property::Null => self.apply_api(
                ApiSpec {
                    requested_access_token_version: Property::Null,
                    permission_scopes: Property::Null,
                    pre_authorized_applications: Property::Null,
                    accept_mapped_claims: Property::Null,
                },
                generator,
            )?,
            Property::Set(Object(api)) => self.apply_api(api, generator)?,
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
        spec.group_membership_claims
            .apply_to(&mut self.group_membership_claims);
        match spec.optional_claims {
            Property::Absent => {}
            Property::Null => {
                self.optional_access_token_claims.clear();
                self.optional_id_token_claims.clear();
            }
            Property::Set(Object(claims)) => {
                replace_all(&mut self.optional_access_token_claims, claims.access_token);
                replace_all(&mut self.optional_id_token_claims, claims.id_token);
                self.check_optional_claims()?;
            }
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

    fn apply_api(&mut self, spec: ApiSpec, generator: &mut Generator) -> Result<(), ControlError> {
        spec.accept_mapped_claims
            .apply_to(&mut self.accepts_mapped_claims);
        match spec.requested_access_token_version {
            Property::Absent => {}
            Property::Null | Property::Set(1) => self.token_version = TokenVersion::V1,
            Property::Set(2) => self.token_version = TokenVersion::V2,
            Property::Set(_) => {
                return Err(ControlError::invalid(
                    "api.requestedAccessTokenVersion",
                    "expected 1, 2, or null",
                ));
            }
        }
        match spec.permission_scopes {
            Property::Absent => {}
            Property::Null => self.permission_scopes = Arc::default(),
            Property::Set(scopes) => {
                self.permission_scopes =
                    each("api.oauth2PermissionScopes", scopes, |Object(scope)| {
                        PermissionScope::from_spec(scope, generator)
                    })?
                    .into();
                validate_scopes(&self.permission_scopes)?;
            }
        }
        replace_all(
            &mut self.pre_authorized_applications,
            spec.pre_authorized_applications,
        );
        let known: HashSet<_> = self
            .permission_scopes
            .iter()
            .map(|scope| scope.id)
            .collect();
        for (index, client) in self.pre_authorized_applications.iter().enumerate() {
            let mut ids = client.delegated_permission_ids.iter();
            if let Some(position) = ids.position(|id| !known.contains(&ScopeId(*id))) {
                return Err(ControlError::invalid(
                    format!(
                        "api.preAuthorizedApplications[{index}].delegatedPermissionIds[{position}]"
                    ),
                    "the application has no scope with this ID",
                ));
            }
        }
        Ok(())
    }

    fn check_optional_claims(&self) -> Result<(), ControlError> {
        let mut extensions = BTreeSet::new();
        for (index, claim) in self.optional_access_token_claims.iter().enumerate() {
            let has_property = claim.name == ClaimName::Known(AccessTokenClaim::Idtyp);
            claim
                .check(self.app_id, has_property, &mut extensions)
                .map_err(|error| error.within(&format!("optionalClaims.accessToken[{index}]")))?;
        }
        for (index, claim) in self.optional_id_token_claims.iter().enumerate() {
            claim
                .check(self.app_id, false, &mut extensions)
                .map_err(|error| error.within(&format!("optionalClaims.idToken[{index}]")))?;
        }
        Ok(())
    }

    fn set_app_roles(&mut self, roles: Vec<AppRole>) -> Result<(), ControlError> {
        validate_app_roles(&roles)?;
        let assignable_roles = roles
            .iter()
            .flat_map(|role| {
                role.allowed_member_types
                    .iter()
                    .map(|kind| (role.id, *kind))
            })
            .collect();
        self.assignable_roles = Arc::new(assignable_roles);
        self.app_roles = roles.into();
        Ok(())
    }

    /// Whether the app role `id` exists and can be assigned to `member`.
    ///
    /// An application without roles has the default role for every kind of
    /// member. It gives access and no value in a token.
    pub(crate) fn has_role_for(&self, member: MemberType, id: RoleId) -> bool {
        self.assignable_roles.contains(&(id, member))
            || (id == RoleId::DEFAULT && self.app_roles.is_empty())
    }

    /// The scope whose value is `value`.
    pub(crate) fn permission_scope(&self, value: &str) -> Option<&PermissionScope> {
        self.permission_scopes
            .iter()
            .find(|scope| scope.value == value)
    }

    /// The scopes that `client` has without consent.
    pub(crate) fn pre_authorized_scopes(
        &self,
        client: ClientId,
    ) -> impl Iterator<Item = &PermissionScope> {
        let ids: HashSet<_> = self
            .pre_authorized_applications
            .iter()
            .filter(|application| application.app_id == client.0)
            .flat_map(|application| &application.delegated_permission_ids)
            .collect();
        self.permission_scopes
            .iter()
            .filter(move |scope| ids.contains(&scope.id.0))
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

    pub(crate) fn has_identifier_uri(&self, uri: &str) -> bool {
        self.identifier_uris.iter().any(|known| known == uri)
    }

    /// How the application authenticates with what it has: a secret, else a
    /// certificate, else nothing.
    pub(crate) const fn usual_authentication(&self) -> ClientAuthentication {
        if !self.password_credentials.is_empty() {
            ClientAuthentication::Secret
        } else if !self.key_credentials.is_empty() {
            ClientAuthentication::Assertion
        } else {
            ClientAuthentication::Public
        }
    }

    /// Whether access tokens to the application have the claim `name`.
    pub(crate) fn wants_claim(&self, name: AccessTokenClaim) -> bool {
        self.optional_access_token_claims
            .iter()
            .any(|claim| claim.name == ClaimName::Known(name))
    }

    /// Whether `idtyp` is also in access tokens of users.
    pub(crate) fn wants_idtyp_of_users(&self) -> bool {
        self.optional_access_token_claims.iter().any(|claim| {
            claim.name == ClaimName::Known(AccessTokenClaim::Idtyp)
                && !claim.additional_properties.is_empty()
        })
    }

    /// Whether ID tokens to the application have the claim `name`.
    pub(crate) fn wants_id_token_claim(&self, name: IdTokenClaim) -> bool {
        self.optional_id_token_claims
            .iter()
            .any(|claim| claim.name == ClaimName::Known(name))
    }

    /// The extensions that access tokens to the application show.
    pub(crate) fn access_token_extensions(&self) -> impl Iterator<Item = &ExtensionName> {
        let claims = self.optional_access_token_claims.iter();
        claims.filter_map(OptionalClaim::extension)
    }

    /// The extensions that ID tokens to the application show.
    pub(crate) fn id_token_extensions(&self) -> impl Iterator<Item = &ExtensionName> {
        let claims = self.optional_id_token_claims.iter();
        claims.filter_map(OptionalClaim::extension)
    }

    /// The claim `aud` of an access token for which the request named the
    /// application with `identifier`.
    pub(crate) fn audience(&self, identifier: &str) -> String {
        match self.token_version {
            TokenVersion::V1 => identifier.to_owned(),
            TokenVersion::V2 => self.app_id.to_string(),
        }
    }

    pub(crate) fn view(&self, secrets: &Secrets, owners: Vec<ObjectId>) -> ApplicationView<'_> {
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
                    key_id: credential.key_id,
                    secret_text: secrets
                        .show(credential.key_id)
                        .then(|| credential.secret.reveal()),
                    display_name: credential.display_name.as_deref(),
                    hint: credential.hint(),
                    start_date_time: credential.start,
                    end_date_time: credential.end,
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
                        display_name: credential.display_name.as_deref(),
                        start_date_time: credential.start,
                        end_date_time: credential.end,
                    }
                })
                .collect(),
            redirect_uris: &self.redirect_uris,
            required_resource_access: &self.required_resource_access,
            api: ApiView {
                requested_access_token_version: match self.token_version {
                    TokenVersion::V1 => 1,
                    TokenVersion::V2 => 2,
                },
                permission_scopes: &self.permission_scopes,
                pre_authorized_applications: &self.pre_authorized_applications,
                accept_mapped_claims: self.accepts_mapped_claims,
            },
            app_roles: &self.app_roles,
            group_membership_claims: self.group_membership_claims,
            optional_claims: OptionalClaimsView {
                access_token: &self.optional_access_token_claims,
                id_token: &self.optional_id_token_claims,
            },
            access_token_lifetime_seconds: self.token_lifetime_seconds,
            auto_approve_user: self.auto_approve_user,
            owners,
            lifetime: self.lifetime,
        }
    }
}

impl ApplicationSpec {
    /// The secrets that the change creates, which its response may show.
    pub(crate) fn new_secrets(&self) -> Secrets {
        let Property::Set(credentials) = &self.password_credentials else {
            return Secrets::Hidden;
        };
        let kept = credentials
            .iter()
            .filter(|Object(credential)| credential.secret_text.is_none())
            .filter_map(|Object(credential)| credential.key_id);
        Secrets::New(kept.collect())
    }

    /// Takes the name of the user for auto-approve out, because only the
    /// tenant can find the user.
    pub(crate) fn take_auto_approve_user(&mut self) -> Property<String> {
        std::mem::take(&mut self.auto_approve_user)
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

impl PasswordCredential {
    /// A credential with a new secret, or with the secret of the credential in
    /// `current` that `spec` names by its ID alone. A `hint` beside a new secret
    /// is ignored, because a client that read the earlier one sends it back.
    fn from_spec(
        spec: PasswordCredentialSpec,
        current: &[Self],
        generator: &mut Generator,
        now: UnixTime,
    ) -> Result<Self, ControlError> {
        let known = spec
            .key_id
            .and_then(|id| current.iter().find(|credential| credential.key_id == id));
        let sends_secret = spec.secret_text.is_some();
        let keeps_secret = !sends_secret && spec.key_id.is_some();
        let secret = match (spec.secret_text, known) {
            (Some(secret), _) if secret.is_empty() => {
                return Err(ControlError::invalid("secretText", "expected text"));
            }
            (Some(secret), _) => secret,
            (None, Some(known)) => known.secret.clone(),
            (None, None) if keeps_secret => {
                return Err(ControlError::invalid(
                    "keyId",
                    "the application has no secret with this ID, and secretText is absent",
                ));
            }
            (None, None) => Secret::new(generator.text::<30>()),
        };
        let kept = known
            .filter(|_| keeps_secret)
            .map(|credential| credential.start);
        let credential = Self {
            key_id: spec.key_id.unwrap_or_else(|| generator.guid()),
            secret,
            display_name: spec.display_name.filter(|name| !name.is_empty()),
            start: start(spec.start_date_time.as_deref(), kept, now)?,
            end: parse_optional_time("endDateTime", spec.end_date_time.as_deref())?,
        };
        if !sends_secret
            && spec
                .hint
                .is_some_and(|hint| credential.hint() != Some(hint.reveal()))
        {
            return Err(ControlError::invalid(
                "hint",
                "expected the hint of the secret, or none",
            ));
        }
        Ok(credential)
    }

    /// The start of the secret, by which a person recognizes it. A secret that
    /// is no longer than its hint has none, because the hint would reveal it.
    fn hint(&self) -> Option<&str> {
        let secret = self.secret.reveal();
        secret
            .char_indices()
            .nth(HINT_LENGTH)
            .and_then(|(end, _)| secret.get(..end))
    }
}

impl KeyCredential {
    /// A credential with a new certificate, or with the certificate in `current`
    /// that `spec` names by its SHA-256 thumbprint alone.
    fn from_spec(
        spec: KeyCredentialSpec,
        current: &[Self],
        now: UnixTime,
    ) -> Result<Self, ControlError> {
        let certificate = match (&spec.key, &spec.x5t_s256) {
            (Some(key), _) => ClientCertificate::parse(key.reveal())
                .map_err(|reason| ControlError::invalid("key", reason))?,
            (None, Some(thumbprint)) => Thumbprint::sha256(thumbprint)
                .and_then(|sent| {
                    current
                        .iter()
                        .find(|credential| credential.certificate.has(sent))
                })
                .map(|credential| credential.certificate.clone())
                .ok_or_else(|| {
                    ControlError::invalid(
                        "x5t#S256",
                        "the application has no certificate with this thumbprint, and key is absent",
                    )
                })?,
            (None, None) => {
                return Err(ControlError::invalid(
                    "key",
                    "expected a certificate, or the x5t#S256 of one that the application has",
                ));
            }
        };
        let [x5t, x5t_s256] = certificate.thumbprints();
        for (field, sent, actual) in [
            ("x5t", &spec.x5t, x5t),
            ("x5t#S256", &spec.x5t_s256, x5t_s256),
        ] {
            if sent.as_ref().is_some_and(|sent| *sent != actual) {
                return Err(ControlError::invalid(
                    field,
                    "expected the thumbprint of the certificate, or none",
                ));
            }
        }
        let kept = current
            .iter()
            .find(|credential| credential.certificate.thumbprints() == certificate.thumbprints())
            .map(|credential| credential.start);
        let start = start(spec.start_date_time.as_deref(), kept, now)?;
        Ok(Self {
            certificate,
            display_name: spec
                .display_name
                .filter(|name| !name.is_empty())
                .map(|name| name.chars().take(LONGEST_CERTIFICATE_NAME).collect()),
            start,
            end: parse_optional_time("endDateTime", spec.end_date_time.as_deref())?,
        })
    }
}

fn parse_optional_time(field: &str, text: Option<&str>) -> Result<Option<UnixTime>, ControlError> {
    text.map(|text| parse_time(field, text)).transpose()
}

/// The start of a credential, for which a request sent `text`. `kept` is the
/// start of a credential that the request keeps, which cannot change.
///
/// A new credential cannot start later than `now`, so that every credential of
/// an application is valid from the beginning. A kept start is not compared with
/// `now`, because the clock of the computer can have been set back.
fn start(
    text: Option<&str>,
    kept: Option<UnixTime>,
    now: UnixTime,
) -> Result<UnixTime, ControlError> {
    const FIELD: &str = "startDateTime";
    let Some(sent) = parse_optional_time(FIELD, text)? else {
        return Ok(kept.unwrap_or(now));
    };
    if let Some(kept) = kept {
        if sent == kept {
            return Ok(kept);
        }
        return Err(ControlError::invalid(
            FIELD,
            "the start of a credential that stays cannot change",
        ));
    }
    if sent > now {
        return Err(ControlError::invalid(
            FIELD,
            "expected a time that has passed, because later starts are not emulated",
        ));
    }
    Ok(sent)
}

fn validate_password_credentials(credentials: &[PasswordCredential]) -> Result<(), ControlError> {
    let mut ids = HashSet::new();
    for (index, credential) in credentials.iter().enumerate() {
        if !ids.insert(credential.key_id) {
            return Err(ControlError::conflict(
                format!("passwordCredentials[{index}].keyId"),
                "another secret of the application has it",
            ));
        }
    }
    Ok(())
}

fn validate_key_credentials(credentials: &[KeyCredential]) -> Result<(), ControlError> {
    let mut thumbprints = HashSet::new();
    for (index, credential) in credentials.iter().enumerate() {
        if !thumbprints.insert(credential.certificate.thumbprints()) {
            return Err(ControlError::conflict(
                format!("keyCredentials[{index}]"),
                "another entry has the same certificate",
            ));
        }
    }
    Ok(())
}

impl AppRole {
    /// The app role of Microsoft Graph for `permission`.
    pub(crate) fn of_graph(permission: ApplicationGraphPermission) -> Self {
        Self {
            id: RoleId(permission.id),
            value: permission.name,
            display_name: permission.display_name,
            description: permission.description,
            allowed_member_types: vec![MemberType::Application],
            is_enabled: true,
        }
    }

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

/// Replaces the list `target` if the change names it.
fn replace_all<T>(target: &mut Vec<T>, change: Property<Vec<Object<T>>>) {
    match change {
        Property::Absent => {}
        Property::Null => target.clear(),
        Property::Set(items) => *target = items.into_iter().map(|Object(item)| item).collect(),
    }
}

/// Refuses an identifier in a change unless it repeats the current one.
pub(crate) fn refuse_change(
    field: &str,
    sent: Option<Guid>,
    current: Guid,
) -> Result<(), ControlError> {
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
    key_credentials: Vec<KeyCredentialView<'a>>,
    #[serde(flatten)]
    redirect_uris: &'a RedirectUris,
    required_resource_access: &'a [RequiredResourceAccess],
    api: ApiView<'a>,
    app_roles: &'a [AppRole],
    group_membership_claims: GroupMembershipClaims,
    optional_claims: OptionalClaimsView<'a>,
    access_token_lifetime_seconds: Option<u32>,
    auto_approve_user: Option<ObjectId>,
    owners: Vec<ObjectId>,
    #[serde(flatten)]
    lifetime: Lifetime,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PasswordCredentialView<'a> {
    key_id: Guid,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_text: Option<&'a str>,
    display_name: Option<&'a str>,
    hint: Option<&'a str>,
    start_date_time: UnixTime,
    end_date_time: Option<UnixTime>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KeyCredentialView<'a> {
    x5t: String,
    #[serde(rename = "x5t#S256")]
    x5t_s256: String,
    display_name: Option<&'a str>,
    start_date_time: UnixTime,
    end_date_time: Option<UnixTime>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApiView<'a> {
    requested_access_token_version: u8,
    #[serde(rename = "oauth2PermissionScopes")]
    permission_scopes: &'a [PermissionScope],
    pre_authorized_applications: &'a [PreAuthorizedApplication],
    accept_mapped_claims: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OptionalClaimsView<'a> {
    access_token: &'a [OptionalClaim<AccessTokenClaim>],
    id_token: &'a [OptionalClaim<IdTokenClaim>],
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub(crate) struct ServicePrincipalSpec {
    pub(crate) app_id: Option<Guid>,
    pub(crate) id: Option<Guid>,
    account_enabled: Property<bool>,
    app_role_assignment_required: Property<bool>,
    claims_mapping_policies: Property<Vec<Object<PolicySpec>>>,
    owners: Property<Vec<Guid>>,
    created_date_time: Property<String>,
    deleted_date_time: Property<String>,
}

/// The presence of an application in the tenant, which role assignments and
/// tokens refer to.
#[derive(Clone, Debug)]
pub(crate) struct ServicePrincipal {
    pub(crate) app_id: ClientId,
    pub(crate) id: ObjectId,
    pub(crate) app_role_assignment_required: bool,
    /// Whether the application gets tokens, and others get tokens for it.
    pub(crate) account_enabled: bool,
    pub(crate) claims_mapping_policy: Option<ClaimsMappingPolicy>,
    pub(crate) lifetime: Lifetime,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ServicePrincipalView<'a> {
    app_id: ClientId,
    id: ObjectId,
    account_enabled: bool,
    app_role_assignment_required: bool,
    claims_mapping_policies: &'a [ClaimsMappingPolicy],
    owners: Vec<ObjectId>,
    #[serde(flatten)]
    lifetime: Lifetime,
}

impl ServicePrincipalSpec {
    pub(crate) fn for_app(app_id: ClientId) -> Self {
        Self {
            app_id: Some(app_id.0),
            ..Self::default()
        }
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

impl ServicePrincipal {
    pub(crate) fn from_spec(
        app_id: ClientId,
        id: ObjectId,
        mut spec: ServicePrincipalSpec,
        now: UnixTime,
    ) -> Result<Self, ControlError> {
        spec.take_times().check_new()?;
        let mut principal = Self {
            app_id,
            id,
            app_role_assignment_required: false,
            account_enabled: true,
            claims_mapping_policy: None,
            lifetime: Lifetime::new(now),
        };
        principal.apply(spec)?;
        Ok(principal)
    }

    /// Fails if nobody gets a token for the application, which the request names
    /// with `identifier`.
    pub(crate) fn check_enabled(&self, identifier: &str) -> Result<(), Aadsts> {
        if self.account_enabled {
            Ok(())
        } else {
            Err(Aadsts::ResourceDisabled {
                identifier: identifier.to_owned(),
            })
        }
    }

    /// Returns a copy with the changes in `spec`, and leaves `self` as it is.
    pub(crate) fn updated(&self, mut spec: ServicePrincipalSpec) -> Result<Self, ControlError> {
        refuse_change("appId", spec.app_id, self.app_id.0)?;
        refuse_change("id", spec.id, self.id.0)?;
        self.lifetime.refuse_change(&spec.take_times())?;
        let mut principal = self.clone();
        principal.apply(spec)?;
        Ok(principal)
    }

    fn apply(&mut self, spec: ServicePrincipalSpec) -> Result<(), ControlError> {
        spec.app_role_assignment_required
            .apply_to(&mut self.app_role_assignment_required);
        match spec.account_enabled {
            Property::Absent => {}
            Property::Null => self.account_enabled = true,
            Property::Set(enabled) => self.account_enabled = enabled,
        }
        match spec.claims_mapping_policies {
            Property::Absent => {}
            Property::Null => self.claims_mapping_policy = None,
            Property::Set(policies) => {
                const FIELD: &str = "claimsMappingPolicies";
                if policies.len() > 1 {
                    return Err(ControlError::invalid(FIELD, "expected at most one policy"));
                }
                if self.app_id == MICROSOFT_GRAPH && !policies.is_empty() {
                    return Err(ControlError::invalid(
                        FIELD,
                        "expected none, because Microsoft Graph accepts no policy",
                    ));
                }
                self.claims_mapping_policy = each(FIELD, policies, |Object(policy)| {
                    ClaimsMappingPolicy::from_spec(policy)
                })?
                .pop();
            }
        }
        Ok(())
    }

    pub(crate) fn view(&self, owners: Vec<ObjectId>) -> ServicePrincipalView<'_> {
        ServicePrincipalView {
            app_id: self.app_id,
            id: self.id,
            account_enabled: self.account_enabled,
            app_role_assignment_required: self.app_role_assignment_required,
            claims_mapping_policies: self.claims_mapping_policy.as_slice(),
            owners,
            lifetime: self.lifetime,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct AppRoleAssignmentSpec {
    #[serde(default)]
    created_date_time: Property<String>,
    pub(crate) id: Option<Guid>,
    pub(crate) principal_id: Guid,
    pub(crate) resource_id: Guid,
    pub(crate) app_role_id: Guid,
}

impl AppRoleAssignmentSpec {
    /// Fails for a creation time that is no time. Another one has no effect.
    pub(crate) fn check_time(&self) -> Result<(), ControlError> {
        check_creation(&self.created_date_time)
    }
}

/// An app role of a resource that is assigned to a principal.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AppRoleAssignment {
    pub(crate) id: ObjectId,
    pub(crate) principal_id: ObjectId,
    pub(crate) resource_id: ObjectId,
    pub(crate) app_role_id: RoleId,
    #[serde(rename = "createdDateTime")]
    pub(crate) created: UnixTime,
}

impl AppRoleAssignment {
    /// What no two assignments share.
    pub(crate) fn key(&self) -> (ObjectId, ObjectId, RoleId) {
        (self.principal_id, self.resource_id, self.app_role_id)
    }
}
