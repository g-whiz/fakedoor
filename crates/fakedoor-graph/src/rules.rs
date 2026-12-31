//! The options that support each property, and with which operators.
//!
//! Microsoft publishes these facts only as prose and tables for readers, so
//! they are written by hand.

use fakedoor_core::EXTENSION_PREFIX;

use crate::error::GraphError;
use crate::property::{Cardinality, Property, ResourceType, TypeName, ValueType};

pub(crate) struct PropertyRules {
    pub(crate) filter: FilterSupport,
    pub(crate) sort: SortSupport,
    pub(crate) search: SearchSupport,
}

#[derive(Clone, Copy)]
pub(crate) enum FilterSupport {
    /// Microsoft Graph cannot filter by the property.
    Unsupported,
    /// Microsoft Graph can, and the emulator cannot.
    Unmodelled,
    Operators(Availability, &'static [Operator]),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Availability {
    Always,
    AdvancedQuery,
}

/// A group of operators that a property supports together. [`Self::Negation`],
/// [`Self::Null`], and [`Self::EndsWith`] always need an advanced query.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operator {
    /// `eq` with a value.
    Equal,
    In,
    /// `ne` and `not`.
    Negation,
    /// `eq` with null.
    Null,
    StartsWith,
    EndsWith,
    /// `ge` and `le`.
    Range,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SortSupport {
    Unsupported,
    Always,
    AdvancedQuery,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SearchSupport {
    Unsupported,
    /// The start of each word of the value.
    Words,
    /// The start of the value.
    Prefix,
}

const EQUALITY: &[Operator] = &[Operator::Equal, Operator::In, Operator::Negation];
const NULLABLE_EQUALITY: &[Operator] = &[
    Operator::Equal,
    Operator::In,
    Operator::Negation,
    Operator::Null,
];
const PREFIX: &[Operator] = &[
    Operator::Equal,
    Operator::In,
    Operator::Negation,
    Operator::StartsWith,
];
const NULLABLE_PREFIX: &[Operator] = &[
    Operator::Equal,
    Operator::In,
    Operator::Negation,
    Operator::Null,
    Operator::StartsWith,
];
const SUFFIX: &[Operator] = &[
    Operator::Equal,
    Operator::In,
    Operator::Negation,
    Operator::StartsWith,
    Operator::EndsWith,
];
const NULLABLE_SUFFIX: &[Operator] = &[
    Operator::Equal,
    Operator::In,
    Operator::Negation,
    Operator::Null,
    Operator::StartsWith,
    Operator::EndsWith,
];
const NULLABLE_RANGE: &[Operator] = &[Operator::Range, Operator::Negation, Operator::Null];

const fn always(operators: &'static [Operator]) -> FilterSupport {
    FilterSupport::Operators(Availability::Always, operators)
}

const fn advanced(operators: &'static [Operator]) -> FilterSupport {
    FilterSupport::Operators(Availability::AdvancedQuery, operators)
}

type Row = (FilterSupport, &'static [&'static str]);

const USER: &[Row] = &[
    (
        always(NULLABLE_PREFIX),
        &[
            "city",
            "country",
            "department",
            "displayName",
            "givenName",
            "jobTitle",
            "mailNickname",
            "surname",
            "usageLocation",
        ],
    ),
    (always(NULLABLE_SUFFIX), &["mail"]),
    (always(SUFFIX), &["otherMails", "userPrincipalName"]),
    (always(EQUALITY), &["accountEnabled", "id"]),
    (
        always(NULLABLE_EQUALITY),
        &["employeeId", "state", "userType"],
    ),
    (always(NULLABLE_RANGE), &["createdDateTime"]),
    (
        advanced(NULLABLE_PREFIX),
        &[
            "companyName",
            "mobilePhone",
            "officeLocation",
            "postalCode",
            "streetAddress",
        ],
    ),
    (advanced(PREFIX), &["businessPhones"]),
    (advanced(NULLABLE_EQUALITY), &["preferredLanguage"]),
    (
        FilterSupport::Unmodelled,
        &[
            "ageGroup",
            "assignedLicenses/skuId",
            "assignedPlans/capabilityStatus",
            "assignedPlans/service",
            "assignedPlans/servicePlanId",
            "authorizationInfo/certificateUserIds",
            "cloudRealtimeCommunicationInfo/isSipEnabled",
            "consentProvidedForMinor",
            "createdObjects/id",
            "creationType",
            "employeeHireDate",
            "employeeOrgData/costCenter",
            "employeeOrgData/division",
            "employeeType",
            "externalUserState",
            "faxNumber",
            "identities/issuer",
            "imAddresses",
            "infoCatalogs",
            "isLicenseReconciliationNeeded",
            "isResourceAccount",
            "manager/id",
            "onPremisesDistinguishedName",
            "onPremisesImmutableId",
            "onPremisesLastSyncDateTime",
            "onPremisesProvisioningErrors/category",
            "onPremisesProvisioningErrors/propertyCausingError",
            "onPremisesSamAccountName",
            "onPremisesSecurityIdentifier",
            "onPremisesSipInfo/isSipEnabled",
            "onPremisesSyncEnabled",
            "passwordPolicies",
            "passwordProfile/forceChangePasswordNextSignIn",
            "passwordProfile/forceChangePasswordNextSignInWithMfa",
            "provisionedPlans/provisioningStatus",
            "provisionedPlans/service",
            "proxyAddresses",
        ],
    ),
];

const GROUP: &[Row] = &[
    (always(NULLABLE_PREFIX), &["displayName", "mailNickname"]),
    (always(NULLABLE_SUFFIX), &["mail"]),
    (
        always(EQUALITY),
        &["groupTypes", "id", "mailEnabled", "securityEnabled"],
    ),
    (advanced(NULLABLE_PREFIX), &["description"]),
    (advanced(NULLABLE_RANGE), &["createdDateTime"]),
    (
        FilterSupport::Unmodelled,
        &[
            "assignedLicenses/skuId",
            "classification",
            "createdByAppId",
            "expirationDateTime",
            "hasMembersWithLicenseErrors",
            "infoCatalogs",
            "isAssignableToRole",
            "membershipRule",
            "membershipRuleProcessingState",
            "onPremisesLastSyncDateTime",
            "onPremisesProvisioningErrors/category",
            "onPremisesProvisioningErrors/propertyCausingError",
            "onPremisesSamAccountName",
            "onPremisesSecurityIdentifier",
            "onPremisesSyncEnabled",
            "preferredLanguage",
            "proxyAddresses",
            "renewedDateTime",
            "resourceBehaviorOptions",
            "resourceProvisioningOptions",
            "uniqueName",
        ],
    ),
];

const APPLICATION: &[Row] = &[
    (always(NULLABLE_PREFIX), &["displayName"]),
    (always(PREFIX), &["identifierUris"]),
    (always(EQUALITY), &["appId", "id", "signInAudience"]),
    (always(NULLABLE_RANGE), &["createdDateTime"]),
    (
        advanced(PREFIX),
        &[
            "publicClient/redirectUris",
            "spa/redirectUris",
            "web/redirectUris",
        ],
    ),
    (
        advanced(EQUALITY),
        &["requiredResourceAccess/resourceAppId"],
    ),
    (
        FilterSupport::Unmodelled,
        &[
            "description",
            "disabledByMicrosoftStatus",
            "federatedIdentityCredentials/issuer",
            "federatedIdentityCredentials/name",
            "federatedIdentityCredentials/subject",
            "info/logoUrl",
            "info/termsOfServiceUrl",
            "notes",
            "publisherDomain",
            "serviceManagementReference",
            "tags",
            "uniqueName",
            "verifiedPublisher/displayName",
            "web/homePageUrl",
        ],
    ),
];

const SERVICE_PRINCIPAL: &[Row] = &[
    (always(NULLABLE_PREFIX), &["displayName"]),
    (always(PREFIX), &["servicePrincipalNames"]),
    (
        always(EQUALITY),
        &["accountEnabled", "appId", "id", "servicePrincipalType"],
    ),
    (
        advanced(EQUALITY),
        &["appOwnerOrganizationId", "appRoleAssignmentRequired"],
    ),
    (
        FilterSupport::Unmodelled,
        &[
            "alternativeNames",
            "applicationTemplateId",
            "claimsPolicy/id",
            "createdObjects/id",
            "description",
            "federatedIdentityCredentials/issuer",
            "federatedIdentityCredentials/name",
            "federatedIdentityCredentials/subject",
            "homepage",
            "info/logoUrl",
            "info/termsOfServiceUrl",
            "notes",
            "preferredSingleSignOnMode",
            "preferredTokenSigningKeyEndDateTime",
            "publisherName",
            "remoteDesktopSecurityConfiguration/id",
            "tags",
            "verifiedPublisher/displayName",
        ],
    ),
];

const GRANT: &[Row] = &[(
    always(&[Operator::Equal]),
    &["clientId", "consentType", "principalId", "resourceId"],
)];

const APP_ROLE_ASSIGNMENT: &[Row] = &[
    (always(&[Operator::Equal]), &["id", "resourceId"]),
    (
        always(&[Operator::Equal, Operator::StartsWith]),
        &["principalDisplayName"],
    ),
];

impl PropertyRules {
    /// The rules for the property at `path` of the type `resource`.
    pub(crate) fn of(resource: TypeName, path: &str) -> Self {
        let filter = filter_support(resource, path);
        Self {
            filter,
            sort: sort_support(resource, path),
            search: search_support(resource, path, filter),
        }
    }
}

fn filter_support(resource: TypeName, path: &str) -> FilterSupport {
    let rows = match resource {
        TypeName::User => USER,
        TypeName::Group => GROUP,
        TypeName::Application => APPLICATION,
        TypeName::ServicePrincipal => SERVICE_PRINCIPAL,
        TypeName::OAuth2PermissionGrant => GRANT,
        TypeName::AppRoleAssignment => APP_ROLE_ASSIGNMENT,
        TypeName::DirectoryObject => {
            return match path {
                "displayName" => always(NULLABLE_PREFIX),
                "id" => always(EQUALITY),
                _ => FilterSupport::Unmodelled,
            };
        }
        TypeName::Organization => &[],
    };
    let row = rows.iter().find(|(_, paths)| paths.contains(&path));
    let is_extension = path.starts_with(EXTENSION_PREFIX)
        || (resource == TypeName::User && path.starts_with("onPremisesExtensionAttributes/"));
    match row {
        Some((support, _)) => *support,
        None if is_extension => FilterSupport::Unmodelled,
        None => FilterSupport::Unsupported,
    }
}

fn sort_support(resource: TypeName, path: &str) -> SortSupport {
    let (always, in_advanced_query): (&[&str], &[&str]) = match resource {
        TypeName::User => (
            &["displayName", "userPrincipalName"],
            &["createdDateTime", "deletedDateTime"],
        ),
        TypeName::Group => (&["displayName"], &["createdDateTime", "deletedDateTime"]),
        TypeName::Application | TypeName::ServicePrincipal => {
            (&[], &["createdDateTime", "deletedDateTime", "displayName"])
        }
        TypeName::DirectoryObject => (&[], &["displayName"]),
        TypeName::AppRoleAssignment | TypeName::OAuth2PermissionGrant | TypeName::Organization => {
            (&[], &[])
        }
    };
    if always.contains(&path) {
        SortSupport::Always
    } else if in_advanced_query.contains(&path) {
        SortSupport::AdvancedQuery
    } else {
        SortSupport::Unsupported
    }
}

fn search_support(resource: TypeName, path: &str, filter: FilterSupport) -> SearchSupport {
    match resource {
        TypeName::AppRoleAssignment | TypeName::OAuth2PermissionGrant | TypeName::Organization => {
            SearchSupport::Unsupported
        }
        TypeName::Application
        | TypeName::DirectoryObject
        | TypeName::Group
        | TypeName::ServicePrincipal
        | TypeName::User => match filter {
            _ if matches!(path, "displayName" | "description") => SearchSupport::Words,
            FilterSupport::Operators(..) | FilterSupport::Unmodelled => SearchSupport::Prefix,
            FilterSupport::Unsupported => SearchSupport::Unsupported,
        },
    }
}

/// A property whose values a query can read.
#[derive(Clone, Copy)]
pub(crate) struct Held {
    pub(crate) value_type: ValueType,
    pub(crate) cardinality: Cardinality,
}

/// Finds a property that an option supports, also one that the token may not
/// see, and fails if the emulator lacks its values.
pub(crate) fn held(resource: &dyn ResourceType, path: &str) -> Result<Held, GraphError> {
    match resource.property(path) {
        Some(
            Property::Held {
                value_type,
                cardinality,
            }
            | Property::Hidden {
                value_type,
                cardinality,
            },
        ) => Ok(Held {
            value_type,
            cardinality,
        }),
        Some(Property::Constant | Property::NotHeld) | None => {
            Err(GraphError::not_emulated("property", path))
        }
    }
}

/// Like [`held`], and fails if the token may not see the property.
pub(crate) fn visible(resource: &dyn ResourceType, path: &str) -> Result<Held, GraphError> {
    let property = held(resource, path)?;
    if is_hidden(resource, path) {
        return Err(GraphError::request_denied());
    }
    Ok(property)
}

/// Whether the token may not see the property at `path` or a structure around
/// it.
pub(crate) fn is_hidden(resource: &dyn ResourceType, path: &str) -> bool {
    outer_paths(path)
        .chain([path])
        .any(|path| matches!(resource.property(path), Some(Property::Hidden { .. })))
}

/// The paths of the structures around the property at `path`.
pub(crate) fn outer_paths(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/')
        .filter_map(|(end, _)| path.get(..end))
}
