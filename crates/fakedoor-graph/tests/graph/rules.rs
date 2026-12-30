//! The operators and options that each property supports.

use fakedoor_graph::{
    Cardinality, GraphErrorCode, Property, Relationship, ResourceType, Source, Target, TypeName,
    ValueType,
};

use crate::support::{Sent, send, type_name};

/// A type whose properties all exist and hold values of one kind.
struct Uniform(&'static str, ValueType, Cardinality);

impl ResourceType for Uniform {
    fn name(&self) -> TypeName {
        type_name(self.0)
    }

    fn property(&self, _: &str) -> Option<Property> {
        Some(Property::Held {
            value_type: self.1,
            cardinality: self.2,
        })
    }

    fn relationship(&self, _: &str) -> Option<Relationship> {
        None
    }
}

/// Lists which of `queries` are accepted for a property. A plus sign marks one
/// that needs an advanced query, and a question mark one that is not emulated.
fn accepted(resource: &Uniform, property: &str, queries: &[(&str, &str)]) -> String {
    let target = Target::new(resource, Source::Collection);
    let mut names = Vec::new();
    for (name, query) in queries {
        let query = query.replace('P', property);
        let refusal = |sent| send(&target, sent, &query).err().map(|error| error.code());
        match (refusal(Sent::Plain), refusal(Sent::Advanced)) {
            (None, None) => names.push((*name).to_owned()),
            (Some(GraphErrorCode::RequestUnsupportedQuery), None) => names.push(format!("{name}+")),
            (Some(GraphErrorCode::NotEmulated), Some(GraphErrorCode::NotEmulated)) => {
                names.push(format!("{name}?"));
            }
            (plain, advanced) => {
                let unsupported = Some(GraphErrorCode::RequestUnsupportedQuery);
                assert_eq!((plain, advanced), (unsupported, unsupported), "{query}");
            }
        }
    }
    names.join(" ")
}

const TEXT_QUERIES: [(&str, &str); 8] = [
    ("eq", "$filter=P eq 'a'"),
    ("in", "$filter=P in ('a')"),
    ("ne", "$filter=P ne 'a'"),
    ("not", "$filter=not P eq 'a'"),
    ("null", "$filter=P eq null"),
    ("starts", "$filter=startsWith(P,'a')"),
    ("ends", "$filter=endsWith(P,'a')"),
    ("order", "$orderby=P"),
];

#[test]
fn text_properties_support_the_documented_operators() {
    let equality = "eq in ne+ not+";
    let nullable_equality = "eq in ne+ not+ null+";
    let prefix = "eq in ne+ not+ starts";
    let nullable_prefix = "eq in ne+ not+ null+ starts";
    let suffix = "eq in ne+ not+ starts ends+";
    let nullable_suffix = "eq in ne+ not+ null+ starts ends+";
    let advanced = "eq+ in+ ne+ not+ null+ starts+";
    let sorted = "eq in ne+ not+ null+ starts order";
    let sorted_in_advanced = "eq in ne+ not+ null+ starts order+";
    let unmodelled = "eq? in? ne? not? null? starts? ends?";
    for (resource, properties, expected) in [
        (
            "user",
            "city country department givenName jobTitle mailNickname surname usageLocation",
            nullable_prefix,
        ),
        ("user", "displayName", sorted),
        ("user", "mail", nullable_suffix),
        ("user", "otherMails", suffix),
        (
            "user",
            "userPrincipalName",
            "eq in ne+ not+ starts ends+ order",
        ),
        ("user", "id", equality),
        ("user", "employeeId state userType", nullable_equality),
        (
            "user",
            "companyName mobilePhone officeLocation postalCode streetAddress",
            advanced,
        ),
        ("user", "businessPhones", "eq+ in+ ne+ not+ starts+"),
        ("user", "preferredLanguage", "eq+ in+ ne+ not+ null+"),
        (
            "user",
            "faxNumber proxyAddresses passwordPolicies manager/id extension_a_b onPremisesExtensionAttributes/extensionAttribute1",
            unmodelled,
        ),
        ("user", "aboutMe manager/displayName", ""),
        ("group", "displayName", sorted),
        ("group", "mail", nullable_suffix),
        ("group", "mailNickname", nullable_prefix),
        ("group", "groupTypes id", equality),
        ("group", "description", advanced),
        ("group", "classification uniqueName", unmodelled),
        ("group", "theme", ""),
        ("application", "displayName", sorted_in_advanced),
        ("application", "identifierUris", prefix),
        ("application", "appId id signInAudience", equality),
        (
            "application",
            "web/redirectUris spa/redirectUris publicClient/redirectUris",
            "eq+ in+ ne+ not+ starts+",
        ),
        (
            "application",
            "requiredResourceAccess/resourceAppId",
            "eq+ in+ ne+ not+",
        ),
        ("application", "tags", unmodelled),
        ("servicePrincipal", "displayName", sorted_in_advanced),
        ("servicePrincipal", "servicePrincipalNames", prefix),
        (
            "servicePrincipal",
            "appId id servicePrincipalType",
            equality,
        ),
        ("servicePrincipal", "homepage", unmodelled),
        ("directoryObject", "displayName", sorted_in_advanced),
        ("directoryObject", "id", equality),
        ("directoryObject", "mail", unmodelled),
        (
            "oAuth2PermissionGrant",
            "clientId consentType principalId resourceId",
            "eq",
        ),
        ("oAuth2PermissionGrant", "id scope", ""),
        ("appRoleAssignment", "id", "eq"),
        ("appRoleAssignment", "principalDisplayName", "eq starts"),
    ] {
        for property in properties.split(' ') {
            let resource = Uniform(resource, ValueType::Text, Cardinality::One);
            let found = accepted(&resource, property, &TEXT_QUERIES);
            assert_eq!(found, expected, "{} {property}", resource.0);
        }
    }
}

#[test]
#[expect(clippy::too_many_lines, reason = "the body is one table of cases")]
fn times_booleans_and_guids_support_the_documented_operators() {
    let times = [
        ("ge", "$filter=P ge 2026-12-29T10:00:00Z"),
        ("le", "$filter=P le 2026-12-29T10:00:00Z"),
        ("eq", "$filter=P eq 2026-12-29T10:00:00Z"),
        ("null", "$filter=P eq null"),
        ("order", "$orderby=P"),
    ];
    let booleans = [
        ("eq", "$filter=P eq true"),
        ("ne", "$filter=P ne true"),
        ("null", "$filter=P eq null"),
        ("starts", "$filter=startsWith(P,'a')"),
    ];
    let guids = [("eq", "$filter=P eq aaaaaaaa-0000-4000-8000-000000000001")];
    for (value_type, queries, resource, property, expected) in [
        (
            ValueType::DateTime,
            &times[..],
            "user",
            "createdDateTime",
            "ge le null+ order+",
        ),
        (
            ValueType::DateTime,
            &times,
            "group",
            "createdDateTime",
            "ge+ le+ null+ order+",
        ),
        (
            ValueType::DateTime,
            &times,
            "application",
            "createdDateTime",
            "ge le null+ order+",
        ),
        (
            ValueType::DateTime,
            &times,
            "servicePrincipal",
            "createdDateTime",
            "order+",
        ),
        (
            ValueType::DateTime,
            &times,
            "user",
            "deletedDateTime",
            "order+",
        ),
        (
            ValueType::DateTime,
            &times,
            "group",
            "deletedDateTime",
            "order+",
        ),
        (
            ValueType::DateTime,
            &times,
            "application",
            "deletedDateTime",
            "order+",
        ),
        (
            ValueType::DateTime,
            &times,
            "servicePrincipal",
            "deletedDateTime",
            "order+",
        ),
        (
            ValueType::Boolean,
            &booleans,
            "user",
            "accountEnabled",
            "eq ne+",
        ),
        (
            ValueType::Boolean,
            &booleans,
            "group",
            "mailEnabled",
            "eq ne+",
        ),
        (
            ValueType::Boolean,
            &booleans,
            "group",
            "securityEnabled",
            "eq ne+",
        ),
        (
            ValueType::Boolean,
            &booleans,
            "servicePrincipal",
            "accountEnabled",
            "eq ne+",
        ),
        (
            ValueType::Boolean,
            &booleans,
            "servicePrincipal",
            "appRoleAssignmentRequired",
            "eq+ ne+",
        ),
        (
            ValueType::Guid,
            &guids,
            "servicePrincipal",
            "appOwnerOrganizationId",
            "eq+",
        ),
        (
            ValueType::Guid,
            &guids,
            "appRoleAssignment",
            "resourceId",
            "eq",
        ),
        (
            ValueType::Guid,
            &guids,
            "appRoleAssignment",
            "principalId",
            "",
        ),
    ] {
        let found = accepted(
            &Uniform(resource, value_type, Cardinality::One),
            property,
            queries,
        );
        assert_eq!(found, expected, "{resource} {property}");
    }
}

#[test]
fn directory_types_can_be_searched_by_what_they_can_be_filtered_by() {
    for (resource, searchable) in [
        ("application", "displayName description appId"),
        ("directoryObject", "displayName description appId mail"),
        ("group", "displayName description mail"),
        ("servicePrincipal", "displayName description appId"),
        ("user", "displayName description mail"),
        ("appRoleAssignment", ""),
        ("oAuth2PermissionGrant", ""),
    ] {
        let resource = Uniform(resource, ValueType::Text, Cardinality::One);
        let target = Target::new(&resource, Source::Collection);
        for property in ["displayName", "description", "appId", "mail"] {
            let query = format!("$search=\"{property}:a\"");
            let expected = searchable.split(' ').any(|name| name == property);
            let result = send(&target, Sent::Eventual, &query);
            assert_eq!(result.is_ok(), expected, "{} {property}", resource.0);
        }
    }
}

#[test]
fn value_of_a_kind_that_an_operator_cannot_compare_is_refused() {
    use Cardinality::{Many, One};
    let starts = "$filter=startsWith(displayName,'a')";
    let order = "$orderby=displayName";
    let search = "$search=\"displayName:a\"";
    for (value_type, cardinality, query, code) in [
        (ValueType::Boolean, One, starts, GraphErrorCode::BadRequest),
        (
            ValueType::Text,
            One,
            "$filter=createdDateTime ge 2026-12-29",
            GraphErrorCode::BadRequest,
        ),
        (
            ValueType::Boolean,
            One,
            order,
            GraphErrorCode::RequestUnsupportedQuery,
        ),
        (
            ValueType::Guid,
            One,
            order,
            GraphErrorCode::RequestUnsupportedQuery,
        ),
        (
            ValueType::Other,
            One,
            order,
            GraphErrorCode::RequestUnsupportedQuery,
        ),
        (
            ValueType::Text,
            Many,
            order,
            GraphErrorCode::RequestUnsupportedQuery,
        ),
        (
            ValueType::Guid,
            One,
            search,
            GraphErrorCode::RequestBadRequest,
        ),
        (
            ValueType::Text,
            Many,
            search,
            GraphErrorCode::RequestBadRequest,
        ),
    ] {
        let resource = Uniform("user", value_type, cardinality);
        let target = Target::new(&resource, Source::Collection);
        let error = send(&target, Sent::Eventual, query).expect_err(query);
        assert_eq!(error.code(), code, "{value_type:?} {cardinality:?} {query}");
    }
}
