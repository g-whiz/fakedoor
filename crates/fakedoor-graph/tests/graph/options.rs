//! The options that only shape a response, the kinds of request, and what the
//! request log records.

use fakedoor_graph::{
    ConsistencyLevel, CountQuery, GraphErrorCode, Note, ObjectQuery, Property, RawQuery,
    Relationship, ResourceType, Source, Target, TypeName,
};

use crate::support::{Item, Sent, Type, key, list, send};

#[test]
fn select_keeps_exactly_the_named_properties() {
    let options = list(
        "group",
        Sent::Plain,
        "$select=displayName, theme,displayName",
    );
    let options = options.expect("the query is valid");
    let names = options.select().expect("the query names properties");
    assert_eq!(names, ["displayName", "theme"]);
    let options = list("group", Sent::Plain, "").expect("the query is valid");
    assert_eq!(options.select(), None);
}

#[test]
fn expand_names_one_relationship() {
    let options = list("group", Sent::Eventual, "$expand=members").expect("the query is valid");
    assert_eq!(options.expand(), Some("members"));
}

#[test]
fn each_kind_of_request_has_its_own_options() {
    let all = [
        "$apply=x",
        "$count=true",
        "$deltatoken=x",
        "$expand=manager",
        "$filter=id eq 'a'",
        "$format=json",
        "$orderby=displayName",
        "$search=\"displayName:a\"",
        "$select=id",
        "$skiptoken=x",
        "$top=1",
    ];
    let one_list = "$count $expand $filter $format $orderby $search $select $skiptoken $top";
    for (resource, list, object, count) in [
        (
            "user",
            one_list,
            "$expand $format $select",
            "$filter $format $search",
        ),
        (
            "organization",
            "$format $select",
            "$format $select",
            "$format",
        ),
    ] {
        let resource = Type(resource);
        let target = Target::new(&resource, Source::Collection);
        for text in all {
            let query = RawQuery::parse(text);
            let name = text.split('=').next().expect("the text has a name");
            for (accepted, result) in [
                (list, send(&target, Sent::Eventual, text).err()),
                (object, ObjectQuery::new(&query, &resource).err()),
                (
                    count,
                    CountQuery::new(&query, &target, ConsistencyLevel::Eventual).err(),
                ),
            ] {
                let is_accepted = accepted.split(' ').any(|accepted| accepted == name);
                let expected = (!is_accepted).then_some(GraphErrorCode::NotEmulated);
                let code = result.map(|error| error.code());
                assert_eq!(code, expected, "{} {text}: {accepted}", resource.0);
            }
        }
    }
}

#[test]
fn object_has_the_selected_properties_and_the_expanded_relationship() {
    let query = RawQuery::parse("$select=displayName&$expand=manager");
    let query = ObjectQuery::new(&query, &Type("user")).expect("the query is valid");
    let names = query.select().expect("the query names properties");
    assert_eq!(names, ["displayName"]);
    assert_eq!(query.expand(), Some("manager"));
}

#[test]
fn count_segment_with_the_header_is_an_advanced_query_by_itself() {
    let items = ["a", "b", "c"].map(|id| Item::new(id).text("displayName", id));
    let users = Type("user");
    let all = Target::new(&users, Source::Collection);
    let members = Target::new(&users, Source::Members);
    for (target, query, expected) in [
        (all, "$filter=id ne 'a'", 2),
        (members, "$filter=startsWith(displayName,'a')", 1),
        (members, "$search=\"displayName:b\"", 1),
        (members.with_cast(), "", 3),
    ] {
        let query = RawQuery::parse(query);
        let query = CountQuery::new(&query, &target, ConsistencyLevel::Eventual);
        assert_eq!(query.expect("the query is valid").count(&items), expected);
    }
}

#[test]
fn relationship_needs_an_advanced_query_to_filter_search_sort_or_cast() {
    let filter = "$filter=startsWith(displayName,'a')";
    let search = "$search=\"displayName:a\"";
    let sorting = "$orderby=displayName";
    let needs = "needs $count=true and the header 'ConsistencyLevel: eventual'.";
    let users = Type("user");
    let members = Target::new(&users, Source::Members);
    for (target, query, message) in [
        (members, filter, "Unsupported or invalid query filter clause specified for property 'displayName' of resource 'User'.".to_owned()),
        (members, search, format!("fakedoor: '$search' on a relationship {needs}")),
        (members, sorting, "Sorting not supported for current query.".to_owned()),
        (members.with_cast(), "$top=1", format!("fakedoor: a type in the path {needs}")),
    ] {
        let all = Target::new(&users, Source::Collection);
        assert!(send(&all, Sent::Eventual, query).is_ok(), "{query}");
        let error = send(&target, Sent::Eventual, query).expect_err("the query is simple");
        assert_eq!(error.code(), GraphErrorCode::RequestUnsupportedQuery);
        assert_eq!(error.message(), message);
        assert!(send(&target, Sent::Advanced, query).is_ok(), "{query}");
    }
    let assignments = Type("appRoleAssignment");
    let target = Target::new(&assignments, Source::Relationship);
    assert!(send(&target, Sent::Plain, "$filter=id eq 'a'").is_ok());
}

#[test]
fn relationship_decides_which_properties_can_be_searched() {
    let objects = Type("directoryObject");
    for (source, searchable) in [
        (Source::Members, "displayName description"),
        (Source::Memberships, "displayName"),
        (Source::Relationship, "displayName description mail"),
    ] {
        for property in ["displayName", "description", "mail"] {
            let query = format!("$search=\"{property}:a\"");
            let result = send(&Target::new(&objects, source), Sent::Advanced, &query);
            let expected = searchable.split(' ').any(|name| name == property);
            assert_eq!(result.is_ok(), expected, "{source:?} {property}");
        }
    }
}

#[test]
fn filter_that_names_a_hidden_property_selects_nothing_and_leaves_a_note() {
    let users = [
        Item::new("a").text("surname", "a"),
        Item::new("b").text("surname", "b"),
        Item::new("c"),
    ];
    let resource = Type("user");
    let target = Target::new(&resource, Source::Collection);
    for filter in [
        "surname eq 'a'",
        "surname ne 'a'",
        "surname eq null",
        "id eq 'a' or not startsWith(surname,'a')",
    ] {
        let query = format!("$filter={filter}");
        let options = send(&target, Sent::Advanced, &query).expect("the query is valid");
        let page = options.page(&users, &key(), "list");
        let page = page.expect("no token is sent");
        assert_eq!((page.objects().len(), page.count()), (0, Some(0)));
        assert_eq!(options.note(), Some(Note::FilterOnHiddenProperty));
        let query = RawQuery::parse(&query);
        let query = CountQuery::new(&query, &target, ConsistencyLevel::Eventual);
        let query = query.expect("the query is valid");
        assert_eq!(query.count(&users), 0, "{filter}");
        assert_eq!(query.note(), Some(Note::FilterOnHiddenProperty));
    }
    let options = list("user", Sent::Plain, "$filter=id eq 'a'&$select=surname");
    assert_eq!(options.expect("the query is valid").note(), None);
    assert_eq!(
        Note::FilterOnHiddenProperty.as_str(),
        "filterOnHiddenProperty"
    );
}

#[test]
fn filter_on_a_hidden_property_has_the_errors_of_a_visible_one() {
    for (query, code) in [
        ("$filter=surname eq 1", GraphErrorCode::BadRequest),
        (
            "$filter=endsWith(surname,'a')",
            GraphErrorCode::RequestUnsupportedQuery,
        ),
    ] {
        let error = list("user", Sent::Advanced, query).expect_err("the filter is invalid");
        assert_eq!(error.code(), code, "{query}");
    }
}

/// Applications of which the token cannot see one structure.
struct HiddenStructure(&'static str);

impl ResourceType for HiddenStructure {
    fn name(&self) -> TypeName {
        TypeName::Application
    }

    fn property(&self, path: &str) -> Option<Property> {
        match Type("application").property(path)? {
            Property::Held {
                value_type,
                cardinality,
            } if path == self.0 => Some(Property::Hidden {
                value_type,
                cardinality,
            }),
            other => Some(other),
        }
    }

    fn relationship(&self, _: &str) -> Option<Relationship> {
        None
    }
}

#[test]
fn hidden_structure_hides_the_properties_inside() {
    let applications = [Item::new("a")
        .texts("web/redirectUris", &["u"])
        .texts("requiredResourceAccess/resourceAppId", &["r"])];
    let access = "requiredResourceAccess/any(r:r/resourceAppId eq 'r')";
    let through_collection = "requiredResourceAccess/resourceAppId/any(r:r eq 'r')";
    let address = "web/redirectUris/any(w:w eq 'u')";
    for (hidden, filter, expected) in [
        ("requiredResourceAccess", access, Ok(0)),
        (
            "requiredResourceAccess",
            through_collection,
            Err(GraphErrorCode::BadRequest),
        ),
        ("web", address, Ok(0)),
        ("web", access, Ok(1)),
    ] {
        let resource = HiddenStructure(hidden);
        let target = Target::new(&resource, Source::Collection);
        let options = send(&target, Sent::Advanced, &format!("$filter={filter}"));
        let count = options
            .and_then(|options| options.page(&applications, &key(), "list"))
            .map(|page| page.objects().len())
            .map_err(|error| error.code());
        assert_eq!(count, expected, "{hidden} {filter}");
    }
    let resource = HiddenStructure("web");
    let target = Target::new(&resource, Source::Collection);
    let error = send(&target, Sent::Advanced, "$search=\"web/redirectUris:u\"");
    let error = error.expect_err("the property is hidden");
    assert_eq!(error.code(), GraphErrorCode::AuthorizationRequestDenied);
}

#[test]
fn hidden_property_can_be_selected_but_not_searched_or_sorted_by() {
    assert!(list("user", Sent::Plain, "$select=surname").is_ok());
    let users: &dyn ResourceType = &Type("user");
    let applications: &dyn ResourceType = &HiddenStructure("displayName");
    for (resource, query) in [
        (users, "$search=\"surname:a\""),
        (applications, "$orderby=displayName"),
    ] {
        let target = Target::new(resource, Source::Collection);
        let error = send(&target, Sent::Advanced, query).expect_err("the property is hidden");
        assert_eq!(
            (error.status(), error.code(), error.message()),
            (
                403,
                GraphErrorCode::AuthorizationRequestDenied,
                "Insufficient privileges to complete the operation."
            ),
            "{query}"
        );
    }
}

#[test]
fn skip_has_its_own_error_for_every_kind_of_request() {
    let organization = Type("organization");
    let target = Target::new(&organization, Source::Collection);
    let query = RawQuery::parse("$skip=1");
    for error in [
        send(&target, Sent::Plain, "$skip=1").err(),
        ObjectQuery::new(&query, &organization).err(),
        CountQuery::new(&query, &target, ConsistencyLevel::Eventual).err(),
    ] {
        let code = error.map(|error| error.code());
        assert_eq!(code, Some(GraphErrorCode::RequestBadRequest));
    }
}

#[test]
fn ignored_count_is_noted_even_if_the_query_fails() {
    for (query, header, expected) in [
        ("$count=true&$skip=1", None, &[Note::CountIgnored][..]),
        ("$count=true", Some("session"), &[Note::CountIgnored]),
        ("$count=true", Some("eventual"), &[]),
        ("$count=false", None, &[]),
    ] {
        let consistency = ConsistencyLevel::from_header(header);
        let notes = RawQuery::parse(query).notes(consistency);
        assert_eq!(notes, expected, "{query} {header:?}");
    }
    assert_eq!(Note::CountIgnored.as_str(), "countIgnored");
}

#[test]
fn log_gets_names_but_never_a_name_that_can_be_a_secret() {
    let long = "n".repeat(65);
    let query = format!(
        "%24top=x&$filter&$apply&$new=x&$new&a.b=1&secret&c2VjcmV0==&{long}=1&%zz=1&&a%20b=1"
    );
    let query = RawQuery::parse(&query);
    assert!(query.recognized_names().eq(["$top", "$filter", "$apply"]));
    assert!(query.unrecognized_names().eq(["$new", "a.b"]));
    assert_eq!(query.hidden_names(), 6);
}
