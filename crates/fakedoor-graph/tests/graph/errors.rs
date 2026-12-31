//! The status, code, and text of each error that a query can cause.

use fakedoor_graph::{
    ConsistencyLevel, CountQuery, GraphError, GraphErrorCode, LimitStatus, RawQuery, Source, Target,
};

use crate::support::{Sent, Type, list};

type Case<'a> = (&'static str, Sent, &'a str, &'a str);

fn assert_errors(code: GraphErrorCode, cases: &[Case<'_>]) {
    for (resource, sent, query, message) in cases {
        let error = list(resource, *sent, query).expect_err(query);
        assert_eq!(
            (error.status(), error.code(), error.message()),
            (400, code, *message),
            "{query}"
        );
    }
}

#[test]
fn codes_have_the_text_of_the_response() {
    for (code, text) in [
        (GraphErrorCode::BadRequest, "BadRequest"),
        (GraphErrorCode::RequestBadRequest, "Request_BadRequest"),
        (
            GraphErrorCode::AuthorizationRequestDenied,
            "Authorization_RequestDenied",
        ),
        (
            GraphErrorCode::RequestUnsupportedQuery,
            "Request_UnsupportedQuery",
        ),
        (GraphErrorCode::NotEmulated, "NotEmulated"),
        (GraphErrorCode::EmulatorLimit, "EmulatorLimit"),
    ] {
        assert_eq!(code.as_str(), text);
    }
}

#[test]
#[expect(clippy::too_many_lines, reason = "the body is one table of cases")]
fn queries_that_the_directory_does_not_support() {
    let clause = "Unsupported or invalid query filter clause specified for property";
    let negation = "Unsupported property filter clause operator 'NotEqualsMatch'.";
    let sorting = "Sorting not supported for current query.";
    let sixteen = format!("$filter=id in ('a'{})", ",'a'".repeat(15));
    let long = format!("$filter=id eq '{}'", "\u{e9}".repeat(121));
    assert_errors(
        GraphErrorCode::RequestUnsupportedQuery,
        &[
            (
                "user",
                Sent::Plain,
                "$count=true&$search=\"displayName:a\"",
                "Request with $search query parameter only works through MSGraph with a special request header: 'ConsistencyLevel: eventual'",
            ),
            (
                "user",
                Sent::Eventual,
                "$filter=endsWith(mail,'a')",
                "Operator 'endsWith' is not supported because the required parameters might be missing. Try adding $count=true query parameter and ConsistencyLevel:eventual header. Refer to https://aka.ms/graph-docs/advanced-queries for more information",
            ),
            (
                "user",
                Sent::Plain,
                "$filter=companyName eq 'a'",
                &format!("{clause} 'companyName' of resource 'User'."),
            ),
            (
                "user",
                Sent::Plain,
                "$filter=userPrincipalName eq null",
                &format!("{clause} 'userPrincipalName' of resource 'User'."),
            ),
            (
                "user",
                Sent::Plain,
                "$filter=mail eq null",
                "fakedoor: a comparison with null needs $count=true and the header 'ConsistencyLevel: eventual'.",
            ),
            (
                "user",
                Sent::Plain,
                "$filter=mail in (null)",
                "fakedoor: a comparison with null needs $count=true and the header 'ConsistencyLevel: eventual'.",
            ),
            (
                "user",
                Sent::Advanced,
                "$filter=endsWith(displayName,'a')",
                &format!("{clause} 'displayName' of resource 'User'."),
            ),
            (
                "user",
                Sent::Plain,
                "$filter=endsWith(displayName,'a')",
                &format!("{clause} 'displayName' of resource 'User'."),
            ),
            (
                "user",
                Sent::Advanced,
                "$filter=DisplayName eq 'a'",
                &format!("{clause} 'DisplayName' of resource 'User'."),
            ),
            (
                "user",
                Sent::Advanced,
                "$filter=aboutMe eq 'a'",
                &format!("{clause} 'aboutMe' of resource 'User'."),
            ),
            (
                "oAuth2PermissionGrant",
                Sent::Advanced,
                "$filter=not clientId eq 'a'",
                &format!("{clause} 'clientId' of resource 'OAuth2PermissionGrant'."),
            ),
            (
                "user",
                Sent::Plain,
                "$count=true&$filter=mail ne 'a'",
                negation,
            ),
            (
                "user",
                Sent::Eventual,
                "$count=false&$filter=mail ne 'a'",
                negation,
            ),
            ("user", Sent::Plain, "$filter=not (id eq 'a')", negation),
            (
                "user",
                Sent::Plain,
                "$filter=otherMails/any(m:m ne 'a')",
                negation,
            ),
            (
                "user",
                Sent::Plain,
                "$filter=contains(mail,'a')",
                "Unsupported property filter clause operator 'Contains'.",
            ),
            (
                "user",
                Sent::Advanced,
                "$filter=otherMails/all(m:m eq 'a')",
                "fakedoor: the operator 'all' is not supported in '$filter'.",
            ),
            (
                "user",
                Sent::Plain,
                &sixteen,
                "fakedoor: the operator 'in' takes at most 15 values outside an advanced query.",
            ),
            (
                "user",
                Sent::Plain,
                &long,
                "fakedoor: the operator 'eq' takes a text of at most 120 characters outside an advanced query.",
            ),
            (
                "user",
                Sent::Plain,
                "$filter=id eq 'a'&$orderby=displayName",
                sorting,
            ),
            (
                "application",
                Sent::Eventual,
                "$orderby=displayName",
                sorting,
            ),
            ("user", Sent::Advanced, "$orderby=mail", sorting),
            ("user", Sent::Advanced, "$orderby=nothing", sorting),
        ],
    );
    let users = Type("user");
    let target = Target::new(&users, Source::Collection);
    let query = RawQuery::parse("");
    let error = CountQuery::new(&query, &target, ConsistencyLevel::Default);
    let error = error.expect_err("the header is missing");
    assert_eq!(error.code(), GraphErrorCode::RequestUnsupportedQuery);
    assert_eq!(
        error.message(),
        "Raw count (/$count) is not supported because the 'ConsistencyLevel:eventual' header is missing."
    );
}

#[test]
fn limits_of_operators_include_their_last_value_and_end_in_an_advanced_query() {
    let values = |count: usize| format!("$filter=id in ({})", vec!["'a'"; count].join(","));
    let text = |length: usize| format!("$filter=id eq '{}'", "\u{e9}".repeat(length));
    for (sent, query) in [
        (Sent::Plain, values(15)),
        (Sent::Advanced, values(16)),
        (Sent::Plain, text(120)),
        (Sent::Advanced, text(121)),
    ] {
        assert!(list("user", sent, &query).is_ok(), "{query}");
    }
}

#[test]
fn limit_of_the_emulator_answers_with_the_status_of_its_kind() {
    for (status, number) in [
        (LimitStatus::BadRequest, 400),
        (LimitStatus::ContentTooLarge, 413),
        (LimitStatus::UriTooLong, 414),
        (LimitStatus::ServiceUnavailable, 503),
    ] {
        let error = GraphError::emulator_limit(status, "a limit.");
        assert_eq!(error.status(), number);
        assert_eq!(error.code(), GraphErrorCode::EmulatorLimit);
        assert_eq!(error.message(), "fakedoor: a limit.");
    }
}

#[test]
fn filters_with_a_syntax_error_or_a_value_of_another_type() {
    let invalid = [
        "",
        "displayName",
        "displayName eq",
        "displayName eq Ben",
        "displayName eq 'Ben",
        "eq 'a'",
        "id eq 'a' and",
        "or id eq 'a'",
        "(id eq 'a'",
        "id eq 'a')",
        "()",
        "id eq 'a' 'b'",
        "id eq 'a' not id eq 'b'",
        "id eq 'a', id eq 'b'",
        "id in ()",
        "id in ('a'",
        "id in 'a'",
        "id is 'a'",
        "id eq \"a\"",
        "id eq 'a'%00",
        "startsWith(displayName)",
        "startsWith(displayName,1)",
        "startsWith(displayName,'a'",
        "madeUp(displayName) eq 'a'",
        "any(m:m eq 'a')",
        "otherMails/any(m)",
        "otherMails/any(m eq 'a')",
        "otherMails/any(1:1 eq 'a')",
        "otherMails/any(m:m eq 'a'",
        "otherMails/some(m:m eq 'a')",
        "otherMails eq 'a'",
        "displayName/any(d:d eq 'a')",
        "displayName/ eq 'a'",
        "'a'",
        "1 id",
        "ey.J0 eq 'a'",
        "displayName eq 1",
        "displayName eq true",
        "accountEnabled eq 'true'",
        "createdDateTime ge '2026-12-29T10:00:00Z'",
        "createdDateTime ge 2026-13-29",
        "createdDateTime ge null",
        "createdDateTime ge 2026-12-29T10:00",
        "createdDateTime ge 2026-12-29T10Z",
        "createdDateTime ge 2026-12-29T10:00.5Z",
        "id eq 'a' eq",
        "accountEnabled and",
    ];
    for filter in invalid {
        let query = format!("$filter={filter}");
        let case = ("user", Sent::Plain, query.as_str(), "Invalid filter clause");
        assert_errors(GraphErrorCode::BadRequest, &[case]);
    }
    let quoted = "$filter=resourceId eq 'aaaaaaaa-0000-4000-8000-000000000001'";
    let wrong_place = "$filter=web/any(w:w/redirectUris eq 'a')";
    let through_collection = "$filter=requiredResourceAccess/resourceAppId/any(r:r eq 'a')";
    assert_errors(
        GraphErrorCode::BadRequest,
        &[
            (
                "appRoleAssignment",
                Sent::Plain,
                quoted,
                "Invalid filter clause",
            ),
            (
                "application",
                Sent::Advanced,
                wrong_place,
                "Invalid filter clause",
            ),
            (
                "application",
                Sent::Advanced,
                through_collection,
                "Invalid filter clause",
            ),
        ],
    );
}

#[test]
fn names_that_the_type_does_not_have() {
    let message = "Parsing OData Select and Expand failed: Could not find a property named";
    assert_errors(
        GraphErrorCode::BadRequest,
        &[
            (
                "user",
                Sent::Plain,
                "$select=id,displayname",
                &format!("{message} 'displayname' on type 'microsoft.graph.user'."),
            ),
            (
                "user",
                Sent::Plain,
                "$expand=Manager",
                &format!("{message} 'Manager' on type 'microsoft.graph.user'."),
            ),
        ],
    );
}

#[test]
#[expect(clippy::too_many_lines, reason = "the body is one table of cases")]
fn requests_that_the_directory_cannot_read() {
    let number =
        "for $top query option found. The $top query option requires a non-negative integer value.";
    let out_of_range = "Must be between 1 and 999 inclusive.";
    let long = "1".repeat(300);
    let wide = "\u{20ac}".repeat(90);
    let name = "fakedoor: the query has a parameter without a value or with an invalid name.";
    let search = "fakedoor: the value of '$search' has to have the form '\"property:text\"'.";
    assert_errors(
        GraphErrorCode::RequestBadRequest,
        &[
            (
                "user",
                Sent::Plain,
                "$top=0",
                &format!("Invalid page size specified: '0'. {out_of_range}"),
            ),
            (
                "user",
                Sent::Plain,
                "$top=1000",
                &format!("Invalid page size specified: '1000'. {out_of_range}"),
            ),
            (
                "servicePrincipal",
                Sent::Plain,
                "$top=101",
                "Invalid page size specified: '101'. Must be between 1 and 100 inclusive.",
            ),
            (
                "user",
                Sent::Plain,
                &format!("$top={long}"),
                &format!(
                    "Invalid page size specified: '{}'. {out_of_range}",
                    &long[..256]
                ),
            ),
            (
                "user",
                Sent::Plain,
                &format!("$top={wide}"),
                &format!("Invalid value '{}' {number}", "\u{20ac}".repeat(85)),
            ),
            (
                "user",
                Sent::Plain,
                "$top=-1",
                &format!("Invalid value '-1' {number}"),
            ),
            (
                "user",
                Sent::Plain,
                "$top=",
                &format!("Invalid value '' {number}"),
            ),
            (
                "user",
                Sent::Plain,
                "$skip=1",
                "'$skip' is not supported by the service.",
            ),
            (
                "user",
                Sent::Plain,
                "colour=red",
                "Unrecognized query argument specified: 'colour'.",
            ),
            (
                "group",
                Sent::Eventual,
                "$search=\"displayName:Hiking%26Recreation\"",
                "Unrecognized query argument specified: ''.",
            ),
            (
                "user",
                Sent::Plain,
                "$expand=displayName",
                "fakedoor: '$expand' takes a relationship.",
            ),
            (
                "user",
                Sent::Plain,
                "$expand=",
                "fakedoor: '$expand' has an empty name.",
            ),
            ("user", Sent::Plain, "c2VjcmV0==", name),
            ("user", Sent::Plain, "%zz=1", name),
            (
                "user",
                Sent::Plain,
                "$top=1&%24top=1",
                "fakedoor: the query option '$top' appears twice.",
            ),
            (
                "user",
                Sent::Plain,
                "$filter=%ff",
                "fakedoor: the value of '$filter' has an invalid encoding.",
            ),
            (
                "user",
                Sent::Plain,
                "$filter=%\u{e9}",
                "fakedoor: the value of '$filter' has an invalid encoding.",
            ),
            (
                "user",
                Sent::Plain,
                "$count=yes",
                "fakedoor: the value of '$count' has to be true or false.",
            ),
            (
                "user",
                Sent::Plain,
                "$select=id,",
                "fakedoor: '$select' has an empty name.",
            ),
            (
                "user",
                Sent::Plain,
                "$orderby=displayName up",
                "fakedoor: the value of '$orderby' has to be a property, and 'asc' or 'desc'.",
            ),
            (
                "user",
                Sent::Advanced,
                "$expand=manager",
                "fakedoor: '$expand' is not supported in an advanced query.",
            ),
            (
                "user",
                Sent::Plain,
                "$expand=manager,members",
                "fakedoor: '$expand' takes one relationship.",
            ),
            (
                "group",
                Sent::Plain,
                "$expand=members($expand=members)",
                "fakedoor: '$expand' takes one level.",
            ),
            (
                "user",
                Sent::Eventual,
                "$search=\"accountEnabled:a\"",
                "fakedoor: '$search' does not support one of the named properties.",
            ),
            (
                "oAuth2PermissionGrant",
                Sent::Eventual,
                "$search=\"clientId:a\"",
                "fakedoor: '$search' does not support one of the named properties.",
            ),
            ("user", Sent::Eventual, "$search=mail:a", search),
            ("user", Sent::Eventual, "$search=\"mail\"", search),
            ("user", Sent::Eventual, "$search=\"mail:\"", search),
            (
                "user",
                Sent::Eventual,
                "$search=\"mail:a\" \"mail:b\"",
                search,
            ),
            (
                "user",
                Sent::Eventual,
                "$search=\"mail:a\" and \"mail:b\"",
                search,
            ),
            ("user", Sent::Eventual, "$search=(\"mail:a\"", search),
            ("user", Sent::Eventual, "$search=\"surname:a\" AND", search),
            ("user", Sent::Eventual, "$search=\"city:a\" x", search),
            ("user", Sent::Eventual, "$search=\"mail:\\a\"", search),
        ],
    );
}

#[test]
#[expect(clippy::too_many_lines, reason = "the body is one table of cases")]
fn features_that_only_the_emulator_lacks_are_named() {
    for (resource, query, feature) in [
        ("user", "$apply=x", "the query option '$apply'"),
        ("user", "$compute", "the query option '$compute'"),
        ("user", "$new=x", "the query option '$new'"),
        ("user", "$Top=1", "the query option '$Top'"),
        ("user", "$format=xml", "a '$format' other than json"),
        (
            "user",
            "filter=x",
            "the query option without a dollar sign 'filter'",
        ),
        ("user", "$filter=id gt 'a'", "the operator 'gt'"),
        ("user", "$filter=id EQ 'a'", "the operator 'EQ'"),
        (
            "user",
            "$filter=startsWith(mail,'a') eq true",
            "a Boolean value or function as an operand",
        ),
        (
            "user",
            "$filter=accountEnabled and id eq 'a'",
            "a Boolean value or function as an operand",
        ),
        (
            "user",
            "$filter=createdDateTime ge now()",
            "the function 'now'",
        ),
        (
            "user",
            "$filter=toLower(mail) eq 'a'",
            "the function 'toLower'",
        ),
        (
            "user",
            "$filter=startsWith(tolower(mail),'a')",
            "the function 'tolower'",
        ),
        (
            "user",
            "$filter='a' eq mail",
            "a value on the left side of an operator",
        ),
        (
            "user",
            "$filter=otherMails/$count eq 0",
            "the path segment '$count'",
        ),
        (
            "user",
            "$filter=manager/graph.user/id eq 'a'",
            "the path segment 'graph.user'",
        ),
        (
            "user",
            "$filter=manager/microsoft.graph.user/id eq 'a'",
            "the path segment 'microsoft.graph.user'",
        ),
        (
            "user",
            "$filter=otherMails/any()",
            "'any' without a condition",
        ),
        (
            "user",
            "$filter=otherMails/any(m:id eq 'a')",
            "a condition inside 'any' that does not start with its variable",
        ),
        (
            "user",
            "$filter=otherMails/any(m:m/x/any(n:n eq 'a'))",
            "'any' inside another 'any'",
        ),
        (
            "application",
            "$filter=requiredResourceAccess/any(r:r/resourceAppId eq 'a' or r/x eq 'a')",
            "'any' with conditions on several properties",
        ),
        (
            "user",
            "$filter=employeeHireDate ge 2026-12-29T10:00:00Z",
            "the property 'employeeHireDate'",
        ),
        ("user", "$filter=city eq 'a'", "the property 'city'"),
        (
            "group",
            "$filter=classification eq 'a'",
            "the property 'classification'",
        ),
        (
            "user",
            "$select=employeeHireDate",
            "the property 'employeeHireDate'",
        ),
        ("user", "$select=manager", "the property 'manager'"),
        (
            "user",
            "$select=extension_66666666777788889999aaaaaaaaaaaa_costCentre",
            "the property 'extension_66666666777788889999aaaaaaaaaaaa_costCentre'",
        ),
        ("user", "$select=*", "'$select' with an asterisk or a path"),
        (
            "application",
            "$select=web/redirectUris",
            "'$select' with an asterisk or a path",
        ),
        (
            "user",
            "$orderby=deletedDateTime",
            "the property 'deletedDateTime'",
        ),
        (
            "user",
            "$orderby=displayName,id",
            "'$orderby' with several properties",
        ),
        ("user", "$search=NOT \"mail:a\"", "the operator 'NOT'"),
        ("user", "$search=\"city:a\"", "the property 'city'"),
        ("user", "$expand=calendar", "the relationship 'calendar'"),
        (
            "group",
            "$expand=members($select=id)",
            "an option inside '$expand'",
        ),
        (
            "group",
            "$expand=members/microsoft.graph.user",
            "'$expand' with an asterisk or a path",
        ),
        ("user", "$expand=*", "'$expand' with an asterisk or a path"),
        (
            "group",
            "$search=\"displayName:Hiking%2526Recreation\"",
            "an ampersand in '$search' that is encoded twice",
        ),
    ] {
        let sent = if query.starts_with("$expand") {
            Sent::Eventual
        } else {
            Sent::Advanced
        };
        let message = format!("fakedoor does not emulate {feature}.");
        assert_errors(
            GraphErrorCode::NotEmulated,
            &[(resource, sent, query, &message)],
        );
    }
}

#[test]
fn limits_of_the_emulator_apply_after_100_terms_or_words_and_20_parentheses() {
    for (option, term, and, unit) in [
        ("$filter", "id eq 'a'", " and ", "terms"),
        ("$search", "\"mail:a\"", " AND ", "words"),
    ] {
        let terms = |term: &str, count: usize| format!("{option}={}", vec![term; count].join(and));
        let nested =
            |depth: usize| format!("{option}={}{term}{}", "(".repeat(depth), ")".repeat(depth));
        for query in [
            terms(term, 100),
            nested(20),
            terms(&format!("({term})"), 30),
        ] {
            assert!(list("user", Sent::Advanced, &query).is_ok(), "{query}");
        }
        let many = format!("fakedoor: '{option}' takes at most 100 {unit}.");
        let deep = format!("fakedoor: '{option}' takes at most 20 nested parentheses.");
        assert_errors(
            GraphErrorCode::EmulatorLimit,
            &[
                ("user", Sent::Advanced, &terms(term, 101), &many),
                ("user", Sent::Advanced, &nested(21), &deep),
            ],
        );
    }
}

#[test]
fn every_distinct_word_of_a_search_counts_towards_the_limit() {
    let clause = |words: std::ops::Range<usize>| {
        let words: Vec<_> = words.map(|word| word.to_string()).collect();
        format!("\"displayName:{}\"", words.join(" "))
    };
    let repeated = format!("$search=\"displayName:{}\"", "a.A ".repeat(1000));
    let two_clauses = |last| format!("$search={} OR {}", clause(0..60), clause(60..last));
    for query in [&repeated, &two_clauses(100)] {
        assert!(list("user", Sent::Eventual, query).is_ok(), "{query}");
    }
    let message = "fakedoor: '$search' takes at most 100 words.";
    let empty = format!("$search={}", vec!["\"displayName: \""; 101].join(" OR "));
    assert_errors(
        GraphErrorCode::EmulatorLimit,
        &[
            ("user", Sent::Eventual, &two_clauses(101), message),
            ("user", Sent::Eventual, &empty, message),
        ],
    );
}

#[test]
fn display_text_blames_the_side_that_refuses_and_repeats_no_value() {
    for (query, text) in [
        (
            "$top=hunter2",
            "graph refuses the request with Request_BadRequest",
        ),
        (
            "$new=hunter2",
            "the emulator lacks a feature that the request needs",
        ),
        (
            &format!("$filter={}", "(".repeat(21)),
            "the request exceeds a limit of the emulator",
        ),
    ] {
        let error = list("user", Sent::Plain, query).expect_err(query);
        assert_eq!(error.to_string(), text);
    }
}

#[test]
fn advanced_query_with_a_filter_has_at_most_2048_characters_without_its_token() {
    let filter = |length: usize| {
        let query = "$count=true&$filter=startsWith(mail,'')";
        let text = "a".repeat(length - query.len());
        query.replace("''", &format!("'{text}'"))
    };
    let send = |query: &str| list("user", Sent::Eventual, query).err();
    assert_eq!(send(&filter(2048)), None);
    assert_eq!(send(&format!("{}&$skiptoken=x", filter(2048))), None);
    let without_count = filter(2049).replace("$count=true&", "$count=false&");
    assert_eq!(send(&without_count), None);
    let message = "fakedoor: an advanced query with '$filter' has at most 2048 characters.";
    let error = send(&filter(2049)).expect("the query is too long");
    assert_eq!(
        (error.code(), error.message()),
        (GraphErrorCode::RequestUnsupportedQuery, message)
    );
}
