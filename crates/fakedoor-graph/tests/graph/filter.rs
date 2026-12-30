//! Which objects a filter selects.

use fakedoor_graph::Value;

use crate::support::{Counted, Item, RESOURCE, Sent, found, key, list};

fn users() -> Vec<Item> {
    vec![
        Item::new("a")
            .text("displayName", "Adele O'Hara")
            .text("mail", "adele@example.com")
            .texts("otherMails", &["a@example.org", "b@example.net"])
            .with("accountEnabled", Value::Boolean(true))
            .time("createdDateTime", 1_800_000_000),
        Item::new("b")
            .text("displayName", "Ben")
            .text("companyName", "Contoso")
            .texts("otherMails", &[])
            .with("accountEnabled", Value::Boolean(false))
            .time("createdDateTime", 1_800_000_001),
        Item::new("c").text("displayName", "\u{c9}va"),
    ]
}

fn assert_found(sent: Sent, cases: &[(&str, &str)]) {
    for (filter, expected) in cases {
        let query = format!("$filter={filter}");
        assert_eq!(found("user", sent, &query, &users()), *expected, "{filter}");
    }
}

#[test]
fn default_operators_compare_text_without_case() {
    assert_found(
        Sent::Plain,
        &[
            ("displayName eq 'BEN'", "b"),
            ("displayName%20eq+'adele o''hara'", "a"),
            ("displayName eq '%C3%A9VA'", "c"),
            ("displayName eq 'Be'", ""),
            ("id eq 'B'", "b"),
            ("displayName in ('ben', 'nobody','\u{e9}va')", "b c"),
            ("startsWith(displayName,'aD')", "a"),
            ("startswith(displayName, 'Ben Smith')", ""),
            ("accountEnabled eq false", "b"),
        ],
    );
}

#[test]
fn times_compare_with_their_zone_and_fraction_and_dates_start_at_midnight() {
    assert_found(
        Sent::Plain,
        &[
            ("createdDateTime ge 2027-01-15T08:00:00Z", "a b"),
            ("createdDateTime ge 2027-01-15T08:00:00.5Z", "b"),
            ("createdDateTime le 2027-01-15T10:00:00%2B02:00", "a"),
            ("createdDateTime ge 2027-01-15", "a b"),
            ("createdDateTime ge 2027-01-16", ""),
            ("createdDateTime le 2027-01-15T10:00%2B02:00", "a"),
        ],
    );
}

#[test]
fn and_binds_more_tightly_than_or_and_parentheses_change_that() {
    assert_found(
        Sent::Plain,
        &[
            ("id eq 'a' or id eq 'b' and displayName eq 'nobody'", "a"),
            ("(id eq 'a' or id eq 'b') and displayName eq 'nobody'", ""),
            ("id eq 'a' OR id eq 'b' OR id eq 'c' AND id eq 'x'", "a b"),
        ],
    );
}

#[test]
fn any_needs_one_element_that_meets_the_whole_condition() {
    assert_found(
        Sent::Plain,
        &[
            ("otherMails/any(m:m eq 'B@example.net')", "a"),
            (
                "otherMails/any (m:startsWith(m,'x') or startsWith(m,'a'))",
                "a",
            ),
            (
                "otherMails/any(m:startsWith(m,'a') and m eq 'b@example.net')",
                "",
            ),
        ],
    );
}

#[test]
fn advanced_query_adds_negation_null_and_the_end_of_a_text() {
    assert_found(
        Sent::Advanced,
        &[
            ("displayName ne 'ben'", "a c"),
            (
                "companyName ne null and NOT(companyName eq 'Microsoft')",
                "b",
            ),
            ("not startsWith(displayName,'b')", "a c"),
            ("not not id eq 'a'", "a"),
            ("not (id eq 'a' or id eq 'b')", "c"),
            ("not otherMails/any(m:endsWith(m,'.ORG'))", "b c"),
            ("mail eq null", "b c"),
            ("mail in ('adele@example.com', null)", "a b c"),
            ("createdDateTime eq null", "c"),
            ("endsWith(mail,'EXAMPLE.com')", "a"),
            ("endswith(mail,'x.adele@example.com')", ""),
        ],
    );
}

#[test]
fn function_of_null_is_unknown_and_so_is_its_negation() {
    assert_found(
        Sent::Advanced,
        &[
            ("not startsWith(mail,'x')", "a"),
            ("not endsWith(mail,'example.com')", ""),
            ("not (startsWith(mail,'x') or id eq 'x')", "a"),
            ("not (startsWith(mail,'x') and id eq 'x')", "a b c"),
            ("startsWith(mail,'x') or id eq 'b'", "b"),
            ("not (createdDateTime ge 2027-01-15)", "c"),
            ("mail ne 'x'", "a b c"),
        ],
    );
}

#[test]
fn value_of_another_kind_matches_neither_a_comparison_nor_its_negation() {
    let wrong = [Item::new("a")
        .with("displayName", Value::Boolean(true))
        .text("accountEnabled", "true")
        .with("otherMails", Value::Collection(vec![Value::Boolean(true)]))
        .text("createdDateTime", "2027-01-15")];
    for filter in [
        "displayName eq 'true'",
        "displayName ne 'true'",
        "not startsWith(displayName,'t')",
        "accountEnabled ne false",
        "otherMails/any(m:m eq 'true')",
        "not otherMails/any(m:m eq 'true')",
        "createdDateTime ge 2020-01-01",
        "not (createdDateTime ge 2020-01-01)",
    ] {
        let query = format!("$filter={filter}");
        assert_eq!(
            found("user", Sent::Advanced, &query, &wrong),
            "",
            "{filter}"
        );
    }
}

#[test]
fn long_list_of_values_finds_the_values_that_it_holds_exactly() {
    let values: Vec<_> = (0..150).map(|number| format!("'Name{number}'")).collect();
    let query = format!("$filter=displayName in ({},null)", values.join(","));
    let items = [
        Item::new("a").text("displayName", "NAME149"),
        Item::new("b").text("displayName", "name150"),
        Item::new("c").text("displayName", "name1490"),
        Item::new("d"),
    ];
    assert_eq!(found("user", Sent::Advanced, &query, &items), "a d");
}

#[test]
fn guid_without_quotes_selects_the_app_role_assignments_of_a_resource() {
    let assignments = [
        Item::new("a").guid("resourceId", RESOURCE),
        Item::new("b").guid("resourceId", "aaaaaaaa-0000-4000-8000-000000000002"),
    ];
    let query = format!("$filter=resourceId eq {}", RESOURCE.to_uppercase());
    let ids = found("appRoleAssignment", Sent::Plain, &query, &assignments);
    assert_eq!(ids, "a");
}

#[test]
fn collection_in_a_structure_and_structures_in_a_collection_can_be_filtered() {
    let applications = [
        Item::new("a").texts("web/redirectUris", &["https://a.example/"]),
        Item::new("b").texts("requiredResourceAccess/resourceAppId", &[RESOURCE]),
    ];
    let resource = format!("requiredResourceAccess/any(r:r/resourceAppId eq '{RESOURCE}')");
    for (filter, expected) in [
        ("web/redirectUris/any(u:u eq 'https://a.example/')", "a"),
        (&resource, "b"),
    ] {
        let query = format!("$filter={filter}");
        let ids = found("application", Sent::Advanced, &query, &applications);
        assert_eq!(ids, expected, "{filter}");
    }
}

#[test]
fn element_that_is_null_meets_no_condition_on_its_text() {
    let mails = Value::Collection(vec![Value::Null]);
    let items = [Item::new("a").with("otherMails", mails)];
    let query = "$filter=not otherMails/any(m:startsWith(m,'x'))";
    assert_eq!(found("user", Sent::Advanced, query, &items), "a");
}

#[test]
fn filter_reads_a_value_once_for_all_its_terms() {
    let terms = vec!["startsWith(displayName,'x')"; 50].join(" or ");
    let query = format!("$filter={terms} or displayName eq 'hello world'");
    let options = list("user", Sent::Plain, &query).expect("the query is valid");
    let user = Counted::default();
    let page = options.page([&user], &key(), "list");
    assert_eq!(page.expect("no token is sent").objects().len(), 1);
    assert_eq!(user.reads(), 1);
}
