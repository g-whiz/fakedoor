//! The order of a list, its pages, and its count.

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use fakedoor_graph::{GraphError, GraphErrorCode, PageKey, RawQuery, Source, Target};
use proptest::prelude::*;

use crate::support::{Item, Sent, Type, found, key, list, send};

fn named(names: &[&str]) -> Vec<Item> {
    let items = names.iter().enumerate();
    items
        .map(|(index, name)| Item::new(&format!("{index:03}")).text("displayName", name))
        .collect()
}

#[test]
fn list_is_in_the_order_of_ids_unless_the_query_sorts_it() {
    let mut items = named(&["b", "A", "B"]);
    items.push(Item::new("003"));
    items.reverse();
    for (query, expected) in [
        ("", "000 001 002 003"),
        ("$orderby=displayName", "003 001 000 002"),
        ("$orderby=displayName%20asc", "003 001 000 002"),
        ("$orderby=displayName%20desc", "000 002 001 003"),
        ("$orderby=displayName%20ASC", "003 001 000 002"),
        ("$orderby=displayName%20DESC", "000 002 001 003"),
    ] {
        assert_eq!(
            found("user", Sent::Plain, query, &items),
            expected,
            "{query}"
        );
    }
    let filtered = "$filter=startsWith(displayName,'b')&$orderby=displayName%20desc";
    assert_eq!(found("user", Sent::Advanced, filtered, &items), "000 002");
    let times = [
        Item::new("a").time("createdDateTime", 10),
        Item::new("b").time("createdDateTime", 9),
    ];
    let query = "$orderby=createdDateTime";
    assert_eq!(found("group", Sent::Advanced, query, &times), "b a");
}

#[test]
fn page_has_100_objects_unless_top_says_otherwise() {
    let items = named(&["x"; 1000]);
    for (query, expected) in [("", 100), ("$top=1", 1), ("$top=999", 999)] {
        let options = list("user", Sent::Plain, query).expect("the query is valid");
        let page = options
            .page(&items, &key(), "list")
            .expect("no token is sent");
        assert_eq!(page.objects().len(), expected);
        assert!(page.next_token().is_some());
    }
    let options = list("user", Sent::Plain, "$top=999").expect("the query is valid");
    let page = options.page(items.iter().take(999), &key(), "list");
    assert_eq!(page.expect("no token is sent").next_token(), None);
}

#[test]
fn count_covers_every_page_and_appears_on_the_first_one_only() {
    let items = named(&["a", "b", "b"]);
    let first = "$filter=displayName eq 'b'&$top=1";
    let options = list("user", Sent::Advanced, first).expect("the query is valid");
    let page = options
        .page(&items, &key(), "list")
        .expect("no token is sent");
    assert_eq!(page.count(), Some(2));
    let token = page.next_token().expect("there is a second page");
    let second = RawQuery::parse(first).next_page(token);
    let options = list("user", Sent::Advanced, &second).expect("the link is valid");
    let page = options
        .page(&items, &key(), "list")
        .expect("the token is valid");
    assert_eq!(page.objects(), [&items[2]]);
    assert_eq!(page.count(), None);
    for (sent, query) in [
        (Sent::Plain, "$count=true"),
        (Sent::Eventual, "$count=false"),
    ] {
        let options = list("user", sent, query).expect("the query is valid");
        let page = options.page(&items, &key(), "list");
        assert_eq!(page.expect("no token is sent").count(), None, "{query}");
    }
}

#[test]
fn link_keeps_the_original_options_and_replaces_the_token() {
    let query = RawQuery::parse("$filter=mail%20eq%20'a%26b'&$skiptoken=old&$top=5");
    assert_eq!(
        query.next_page("new"),
        "$filter=mail%20eq%20'a%26b'&$top=5&$skiptoken=new"
    );
}

#[test]
fn page_continues_after_the_object_of_the_token_was_deleted() {
    let mut items = named(&["a", "b", "c"]);
    let options = list("user", Sent::Plain, "$top=2").expect("the query is valid");
    let page = options
        .page(&items, &key(), "list")
        .expect("no token is sent");
    let query = RawQuery::parse("$top=2").next_page(page.next_token().expect("a second page"));
    items.remove(1);
    assert_eq!(found("user", Sent::Plain, &query, &items), "002");
}

const TOKEN_ERROR: &str =
    "fakedoor: the value of '$skiptoken' is no page token of this tenant, list, and query.";

/// The first page of the list `first` gives a token, which `second` sends.
fn second_page(
    first: (&Target<'_>, &str, &str),
    second: (&Target<'_>, &str, &str),
) -> Result<usize, GraphError> {
    let items = named(&["a", "a"]);
    let (target, list, query) = first;
    let options = send(target, Sent::Advanced, &format!("$top=1&{query}"));
    let page = options.expect("the options are valid");
    let page = page.page(&items, &key(), list).expect("no token is sent");
    let token = page.next_token().expect("there is a second page");
    let (target, list, query) = second;
    let query = RawQuery::parse(query).next_page(token);
    let options = send(target, Sent::Advanced, &query).expect("the options are valid");
    let page = options.page(&items, &key(), list)?;
    Ok(page.objects().len())
}

#[test]
fn token_is_valid_only_for_the_same_list_and_query() {
    let [users, groups, objects] = ["user", "group", "directoryObject"].map(Type);
    let query =
        "$filter=startsWith(displayName,'a')&$search=\"displayName:a\"&$orderby=displayName";
    let target = Target::new(&users, Source::Relationship);
    let first = (&target, "1", query);
    assert_eq!(second_page(first, first), Ok(1));
    let by_name = "$filter=startsWith(displayName,'a')&$search=\"displayName:a\"";
    for second in [
        (&Target::new(&groups, Source::Relationship), "1", query),
        (&Target::new(&objects, Source::Relationship), "1", query),
        (&Target::new(&users, Source::Memberships), "1", query),
        (&target.with_cast(), "1", query),
        (&target, "2", query),
        (&target, "1", &query.replace("'a'", "'A'")),
        (&target, "1", &query.replace(":a", ":A")),
        (
            &target,
            "1",
            &query.replace("$filter=startsWith(displayName,'a')&", ""),
        ),
        (&target, "1", by_name),
        (&target, "1", &format!("{query} desc")),
    ] {
        let error = second_page(first, second).expect_err("the token is refused");
        assert_eq!(error.message(), TOKEN_ERROR, "{second:?}");
    }
}

#[test]
fn token_of_another_tenant_or_with_a_change_is_refused() {
    let items = named(&["a", "b"]);
    let query = "$top=1&$orderby=displayName";
    let options = list("user", Sent::Plain, query).expect("the query is valid");
    let page = options.page(&items, &key(), "list");
    let page = page.expect("no token is sent");
    let token = page.next_token().expect("there is a second page");
    let send = |token: &str, key: &PageKey| {
        let query = RawQuery::parse(query).next_page(token);
        let options = list("user", Sent::Plain, &query).expect("the options are valid");
        options
            .page(&items, key, "list")
            .map(|page| page.objects().len())
    };
    assert_eq!(send(token, &key()), Ok(1));
    let mut refused = vec![send(token, &PageKey::from([8; 32]))];
    for end in 0..token.len() {
        refused.push(send(&token[..end], &key()));
        let other = if token[end..].starts_with('A') {
            "B"
        } else {
            "A"
        };
        let changed = format!("{}{other}{}", &token[..end], &token[end + 1..]);
        refused.push(send(&changed, &key()));
    }
    for result in refused {
        let error = result.expect_err("the token is refused");
        assert_eq!(
            (error.status(), error.code(), error.message()),
            (400, GraphErrorCode::RequestBadRequest, TOKEN_ERROR)
        );
    }
}

#[test]
fn token_does_not_show_the_value_by_which_the_list_is_sorted() {
    let items = named(&["hunter2", "z"]);
    let query = "$top=1&$select=id&$orderby=displayName";
    let options = list("user", Sent::Plain, query).expect("the query is valid");
    let page = options.page(&items, &key(), "list");
    let page = page.expect("no token is sent");
    let token = page.next_token().expect("there is a second page");
    let content = BASE64_URL_SAFE_NO_PAD.decode(token).expect("base64url");
    assert!(!String::from_utf8_lossy(&content).contains("hunter2"));
}

#[test]
fn debug_output_hides_the_key_and_the_values() {
    let query = "$filter=mail eq 'hunter2'&$skiptoken=hunter2";
    let options = list("user", Sent::Plain, query).expect("the query is valid");
    let raw = RawQuery::parse(query);
    let text = format!("{options:?} {raw:?} {:?}", PageKey::from([77; 32]));
    assert!(!text.contains("hunter2") && !text.contains("77"), "{text}");
}

proptest! {
    #[test]
    fn pages_together_are_the_whole_list(
        names in proptest::collection::vec(proptest::option::of("[abAB]{0,2}"), 0..12),
        size in 1_usize..5,
        descending: bool,
    ) {
        let items: Vec<_> = names.iter().enumerate().map(|(index, name)| {
            let item = Item::new(&format!("{index:03}"));
            match name {
                Some(name) => item.text("displayName", name),
                None => item,
            }
        }).collect();
        let direction = if descending { "desc" } else { "asc" };
        let sorted = format!("$orderby=displayName%20{direction}");
        let whole = found("user", Sent::Plain, &sorted, &items);
        let mut query = format!("{sorted}&$top={size}");
        let mut pages = Vec::new();
        for _ in 0..=items.len() {
            let options = list("user", Sent::Plain, &query).expect("the query is valid");
            let page = options.page(&items, &key(), "list").expect("the token is valid");
            pages.push(found("user", Sent::Plain, &query, &items));
            let Some(token) = page.next_token() else { break };
            query = RawQuery::parse(&query).next_page(token);
        }
        prop_assert_eq!(pages.join(" "), whole);
    }
}
