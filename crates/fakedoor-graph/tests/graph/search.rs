//! Which objects a search selects, and how often it reads them.

use crate::support::{Counted, Item, Sent, found, key, list};

fn assert_found(items: &[Item], cases: &[(&str, &str)]) {
    for (search, expected) in cases {
        let query = format!("$search={search}");
        let ids = found("group", Sent::Eventual, &query, items);
        assert_eq!(ids, *expected, "{search}");
    }
}

#[test]
fn display_name_and_description_match_at_the_start_of_every_wanted_word() {
    let groups = [
        Item::new("a")
            .text("displayName", "HelloWorld42 Team")
            .text("description", "All of (Finance)"),
        Item::new("b").text("displayName", "hello.world"),
        Item::new("c").text("displayName", "othello"),
        Item::new("d").text("displayName", "\u{674e}\u{56db}(David Li)"),
        Item::new("e").text("displayName", "\u{84dd}\u{8272}group"),
        Item::new("f").text("displayName", "HELLOworld"),
    ];
    assert_found(
        &groups,
        &[
            ("\"displayName:HELL\"", "a b f"),
            ("\"displayName:world\"", "a b"),
            ("\"displayName:42\"", "a"),
            ("\"displayName:2\"", ""),
            ("\"displayName:team hello\"", "a"),
            ("\"displayName:.\"", "b"),
            ("\"displayName:helloworld\"", "b f"),
            ("\"displayName:%20\"", ""),
            ("\"description:finance\"", "a"),
            ("\"displayName:\u{674e}\u{56db}(David Li)\"", "d"),
            ("\"displayName:David)\"", "d"),
            ("\"displayName:(\u{674e}\u{56db}\"", "d"),
            ("\"displayName:Li \u{674e}\"", "d"),
            ("\"displayName:\u{84dd}\u{8272}\"", "e"),
            ("\"displayName:group\"", ""),
        ],
    );
}

#[test]
fn connectives_and_parentheses_stand_outside_the_quotes() {
    let groups = [
        Item::new("a").text("displayName", "hello team"),
        Item::new("b").text("displayName", "say hello"),
    ];
    let [say, hello, team] = ["say", "hello", "team"].map(|text| format!("\"displayName:{text}\""));
    assert_found(
        &groups,
        &[
            (&format!("{say} OR {hello} AND {team}"), "a b"),
            (&format!("({say} OR {hello}) AND {team}"), "a"),
            (&format!("{hello}&$filter=id eq 'b'"), "b"),
        ],
    );
}

#[test]
fn other_properties_match_only_at_their_start_and_with_escaped_quotes() {
    let users = [
        Item::new("a").text("mail", "a\"b\\c@example.com"),
        Item::new("b")
            .text("mail", "x.a@example.com")
            .texts("otherMails", &["y@example.com", "A@example.com"]),
    ];
    for (search, expected) in [
        ("\"mail:A\\\"b\\\\C\"", "a"),
        ("\"mail:a\"", "a"),
        ("\"otherMails:a@\"", "b"),
    ] {
        let query = format!("$search={search}");
        let ids = found("user", Sent::Eventual, &query, &users);
        assert_eq!(ids, expected, "{search}");
    }
}

#[test]
fn search_reads_and_splits_a_value_once_for_all_its_clauses() {
    let clauses: Vec<_> = (0..90)
        .map(|word| format!("\"displayName:{word}\""))
        .collect();
    let query = format!("$search={} OR \"displayName:world\"", clauses.join(" OR "));
    let options = list("group", Sent::Eventual, &query).expect("the query is valid");
    let group = Counted::default();
    let page = options.page([&group], &key(), "list");
    assert_eq!(page.expect("no token is sent").objects().len(), 1);
    assert_eq!(group.reads(), 1);
}

#[test]
fn search_does_not_split_a_value_that_cannot_change_the_result() {
    let query = "$search=\"displayName:nobody\" AND \"description:hello\"";
    let options = list("group", Sent::Eventual, query).expect("the query is valid");
    let group = Counted::default();
    let page = options.page([&group], &key(), "list");
    assert_eq!(page.expect("no token is sent").objects().len(), 0);
    assert_eq!(group.reads(), 1);
}
