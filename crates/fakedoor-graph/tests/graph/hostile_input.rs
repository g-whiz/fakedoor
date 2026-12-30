//! Input that is corrupt, cut off, or far too large.

use fakedoor_graph::{ConsistencyLevel, CountQuery, ObjectQuery, RawQuery, Source, Target};
use proptest::prelude::*;

use crate::support::{Item, Sent, Type, key, list, send};

const FILTER: &str = "not (startsWith(displayName,'a''b') or otherMails/any(m:m eq 'x' and endsWith(m,'\u{e9}'))) and createdDateTime ge 2026-12-29T10:00:00%2B01:00 and id in ('a', 'b') or accountEnabled ne true";
const SEARCH: &str = "(\"displayName:a \\\" \\\\ \u{e9}\" AND \"mail:x\") OR \"displayName:b\"";
const REPLACEMENTS: [&str; 13] = [
    "", "'", "\"", "(", ")", "\\", " ", ",", "/", ":", "$", "%25", "\u{130}",
];

/// Sends `query` as every kind of request, of which a list and a count are
/// advanced queries.
fn run(query: &str) {
    let item = Item::new("a")
        .text("displayName", "a'b")
        .texts("otherMails", &["x"]);
    let users = Type("user");
    let target = Target::new(&users, Source::Collection);
    if let Ok(options) = send(&target, Sent::Advanced, query) {
        drop(options.page([&item], &key(), "list"));
    }
    let query = RawQuery::parse(query);
    if let Ok(options) = CountQuery::new(&query, &target, ConsistencyLevel::Eventual) {
        options.count([&item]);
    }
    drop(ObjectQuery::new(&query, &users));
}

#[test]
fn filter_or_search_that_is_cut_off_or_changed_never_panics() {
    for (option, text) in [("$filter", FILTER), ("$search", SEARCH)] {
        let query = format!("{option}={text}");
        assert!(list("user", Sent::Advanced, &query).is_ok(), "{query}");
        for (at, character) in text.char_indices() {
            let (start, rest) = text.split_at(at);
            let end = &rest[character.len_utf8()..];
            run(&format!("{option}={start}"));
            for replacement in REPLACEMENTS {
                run(&format!("{option}={start}{replacement}{end}"));
            }
        }
    }
}

#[test]
fn hundreds_of_thousands_of_parts_never_overflow_the_stack() {
    const TIMES: usize = 300_000;
    for part in [
        "(",
        "not ",
        "not(",
        "otherMails/any(m:",
        "id eq 'a' and ",
        "a/",
        "'",
    ] {
        run(&format!("$filter={}", part.repeat(TIMES)));
    }
    let negations = "not ".repeat(TIMES);
    run(&format!("$filter={negations}id eq 'a'"));
    for part in ["(", "\"mail:a\" AND ", "\\", "\"\\\""] {
        run(&format!("$search={}", part.repeat(TIMES)));
    }
}

proptest! {
    #[test]
    fn arbitrary_text_never_panics(text in "\\PC{0,60}") {
        for option in [
            "", "$filter=", "$search=", "$orderby=", "$select=", "$expand=", "$top=", "$skiptoken=",
        ] {
            run(&format!("{option}{text}"));
        }
    }

    #[test]
    fn arbitrary_tokens_of_the_grammar_never_panic(
        parts in proptest::collection::vec(
            proptest::sample::select(vec![
                "(", ")", ",", "/", ":", " ", "'", "''", "'a'", "null", "true", "1", "-", "eq",
                "in", "ge", "and", "or", "not", "any", "all", "startsWith", "endsWith", "contains",
                "id", "m", "otherMails", "displayName", "2026-12-29T10:00:00Z", "$count",
                "\"mail:a\"", "AND", "OR",
            ]),
            0..25,
        ),
        separator in proptest::sample::select(vec!["", " "]),
    ) {
        let text = parts.join(separator);
        run(&format!("$filter={text}"));
        run(&format!("$search={text}"));
    }
}
