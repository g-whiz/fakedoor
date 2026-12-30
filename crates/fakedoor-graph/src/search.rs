//! The option `$search`.

use std::collections::BTreeSet;

use crate::error::GraphError;
use crate::logic::{Budget, Connective, Context, Grammar, Tree, expression};
use crate::object::{Cache, Object, Value, folded, read, starts_with};
use crate::property::{Cardinality, ValueType};
use crate::rules::{PropertyRules, SearchSupport, visible};
use crate::target::Target;

/// A search in properties that support it.
pub(crate) struct Search {
    terms: Tree<Term>,
    properties: BTreeSet<String>,
}

struct Phrase {
    property: String,
    text: String,
}

struct Term {
    property: String,
    wanted: Wanted,
}

enum Wanted {
    /// Each of these is the start of a word of the value.
    Words(BTreeSet<String>),
    /// The start of the value in folded characters.
    Start(String),
}

impl Search {
    /// Fails for an ampersand as version 1.0 of Microsoft Graph does, which
    /// mistakes it for the start of a parameter without a name. Clients avoid
    /// this with a second encoding, which leaves `%26` in the text.
    pub(crate) fn parse(text: &str, target: &Target<'_>) -> Result<Self, GraphError> {
        if text.contains('&') {
            return Err(GraphError::unknown_parameter(""));
        }
        if text.contains("%26") {
            return Err(GraphError::not_emulated_form(
                "an ampersand in '$search' that is encoded twice",
            ));
        }
        let mut parser = Parser {
            rest: text.trim_start(),
            budget: Budget::new("$search", "words"),
        };
        let phrases = expression(&mut parser)?;
        if !parser.rest.is_empty() {
            return Err(malformed());
        }
        let terms = phrases.try_map(Context::Plain, &|phrase, _| Term::new(phrase, target))?;
        let mut properties = BTreeSet::new();
        for term in terms.leaves() {
            parser.budget.add(term.further_words())?;
            properties.insert(term.property.clone());
        }
        Ok(Self { terms, properties })
    }

    /// Reads and splits each value at most once, whatever the number of terms.
    pub(crate) fn matches(&self, object: &impl Object) -> bool {
        let values = Cache::new(&self.properties);
        let words = Cache::new(&self.properties);
        let is_match = self.terms.holds(&|term| {
            let property = &term.property;
            let value = values.get(property, || read(object, property))?;
            Some(match &term.wanted {
                Wanted::Words(starts) => {
                    let words = words.get(property, || sorted_words(value))?;
                    !starts.is_empty() && starts.iter().all(|start| has_start(words, start))
                }
                Wanted::Start(start) => value_starts_with(value, start),
            })
        });
        is_match == Some(true)
    }
}

impl Term {
    fn new(phrase: Phrase, target: &Target<'_>) -> Result<Self, GraphError> {
        let Phrase { property, text } = phrase;
        let support = PropertyRules::of(target.resource.name(), &property).search;
        if support == SearchSupport::Unsupported || !target.source.can_search(&property) {
            return Err(unsupported());
        }
        let held = visible(target.resource, &property)?;
        let wanted = match support {
            SearchSupport::Words if held.cardinality == Cardinality::One => {
                Wanted::Words(words(&text).into_iter().collect())
            }
            SearchSupport::Prefix => Wanted::Start(folded(&text).collect()),
            SearchSupport::Words | SearchSupport::Unsupported => return Err(unsupported()),
        };
        if held.value_type != ValueType::Text {
            return Err(unsupported());
        }
        Ok(Self { property, wanted })
    }

    /// The number of words after the first, which the parser has counted.
    fn further_words(&self) -> usize {
        match &self.wanted {
            Wanted::Words(starts) => starts.len().saturating_sub(1),
            Wanted::Start(_) => 0,
        }
    }
}

fn value_starts_with(value: &Value<'_>, start: &str) -> bool {
    match value {
        Value::Text(text) => starts_with(text, start),
        Value::Collection(elements) => elements
            .iter()
            .any(|element| value_starts_with(element, start)),
        Value::Null | Value::Boolean(_) | Value::DateTime(_) | Value::Guid(_) => false,
    }
}

/// The words of `value` in an order in which [`has_start`] can find one.
fn sorted_words(value: &Value<'_>) -> Vec<String> {
    let mut found = match value {
        Value::Text(text) => {
            let mut found = words(text);
            found.extend(joined_words(text));
            found
        }
        Value::Null
        | Value::Boolean(_)
        | Value::DateTime(_)
        | Value::Guid(_)
        | Value::Collection(_) => Vec::new(),
    };
    found.sort_unstable();
    found
}

/// Whether one of the `sorted` words starts with `start`. Such a word comes
/// directly after every word that is less than `start`.
fn has_start(sorted: &[String], start: &str) -> bool {
    let first = sorted.partition_point(|word| word.as_str() < start);
    sorted
        .get(first)
        .is_some_and(|word| word.starts_with(start))
}

/// Splits `text` at spaces, symbols, digits, and each change from lowercase to
/// uppercase. A run of digits and each symbol are words too.
fn words(text: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    let mut previous = ' ';
    for character in text.chars() {
        let continues = character.is_alphanumeric()
            && previous.is_alphanumeric()
            && previous.is_numeric() == character.is_numeric()
            && !(previous.is_lowercase() && character.is_uppercase());
        match words.last_mut() {
            Some(word) if continues => word.extend(character.to_lowercase()),
            _ if character.is_whitespace() => {}
            _ => words.push(character.to_lowercase().collect()),
        }
        previous = character;
    }
    words
}

/// Joins the letters and digits that only symbols separate, such as
/// `helloworld` for `hello.world`.
fn joined_words(text: &str) -> impl Iterator<Item = String> {
    text.split_whitespace()
        .filter(|part| !part.chars().all(char::is_alphanumeric))
        .map(|part| {
            folded(part)
                .filter(|character| character.is_alphanumeric())
                .collect()
        })
}

fn unsupported() -> GraphError {
    GraphError::refused("'$search' does not support one of the named properties.")
}

fn malformed() -> GraphError {
    GraphError::refused("the value of '$search' has to have the form '\"property:text\"'.")
}

struct Parser<'a> {
    rest: &'a str,
    budget: Budget,
}

impl Parser<'_> {
    fn takes_word(&mut self, word: &str) -> bool {
        let after = self
            .rest
            .strip_prefix(word)
            .filter(|after| !after.starts_with(|next: char| next.is_ascii_alphanumeric()));
        if let Some(after) = after {
            self.rest = after.trim_start();
        }
        after.is_some()
    }

    /// Reads a text up to its closing quote. A backslash stands before a quote
    /// or a backslash that belongs to the text.
    fn phrase(&mut self) -> Result<Phrase, GraphError> {
        let quoted = self.rest.strip_prefix('"').ok_or_else(malformed)?;
        let mut content = String::new();
        let mut characters = quoted.chars();
        loop {
            match characters.next().ok_or_else(malformed)? {
                '"' => break,
                '\\' => match characters.next() {
                    Some(escaped @ ('"' | '\\')) => content.push(escaped),
                    _ => return Err(malformed()),
                },
                other => content.push(other),
            }
        }
        self.rest = characters.as_str().trim_start();
        let (property, text) = content
            .split_once(':')
            .filter(|(property, text)| !property.is_empty() && !text.is_empty())
            .ok_or_else(malformed)?;
        Ok(Phrase {
            property: property.to_owned(),
            text: text.to_owned(),
        })
    }
}

impl Grammar for Parser<'_> {
    type Leaf = Phrase;

    fn takes(&mut self, connective: Connective) -> bool {
        self.takes_word(match connective {
            Connective::And => "AND",
            Connective::Or => "OR",
        })
    }

    fn operand(&mut self) -> Result<Tree<Phrase>, GraphError> {
        if self.takes_word("NOT") {
            return Err(GraphError::not_emulated("operator", "NOT"));
        }
        if let Some(inner) = self.rest.strip_prefix('(') {
            self.budget.open()?;
            self.rest = inner.trim_start();
            let tree = expression(self)?;
            self.rest = self
                .rest
                .strip_prefix(')')
                .ok_or_else(malformed)?
                .trim_start();
            self.budget.close();
            return Ok(tree);
        }
        self.budget.add(1)?;
        self.phrase().map(Tree::Leaf)
    }
}
