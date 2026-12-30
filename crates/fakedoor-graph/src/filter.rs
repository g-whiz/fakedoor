//! The option `$filter`.

mod syntax;

use std::collections::{BTreeSet, HashSet};

use fakedoor_core::{Guid, UnixTime};
use time::OffsetDateTime;

use self::syntax::{Comparison, Literal, Operation, Term};
use crate::error::GraphError;
use crate::logic::{Context, Tree, decided};
use crate::object::{Cache, Object, Value, folded, read, starts_with};
use crate::property::{Cardinality, Property, ValueType};
use crate::rules::{
    Availability, FilterSupport, Held, Operator, PropertyRules, held, is_hidden, outer_paths,
};
use crate::target::{QueryMode, Target};

const MOST_VALUES: usize = 15;
const LONGEST_EQUAL_TEXT: usize = 120;

/// A filter whose properties exist and support its operators.
pub(crate) struct Filter {
    conditions: Tree<Condition>,
    paths: BTreeSet<String>,
    names_a_hidden_property: bool,
}

enum Condition {
    Value { path: String, test: Test },
    AnyElement { path: String, tests: Tree<Test> },
}

enum Test {
    OneOf(Operands),
    NoneOf(Operands),
    AtLeast(OffsetDateTime),
    AtMost(OffsetDateTime),
    /// The start in folded characters.
    StartsWith(String),
    /// The end in folded characters.
    EndsWith(String),
}

/// The values to which a property is compared for equality.
struct Operands {
    value_type: ValueType,
    candidates: Candidates,
}

enum Candidates {
    One(Operand),
    Many {
        operands: HashSet<Operand>,
        /// The number of characters in the longest text.
        longest_text: usize,
    },
}

#[derive(PartialEq, Eq, Hash)]
enum Operand {
    Null,
    Boolean(bool),
    DateTime(OffsetDateTime),
    Guid(Guid),
    /// A text in folded characters.
    Text(String),
}

impl Filter {
    pub(crate) fn parse(
        text: &str,
        target: &Target<'_>,
        mode: QueryMode,
    ) -> Result<Self, GraphError> {
        let checker = Checker { target, mode };
        let conditions = syntax::parse(text)?.try_map(Context::Plain, &|term, context| {
            checker.condition(term, context)
        })?;
        let paths: BTreeSet<_> = conditions
            .leaves()
            .into_iter()
            .map(|condition| match condition {
                Condition::Value { path, .. } | Condition::AnyElement { path, .. } => path.clone(),
            })
            .collect();
        let names_a_hidden_property = paths.iter().any(|path| is_hidden(target.resource, path));
        Ok(Self {
            conditions,
            paths,
            names_a_hidden_property,
        })
    }

    pub(crate) const fn names_a_hidden_property(&self) -> bool {
        self.names_a_hidden_property
    }

    /// Leaves out an object for which the result is unknown. A filter that names
    /// a hidden property leaves out every object, so that the result does not
    /// depend on the hidden value.
    pub(crate) fn matches(&self, object: &impl Object) -> bool {
        if self.names_a_hidden_property {
            return false;
        }
        let values = Cache::new(&self.paths);
        let result = self.conditions.holds(&|condition| match condition {
            Condition::Value { path, test } => test.holds(values.get(path, || read(object, path))?),
            Condition::AnyElement { path, tests } => {
                match values.get(path, || read(object, path))? {
                    Value::Collection(elements) => any_holds(elements, tests),
                    Value::Null => Some(false),
                    Value::Text(_) | Value::Boolean(_) | Value::DateTime(_) | Value::Guid(_) => {
                        None
                    }
                }
            }
        });
        result == Some(true)
    }
}

/// Whether one of the `elements` meets the condition. An element that is null
/// does not, if the condition is unknown for it.
fn any_holds(elements: &[Value<'_>], tests: &Tree<Test>) -> Option<bool> {
    let results = elements.iter().map(|element| {
        let result = tests.holds(&|test| test.holds(element));
        if *element == Value::Null {
            Some(result == Some(true))
        } else {
            result
        }
    });
    decided(results, true)
}

impl Test {
    /// Whether `value` passes, or `None` if that is unknown. As `OData` says, a
    /// function of null is unknown, and `ge` and `le` with null are false.
    fn holds(&self, value: &Value<'_>) -> Option<bool> {
        match self {
            Self::OneOf(operands) => operands.contain(value),
            Self::NoneOf(operands) => operands.contain(value).map(|found| !found),
            Self::AtLeast(bound) => compare_time(value, |time| time >= *bound),
            Self::AtMost(bound) => compare_time(value, |time| time <= *bound),
            Self::StartsWith(start) => text(value).map(|text| starts_with(text, start)),
            Self::EndsWith(end) => text(value).map(|text| {
                let mut characters = folded(text).rev();
                end.chars()
                    .rev()
                    .all(|expected| characters.next() == Some(expected))
            }),
        }
    }
}

fn compare_time(value: &Value<'_>, test: impl Fn(OffsetDateTime) -> bool) -> Option<bool> {
    match value {
        Value::DateTime(time) => instant(*time).map(test),
        Value::Null => Some(false),
        Value::Text(_) | Value::Boolean(_) | Value::Guid(_) | Value::Collection(_) => None,
    }
}

fn text<'a>(value: &'a Value<'_>) -> Option<&'a str> {
    match value {
        Value::Text(text) => Some(text),
        Value::Null
        | Value::Boolean(_)
        | Value::DateTime(_)
        | Value::Guid(_)
        | Value::Collection(_) => None,
    }
}

fn instant(time: UnixTime) -> Option<OffsetDateTime> {
    let since_epoch = i64::try_from(time.as_seconds()).ok()?;
    OffsetDateTime::from_unix_timestamp(since_epoch).ok()
}

impl Operands {
    fn new<'a>(
        value_type: ValueType,
        literals: impl IntoIterator<Item = &'a Literal>,
    ) -> Result<Self, GraphError> {
        let operands: Vec<_> = literals
            .into_iter()
            .map(|literal| operand(value_type, literal))
            .collect::<Result<_, _>>()?;
        let candidates = match <[Operand; 1]>::try_from(operands) {
            Ok([operand]) => Candidates::One(operand),
            Err(operands) => {
                let longest_text = operands.iter().map(Operand::text_length).max();
                Candidates::Many {
                    longest_text: longest_text.unwrap_or_default(),
                    operands: operands.into_iter().collect(),
                }
            }
        };
        Ok(Self {
            value_type,
            candidates,
        })
    }

    /// Compares `value` in place with one operand, and otherwise looks it up
    /// once, whatever the number of operands.
    fn contain(&self, value: &Value<'_>) -> Option<bool> {
        is_of(value, self.value_type).then(|| match &self.candidates {
            Candidates::One(operand) => operand.equals(value),
            Candidates::Many {
                operands,
                longest_text,
            } => Operand::of(value, longest_text.saturating_add(1))
                .is_some_and(|operand| operands.contains(&operand)),
        })
    }
}

/// Whether `value` is null or of the kind `value_type`.
const fn is_of(value: &Value<'_>, value_type: ValueType) -> bool {
    match value {
        Value::Null => true,
        Value::Text(_) => matches!(value_type, ValueType::Text),
        Value::Boolean(_) => matches!(value_type, ValueType::Boolean),
        Value::DateTime(_) => matches!(value_type, ValueType::DateTime),
        Value::Guid(_) => matches!(value_type, ValueType::Guid),
        Value::Collection(_) => false,
    }
}

impl Operand {
    /// The operand that equals `value`, with no more than the first characters
    /// of a text, as many as `length` says.
    fn of(value: &Value<'_>, length: usize) -> Option<Self> {
        match value {
            Value::Null => Some(Self::Null),
            Value::Text(text) => Some(Self::Text(folded(text).take(length).collect())),
            Value::Boolean(value) => Some(Self::Boolean(*value)),
            Value::DateTime(time) => instant(*time).map(Self::DateTime),
            Value::Guid(guid) => Some(Self::Guid(*guid)),
            Value::Collection(_) => None,
        }
    }

    fn equals(&self, value: &Value<'_>) -> bool {
        match self {
            Self::Null => *value == Value::Null,
            Self::Boolean(operand) => *value == Value::Boolean(*operand),
            Self::DateTime(operand) => {
                matches!(value, Value::DateTime(time) if instant(*time) == Some(*operand))
            }
            Self::Guid(operand) => *value == Value::Guid(*operand),
            Self::Text(operand) => text(value).is_some_and(|text| folded(text).eq(operand.chars())),
        }
    }

    fn text_length(&self) -> usize {
        match self {
            Self::Text(text) => text.chars().count(),
            Self::Null | Self::Boolean(_) | Self::DateTime(_) | Self::Guid(_) => 0,
        }
    }
}

struct Checker<'a> {
    target: &'a Target<'a>,
    mode: QueryMode,
}

impl Checker<'_> {
    fn condition(&self, term: Term, context: Context) -> Result<Condition, GraphError> {
        match term {
            Term::Comparison(comparison) => {
                let test = self.test(&comparison, Cardinality::One, context)?;
                Ok(Condition::Value {
                    path: comparison.path,
                    test,
                })
            }
            Term::AnyElement { path, condition } => self.any_element(&path, condition, context),
        }
    }

    /// Checks the condition of an `any` on `collection`. The values that it
    /// reads form one list, so it can read only one property of each element.
    fn any_element(
        &self,
        collection: &str,
        comparisons: Tree<Comparison>,
        context: Context,
    ) -> Result<Condition, GraphError> {
        let path = match comparisons.leaves().first() {
            Some(first) => first.path.clone(),
            None => return Err(GraphError::invalid_filter()),
        };
        let tests = comparisons.try_map(context, &|comparison, context| {
            if comparison.path == path {
                self.test(&comparison, Cardinality::Many, context)
            } else {
                Err(GraphError::not_emulated_form(
                    "'any' with conditions on several properties",
                ))
            }
        })?;
        let resource = self.target.resource;
        let continues_a_collection = outer_paths(collection)
            .filter_map(|outer| resource.property(outer))
            .any(|outer| match outer {
                Property::Held { cardinality, .. } | Property::Hidden { cardinality, .. } => {
                    cardinality == Cardinality::Many
                }
                Property::Constant | Property::NotHeld => false,
            });
        if continues_a_collection || held(resource, collection)?.cardinality == Cardinality::One {
            return Err(GraphError::invalid_filter());
        }
        Ok(Condition::AnyElement { path, tests })
    }

    fn test(
        &self,
        comparison: &Comparison,
        cardinality: Cardinality,
        context: Context,
    ) -> Result<Test, GraphError> {
        let Comparison { path, operation } = comparison;
        let resource = self.target.resource;
        let unsupported = || GraphError::unsupported_filter_clause(path, resource.name());
        let (availability, operators) = match PropertyRules::of(resource.name(), path).filter {
            FilterSupport::Unsupported => return Err(unsupported()),
            FilterSupport::Unmodelled => {
                return Err(GraphError::not_emulated("property", path));
            }
            FilterSupport::Operators(availability, operators) => (availability, operators),
        };
        let property = held(resource, path)?;
        if property.cardinality != cardinality {
            return Err(GraphError::invalid_filter());
        }
        let needed = needed_operators(operation, context);
        if self.mode == QueryMode::Simple {
            if needed.contains(&Operator::Negation) {
                return Err(GraphError::negation_outside_advanced_query());
            }
            if needed.contains(&Operator::EndsWith) && operators.contains(&Operator::EndsWith) {
                return Err(GraphError::ends_with_outside_advanced_query());
            }
            if availability == Availability::AdvancedQuery || self.target.needs_advanced_query() {
                return Err(unsupported());
            }
        }
        if !needed.iter().all(|operator| operators.contains(operator)) {
            return Err(unsupported());
        }
        if self.mode == QueryMode::Simple && needed.contains(&Operator::Null) {
            return Err(GraphError::advanced_query_needed("a comparison with null"));
        }
        self.operand_test(property, operation)
    }

    fn operand_test(&self, property: Held, operation: &Operation) -> Result<Test, GraphError> {
        let is_simple = self.mode == QueryMode::Simple;
        let value_type = property.value_type;
        let text = |text: &str| match value_type {
            ValueType::Text => Ok(folded(text).collect()),
            ValueType::Boolean | ValueType::DateTime | ValueType::Guid | ValueType::Other => {
                Err(GraphError::invalid_filter())
            }
        };
        Ok(match operation {
            Operation::Equal(literal) => {
                if let Literal::Text(text) = literal
                    && is_simple
                    && text.chars().count() > LONGEST_EQUAL_TEXT
                {
                    return Err(GraphError::text_too_long(LONGEST_EQUAL_TEXT));
                }
                Test::OneOf(Operands::new(value_type, [literal])?)
            }
            Operation::OneOf(literals) => {
                if is_simple && literals.len() > MOST_VALUES {
                    return Err(GraphError::too_many_values(MOST_VALUES));
                }
                Test::OneOf(Operands::new(value_type, literals)?)
            }
            Operation::NotEqual(literal) => Test::NoneOf(Operands::new(value_type, [literal])?),
            Operation::AtLeast(literal) => Test::AtLeast(time(value_type, literal)?),
            Operation::AtMost(literal) => Test::AtMost(time(value_type, literal)?),
            Operation::StartsWith(start) => Test::StartsWith(text(start)?),
            Operation::EndsWith(end) => Test::EndsWith(text(end)?),
        })
    }
}

/// The operators that a property has to support for `operation`.
fn needed_operators(operation: &Operation, context: Context) -> Vec<Operator> {
    let equality = |literal: &Literal| match literal {
        Literal::Null => Operator::Null,
        Literal::Boolean(_)
        | Literal::DateTime(_)
        | Literal::Guid(_)
        | Literal::Number
        | Literal::Text(_) => Operator::Equal,
    };
    let mut needed = match operation {
        Operation::Equal(literal) => vec![equality(literal)],
        Operation::NotEqual(literal) => vec![equality(literal), Operator::Negation],
        Operation::OneOf(literals) => {
            let mut needed: Vec<_> = literals.iter().map(equality).collect();
            needed.push(Operator::In);
            needed
        }
        Operation::AtLeast(_) | Operation::AtMost(_) => vec![Operator::Range],
        Operation::StartsWith(_) => vec![Operator::StartsWith],
        Operation::EndsWith(_) => vec![Operator::EndsWith],
    };
    if context == Context::Negated {
        needed.push(Operator::Negation);
    }
    needed
}

fn operand(value_type: ValueType, literal: &Literal) -> Result<Operand, GraphError> {
    match (value_type, literal) {
        (_, Literal::Null) => Ok(Operand::Null),
        (ValueType::Text, Literal::Text(text)) => Ok(Operand::Text(folded(text).collect())),
        (ValueType::Boolean, Literal::Boolean(value)) => Ok(Operand::Boolean(*value)),
        (ValueType::DateTime, Literal::DateTime(time)) => Ok(Operand::DateTime(*time)),
        (ValueType::Guid, Literal::Guid(guid)) => Ok(Operand::Guid(*guid)),
        (
            ValueType::Text
            | ValueType::Boolean
            | ValueType::DateTime
            | ValueType::Guid
            | ValueType::Other,
            Literal::Text(_)
            | Literal::Boolean(_)
            | Literal::DateTime(_)
            | Literal::Guid(_)
            | Literal::Number,
        ) => Err(GraphError::invalid_filter()),
    }
}

fn time(value_type: ValueType, literal: &Literal) -> Result<OffsetDateTime, GraphError> {
    match operand(value_type, literal)? {
        Operand::DateTime(time) => Ok(time),
        Operand::Null | Operand::Boolean(_) | Operand::Guid(_) | Operand::Text(_) => {
            Err(GraphError::invalid_filter())
        }
    }
}
