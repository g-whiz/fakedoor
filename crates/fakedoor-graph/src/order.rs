//! The option `$orderby`, and the place of each object in a list.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

use crate::error::GraphError;
use crate::object::{Object, Value, folded, read};
use crate::property::{Cardinality, ValueType};
use crate::rules::{Held, PropertyRules, SortSupport, visible};
use crate::target::{QueryMode, Target};

#[derive(Serialize)]
pub(crate) struct Order {
    property: String,
    direction: Direction,
}

#[derive(Clone, Copy, Serialize)]
enum Direction {
    Ascending,
    Descending,
}

/// The place of an object, which does not depend on the other objects.
#[derive(Serialize, Deserialize)]
pub(crate) struct Position {
    key: SortKey,
    id: String,
}

/// The value by which a list is sorted. A missing value comes first.
#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum SortKey {
    Missing,
    Text(String),
    Seconds(u64),
}

impl Order {
    pub(crate) fn parse(
        text: &str,
        target: &Target<'_>,
        mode: QueryMode,
    ) -> Result<Self, GraphError> {
        if text.contains(',') {
            return Err(GraphError::not_emulated_form(
                "'$orderby' with several properties",
            ));
        }
        let words: Vec<_> = text.split_whitespace().collect();
        let (property, direction) = match words.as_slice() {
            [property] | [property, "asc" | "ASC"] => (*property, Direction::Ascending),
            [property, "desc" | "DESC"] => (*property, Direction::Descending),
            _ => {
                return Err(GraphError::refused(
                    "the value of '$orderby' has to be a property, and 'asc' or 'desc'.",
                ));
            }
        };
        let is_supported = match PropertyRules::of(target.resource.name(), property).sort {
            SortSupport::Unsupported => false,
            SortSupport::AdvancedQuery => mode == QueryMode::Advanced,
            SortSupport::Always => mode == QueryMode::Advanced || !target.needs_advanced_query(),
        };
        if !is_supported {
            return Err(GraphError::unsupported_sorting());
        }
        let is_sortable = match visible(target.resource, property)? {
            Held {
                value_type: ValueType::Text | ValueType::DateTime,
                cardinality,
            } => cardinality == Cardinality::One,
            Held {
                value_type: ValueType::Boolean | ValueType::Guid | ValueType::Other,
                ..
            } => false,
        };
        if !is_sortable {
            return Err(GraphError::unsupported_sorting());
        }
        Ok(Self {
            property: property.to_owned(),
            direction,
        })
    }
}

impl Position {
    pub(crate) fn of(object: &impl Object, order: Option<&Order>) -> Self {
        let key = order.map_or(SortKey::Missing, |order| {
            match read(object, &order.property) {
                Value::Text(text) => SortKey::Text(folded(&text).collect()),
                Value::DateTime(time) => SortKey::Seconds(time.as_seconds()),
                Value::Null | Value::Boolean(_) | Value::Guid(_) | Value::Collection(_) => {
                    SortKey::Missing
                }
            }
        });
        Self {
            key,
            id: object.id().into_owned(),
        }
    }

    /// Compares two places in `order`. Objects with the same value follow the
    /// order of their `id`.
    pub(crate) fn compare(&self, other: &Self, order: Option<&Order>) -> Ordering {
        let by_key = match order.map(|order| order.direction) {
            Some(Direction::Descending) => other.key.cmp(&self.key),
            Some(Direction::Ascending) | None => self.key.cmp(&other.key),
        };
        by_key.then_with(|| self.id.cmp(&other.id))
    }
}
