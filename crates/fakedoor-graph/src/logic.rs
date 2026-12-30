//! Conditions joined by `and`, `or`, and `not`, for filters and searches.

use crate::error::{GraphError, LimitStatus};

const LARGEST_SIZE: usize = 100;
const DEEPEST_NESTING: usize = 20;

pub(crate) enum Tree<L> {
    All(Vec<Self>),
    Any(Vec<Self>),
    Not(Box<Self>),
    Leaf(L),
}

/// Whether at least one negation surrounds a condition.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Context {
    Plain,
    Negated,
}

impl<L> Tree<L> {
    /// Whether the condition holds, or `None` if that is unknown. An unknown
    /// part matters only if the known parts do not decide the result.
    pub(crate) fn holds(&self, test: &dyn Fn(&L) -> Option<bool>) -> Option<bool> {
        match self {
            Self::All(parts) => decided(parts.iter().map(|part| part.holds(test)), false),
            Self::Any(parts) => decided(parts.iter().map(|part| part.holds(test)), true),
            Self::Not(part) => part.holds(test).map(|holds| !holds),
            Self::Leaf(leaf) => test(leaf),
        }
    }

    /// The leaves from left to right.
    pub(crate) fn leaves(&self) -> Vec<&L> {
        match self {
            Self::All(parts) | Self::Any(parts) => parts.iter().flat_map(Self::leaves).collect(),
            Self::Not(part) => part.leaves(),
            Self::Leaf(leaf) => vec![leaf],
        }
    }

    /// Replaces each leaf, and fails with the first error from left to right.
    pub(crate) fn try_map<M>(
        self,
        context: Context,
        replace: &dyn Fn(L, Context) -> Result<M, GraphError>,
    ) -> Result<Tree<M>, GraphError> {
        let each = |parts: Vec<Self>| {
            parts
                .into_iter()
                .map(|part| part.try_map(context, replace))
                .collect::<Result<Vec<_>, _>>()
        };
        Ok(match self {
            Self::All(parts) => Tree::All(each(parts)?),
            Self::Any(parts) => Tree::Any(each(parts)?),
            Self::Not(part) => Tree::Not(Box::new(part.try_map(Context::Negated, replace)?)),
            Self::Leaf(leaf) => Tree::Leaf(replace(leaf, context)?),
        })
    }
}

/// Combines `results`, of which one that is `decisive` is enough. Without one,
/// an unknown result makes the whole unknown.
pub(crate) fn decided(
    results: impl IntoIterator<Item = Option<bool>>,
    decisive: bool,
) -> Option<bool> {
    let mut combined = Some(!decisive);
    for result in results {
        match result {
            Some(holds) if holds == decisive => return Some(decisive),
            Some(_) => {}
            None => combined = None,
        }
    }
    combined
}

#[derive(Clone, Copy)]
pub(crate) enum Connective {
    And,
    Or,
}

/// A language whose terms are joined by [`Connective`]s.
pub(crate) trait Grammar {
    type Leaf;

    /// Moves past `connective` if it comes next.
    fn takes(&mut self, connective: Connective) -> bool;

    /// Reads a term, or an expression in parentheses.
    fn operand(&mut self) -> Result<Tree<Self::Leaf>, GraphError>;
}

/// Reads an expression in which `and` binds more tightly than `or`.
pub(crate) fn expression<G: Grammar>(grammar: &mut G) -> Result<Tree<G::Leaf>, GraphError> {
    joined(grammar, Connective::Or, |grammar| {
        joined(grammar, Connective::And, G::operand)
    })
}

fn joined<G: Grammar>(
    grammar: &mut G,
    connective: Connective,
    part: fn(&mut G) -> Result<Tree<G::Leaf>, GraphError>,
) -> Result<Tree<G::Leaf>, GraphError> {
    let first = part(grammar)?;
    if !grammar.takes(connective) {
        return Ok(first);
    }
    let mut parts = vec![first, part(grammar)?];
    while grammar.takes(connective) {
        parts.push(part(grammar)?);
    }
    Ok(match connective {
        Connective::And => Tree::All(parts),
        Connective::Or => Tree::Any(parts),
    })
}

/// Counts what an expression may use, so that no input causes deep recursion.
pub(crate) struct Budget {
    option: &'static str,
    unit: &'static str,
    size: usize,
    nesting: usize,
}

impl Budget {
    /// Allows [`LARGEST_SIZE`] times the `unit` in the value of `option`.
    pub(crate) const fn new(option: &'static str, unit: &'static str) -> Self {
        Self {
            option,
            unit,
            size: LARGEST_SIZE,
            nesting: DEEPEST_NESTING,
        }
    }

    pub(crate) fn add(&mut self, size: usize) -> Result<(), GraphError> {
        self.size = self.size.checked_sub(size).ok_or_else(|| {
            exceeded(&format!(
                "'{}' takes at most {LARGEST_SIZE} {}.",
                self.option, self.unit
            ))
        })?;
        Ok(())
    }

    pub(crate) fn open(&mut self) -> Result<(), GraphError> {
        self.nesting = self.nesting.checked_sub(1).ok_or_else(|| {
            exceeded(&format!(
                "'{}' takes at most {DEEPEST_NESTING} nested parentheses.",
                self.option
            ))
        })?;
        Ok(())
    }

    pub(crate) fn close(&mut self) {
        self.nesting = self.nesting.saturating_add(1);
    }
}

fn exceeded(description: &str) -> GraphError {
    GraphError::emulator_limit(LimitStatus::BadRequest, description)
}
