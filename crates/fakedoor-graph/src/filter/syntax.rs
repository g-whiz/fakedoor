//! The grammar of `$filter`, before any property is looked up.

use fakedoor_core::Guid;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::error::GraphError;
use crate::logic::{Budget, Connective, Context, Grammar, Tree, expression};

const OTHER_OPERATORS: [&str; 9] = [
    "gt", "lt", "has", "add", "sub", "mul", "div", "divby", "mod",
];
const OPERATORS: [&str; 8] = ["eq", "ne", "ge", "le", "in", "and", "or", "not"];

/// The functions of `OData` in lowercase, except for those that the parser
/// treats by themselves.
const OTHER_FUNCTIONS: [&str; 35] = [
    "case",
    "cast",
    "ceiling",
    "concat",
    "date",
    "day",
    "endswith",
    "floor",
    "fractionalseconds",
    "geo.distance",
    "geo.intersects",
    "geo.length",
    "hassubsequence",
    "hassubset",
    "hour",
    "indexof",
    "isof",
    "length",
    "matchespattern",
    "maxdatetime",
    "mindatetime",
    "minute",
    "month",
    "now",
    "round",
    "second",
    "startswith",
    "substring",
    "time",
    "tolower",
    "totaloffsetminutes",
    "totalseconds",
    "toupper",
    "trim",
    "year",
];

const DATE_LENGTH: usize = "2026-12-29".len();
const MINUTE_LENGTH: usize = "2026-12-29T10:00".len();
const SYSTEM_SEGMENTS: [&str; 4] = ["$count", "$it", "$root", "$this"];
const CAST_PREFIXES: [&str; 2] = ["graph.", "microsoft.graph."];

pub(super) enum Term {
    Comparison(Comparison),
    /// A condition for at least one element of the collection at `path`.
    AnyElement {
        path: String,
        condition: Tree<Comparison>,
    },
}

pub(super) struct Comparison {
    /// The path from the object, also inside `any`.
    pub(super) path: String,
    pub(super) operation: Operation,
}

pub(super) enum Operation {
    Equal(Literal),
    NotEqual(Literal),
    AtLeast(Literal),
    AtMost(Literal),
    OneOf(Vec<Literal>),
    StartsWith(String),
    EndsWith(String),
}

pub(super) enum Literal {
    Null,
    Boolean(bool),
    DateTime(OffsetDateTime),
    Guid(Guid),
    Number,
    Text(String),
}

#[derive(Clone, PartialEq, Eq)]
enum Token<'a> {
    Word(&'a str),
    Text(String),
    Open,
    Close,
    Comma,
    Slash,
    Colon,
}

/// Reads the value of `$filter`.
pub(super) fn parse(text: &str) -> Result<Tree<Term>, GraphError> {
    let mut parser = Parser {
        tokens: tokens(text).ok_or_else(GraphError::invalid_filter)?,
        next: 0,
        variable: None,
        budget: Budget::new("$filter", "terms"),
    };
    let tree = expression(&mut parser)?;
    match parser.peek() {
        None => Ok(tree),
        Some(_) => Err(GraphError::invalid_filter()),
    }
}

fn tokens(text: &str) -> Option<Vec<Token<'_>>> {
    let mut tokens = Vec::new();
    let mut rest = text.trim_start();
    while let Some(first) = rest.chars().next() {
        let symbol = match first {
            '(' => Some(Token::Open),
            ')' => Some(Token::Close),
            ',' => Some(Token::Comma),
            '/' => Some(Token::Slash),
            ':' => Some(Token::Colon),
            _ => None,
        };
        let (token, after) = if let Some(symbol) = symbol {
            (symbol, rest.get(1..)?)
        } else if first == '\'' {
            quoted(rest.get(1..)?)?
        } else {
            word(rest)?
        };
        tokens.push(token);
        rest = after.trim_start();
    }
    Some(tokens)
}

/// Reads a text up to its closing quote, where two quotes stand for one.
fn quoted(mut rest: &str) -> Option<(Token<'_>, &str)> {
    let mut text = String::new();
    loop {
        let (part, after) = rest.split_once('\'')?;
        text.push_str(part);
        let Some(next) = after.strip_prefix('\'') else {
            return Some((Token::Text(text), after));
        };
        text.push('\'');
        rest = next;
    }
}

/// Reads a name, an operator, or a value without quotes. Only a value that
/// starts with a digit, such as a time, can hold a colon, because a colon also
/// follows the variable of `any`.
fn word(rest: &str) -> Option<(Token<'_>, &str)> {
    let is_value = rest.starts_with(|first: char| first.is_ascii_digit());
    let end = rest
        .find(|character: char| {
            !(character.is_ascii_alphanumeric()
                || matches!(character, '_' | '-' | '.' | '+' | '$')
                || (is_value && character == ':'))
        })
        .unwrap_or(rest.len());
    let (word, after) = rest.split_at_checked(end)?;
    (!word.is_empty()).then_some((Token::Word(word), after))
}

fn is_name(word: &str) -> bool {
    word.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && !word.starts_with(|first: char| first.is_ascii_digit())
}

/// Reads a value without quotes. A date without a time means its start in UTC,
/// and a time can leave out its seconds.
fn literal(word: &str) -> Option<Literal> {
    match word {
        "null" => return Some(Literal::Null),
        "true" => return Some(Literal::Boolean(true)),
        "false" => return Some(Literal::Boolean(false)),
        _ => {}
    }
    if let Some(guid) = Guid::parse(word) {
        return Some(Literal::Guid(guid));
    }
    if !word.starts_with(|first: char| first.is_ascii_digit() || first == '-') {
        return None;
    }
    let time = match word.split_at_checked(MINUTE_LENGTH) {
        Some((minute, rest)) if rest.starts_with(['Z', 'z', '+', '-']) => {
            OffsetDateTime::parse(&format!("{minute}:00{rest}"), &Rfc3339)
        }
        None if word.len() == DATE_LENGTH => {
            OffsetDateTime::parse(&format!("{word}T00:00:00Z"), &Rfc3339)
        }
        Some(_) | None => OffsetDateTime::parse(word, &Rfc3339),
    };
    if let Ok(time) = time {
        return Some(Literal::DateTime(time));
    }
    word.parse::<f64>().is_ok().then_some(Literal::Number)
}

/// The error for a `word` where only an operator can stand, if more follows.
fn unexpected_operator(word: &str) -> GraphError {
    let lowercase = word.to_ascii_lowercase();
    let is_known = |operators: &[&str]| operators.contains(&lowercase.as_str());
    match word {
        "not" | "NOT" => GraphError::invalid_filter(),
        "eq" | "ne" | "ge" | "le" | "in" | "and" | "AND" | "or" | "OR" => {
            GraphError::not_emulated_form("a Boolean value or function as an operand")
        }
        _ if is_known(&OTHER_OPERATORS) || is_known(&OPERATORS) => {
            GraphError::not_emulated("operator", word)
        }
        _ => GraphError::invalid_filter(),
    }
}

/// The error for the function `word`, which the parser cannot read here.
fn unexpected_function(word: &str) -> GraphError {
    let lowercase = word.to_ascii_lowercase();
    if lowercase == "contains" {
        GraphError::contains()
    } else if OTHER_FUNCTIONS.contains(&lowercase.as_str()) {
        GraphError::not_emulated("function", word)
    } else {
        GraphError::invalid_filter()
    }
}

struct Variable<'a> {
    name: &'a str,
    collection: String,
}

struct Parser<'a> {
    tokens: Vec<Token<'a>>,
    next: usize,
    /// The variable of the `any` around the present position.
    variable: Option<Variable<'a>>,
    budget: Budget,
}

/// What a path leads to.
enum Target<'a> {
    Property(String),
    /// The function `name` on the collection at the path, up to its opening
    /// parenthesis.
    Collection {
        path: String,
        name: &'a str,
    },
}

impl Grammar for Parser<'_> {
    type Leaf = Term;

    fn takes(&mut self, connective: Connective) -> bool {
        let spellings = match connective {
            Connective::And => ["and", "AND"],
            Connective::Or => ["or", "OR"],
        };
        self.takes_either(spellings)
    }

    fn operand(&mut self) -> Result<Tree<Term>, GraphError> {
        let mut negations = 0_usize;
        while self.takes_either(["not", "NOT"]) {
            negations = negations.saturating_add(1);
        }
        let mut tree = if self.takes_token(&Token::Open) {
            self.nested()?
        } else {
            self.budget.add(1)?;
            Tree::Leaf(self.term()?)
        };
        if negations > 0 {
            tree = Tree::Not(Box::new(tree));
            if negations.is_multiple_of(2) {
                tree = Tree::Not(Box::new(tree));
            }
        }
        match self.peek() {
            None | Some(Token::Close | Token::Word("and" | "or" | "AND" | "OR")) => Ok(tree),
            Some(Token::Word(word)) if self.tokens.get(self.next.saturating_add(1)).is_some() => {
                Err(unexpected_operator(word))
            }
            Some(_) => Err(GraphError::invalid_filter()),
        }
    }
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Token<'a>> {
        self.tokens.get(self.next)
    }

    fn advance(&mut self) -> Option<Token<'a>> {
        let token = self.peek().cloned();
        self.next = self.next.saturating_add(1);
        token
    }

    fn takes_token(&mut self, token: &Token<'_>) -> bool {
        let found = self.peek() == Some(token);
        if found {
            self.next = self.next.saturating_add(1);
        }
        found
    }

    /// Moves past an operator, which the documentation of Microsoft Graph
    /// writes in lowercase or in uppercase.
    fn takes_either(&mut self, spellings: [&str; 2]) -> bool {
        spellings
            .into_iter()
            .any(|spelling| self.takes_token(&Token::Word(spelling)))
    }

    fn expect(&mut self, token: &Token<'_>) -> Result<(), GraphError> {
        if self.takes_token(token) {
            Ok(())
        } else {
            Err(GraphError::invalid_filter())
        }
    }

    fn word(&mut self) -> Result<&'a str, GraphError> {
        match self.advance() {
            Some(Token::Word(word)) => Ok(word),
            _ => Err(GraphError::invalid_filter()),
        }
    }

    /// Reads an expression whose opening parenthesis is already read.
    fn nested(&mut self) -> Result<Tree<Term>, GraphError> {
        self.budget.open()?;
        let tree = expression(self)?;
        self.expect(&Token::Close)?;
        self.budget.close();
        Ok(tree)
    }

    fn term(&mut self) -> Result<Term, GraphError> {
        let starts_with_literal = match self.peek() {
            Some(Token::Text(_)) => true,
            Some(Token::Word(word)) => literal(word).is_some(),
            _ => false,
        };
        if starts_with_literal {
            self.advance();
            let operator = self.word()?;
            return Err(if OPERATORS.contains(&operator) {
                GraphError::not_emulated_form("a value on the left side of an operator")
            } else {
                unexpected_operator(operator)
            });
        }
        if let (Some(Token::Word(name)), Some(Token::Open)) =
            (self.peek(), self.tokens.get(self.next.saturating_add(1)))
        {
            let operation: fn(String) -> Operation = match *name {
                "startsWith" | "startswith" => Operation::StartsWith,
                "endsWith" | "endswith" => Operation::EndsWith,
                other => return Err(unexpected_function(other)),
            };
            self.next = self.next.saturating_add(2);
            return self.text_function(operation);
        }
        match self.target()? {
            Target::Property(path) => Ok(Term::Comparison(Comparison {
                path,
                operation: self.operation()?,
            })),
            Target::Collection { path, name: "any" } => self.any(path),
            Target::Collection { name: "all", .. } => Err(GraphError::all()),
            Target::Collection { name, .. } => Err(unexpected_function(name)),
        }
    }

    fn text_function(&mut self, operation: fn(String) -> Operation) -> Result<Term, GraphError> {
        let path = match self.target()? {
            Target::Property(path) => path,
            Target::Collection { .. } => return Err(GraphError::invalid_filter()),
        };
        self.expect(&Token::Comma)?;
        let Some(Token::Text(text)) = self.advance() else {
            return Err(GraphError::invalid_filter());
        };
        self.expect(&Token::Close)?;
        Ok(Term::Comparison(Comparison {
            path,
            operation: operation(text),
        }))
    }

    fn target(&mut self) -> Result<Target<'a>, GraphError> {
        let mut segments = Vec::new();
        loop {
            let word = self.word()?;
            if self.takes_token(&Token::Open) {
                return if segments.is_empty() {
                    Err(unexpected_function(word))
                } else {
                    Ok(Target::Collection {
                        path: self.path_from_object(&segments)?,
                        name: word,
                    })
                };
            }
            let is_cast = CAST_PREFIXES
                .into_iter()
                .any(|prefix| word.starts_with(prefix));
            if SYSTEM_SEGMENTS.contains(&word) || is_cast {
                return Err(GraphError::not_emulated("path segment", word));
            }
            if !is_name(word) {
                return Err(GraphError::invalid_filter());
            }
            segments.push(word);
            if !self.takes_token(&Token::Slash) {
                return Ok(Target::Property(self.path_from_object(&segments)?));
            }
        }
    }

    /// Joins `segments` to a path from the object, with the collection in the
    /// place of the variable.
    fn path_from_object(&self, segments: &[&str]) -> Result<String, GraphError> {
        let Some(variable) = &self.variable else {
            return Ok(segments.join("/"));
        };
        match segments {
            [first, rest @ ..] if *first == variable.name => {
                let mut path = variable.collection.clone();
                for segment in rest {
                    path.push('/');
                    path.push_str(segment);
                }
                Ok(path)
            }
            _ => Err(GraphError::not_emulated_form(
                "a condition inside 'any' that does not start with its variable",
            )),
        }
    }

    fn any(&mut self, path: String) -> Result<Term, GraphError> {
        if self.takes_token(&Token::Close) {
            return Err(GraphError::not_emulated_form("'any' without a condition"));
        }
        let name = self.word()?;
        if !is_name(name) {
            return Err(GraphError::invalid_filter());
        }
        self.expect(&Token::Colon)?;
        let outer = self.variable.replace(Variable {
            name,
            collection: path.clone(),
        });
        let condition = self.nested()?;
        self.variable = outer;
        let condition = condition.try_map(Context::Plain, &|term, _| match term {
            Term::Comparison(comparison) => Ok(comparison),
            Term::AnyElement { .. } => {
                Err(GraphError::not_emulated_form("'any' inside another 'any'"))
            }
        })?;
        Ok(Term::AnyElement { path, condition })
    }

    fn operation(&mut self) -> Result<Operation, GraphError> {
        match self.word()? {
            "eq" => self.literal().map(Operation::Equal),
            "ne" => self.literal().map(Operation::NotEqual),
            "ge" => self.literal().map(Operation::AtLeast),
            "le" => self.literal().map(Operation::AtMost),
            "in" => {
                self.expect(&Token::Open)?;
                let mut values = vec![self.literal()?];
                while self.takes_token(&Token::Comma) {
                    values.push(self.literal()?);
                }
                self.expect(&Token::Close)?;
                Ok(Operation::OneOf(values))
            }
            other if self.peek().is_some() => Err(unexpected_operator(other)),
            _ => Err(GraphError::invalid_filter()),
        }
    }

    fn literal(&mut self) -> Result<Literal, GraphError> {
        match self.advance() {
            Some(Token::Text(text)) => Ok(Literal::Text(text)),
            Some(Token::Word(word)) => literal(word).ok_or_else(|| {
                if self.peek() == Some(&Token::Open) {
                    unexpected_function(word)
                } else {
                    GraphError::invalid_filter()
                }
            }),
            _ => Err(GraphError::invalid_filter()),
        }
    }
}
