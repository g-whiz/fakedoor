//! The query string of a request, before its options are checked.

use std::fmt;

use fakedoor_core::{decode_form_text, is_loggable_parameter};
use percent_encoding::{AsciiSet, CONTROLS, PercentEncode, utf8_percent_encode};

const OPTIONS: [&str; 13] = [
    "$apply",
    "$compute",
    "$count",
    "$deltatoken",
    "$expand",
    "$filter",
    "$format",
    "$orderby",
    "$search",
    "$select",
    "$skip",
    "$skiptoken",
    "$top",
];

/// The consistency that the header `ConsistencyLevel` asks for. Microsoft
/// Graph supports some queries only on its index, which can lag behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[expect(clippy::exhaustive_enums, reason = "a query is one or the other")]
pub enum ConsistencyLevel {
    /// The header is absent or has another value.
    Default,
    /// The header is `eventual`.
    Eventual,
}

impl ConsistencyLevel {
    /// Reads the value of the header, if the request has it. The comparison
    /// distinguishes between uppercase and lowercase.
    #[must_use]
    pub fn from_header(value: Option<&str>) -> Self {
        match value {
            Some("eventual") => Self::Eventual,
            Some(_) | None => Self::Default,
        }
    }
}

/// A note for the request log about something that Microsoft Graph ignores
/// without an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Note {
    /// `$count=true` without the header `ConsistencyLevel: eventual`.
    CountIgnored,
    /// A filter that selects nothing, because it names a property that the
    /// token may not see.
    FilterOnHiddenProperty,
}

impl Note {
    /// The note as the request log shows it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CountIgnored => "countIgnored",
            Self::FilterOnHiddenProperty => "filterOnHiddenProperty",
        }
    }
}

/// The query string of a request, split into its parameters.
///
/// Reading never fails, so that a request with an error can still be logged.
///
/// # Examples
///
/// ```
/// use fakedoor_graph::RawQuery;
///
/// let query = RawQuery::parse("$top=5&secret&colour=red");
/// assert!(query.recognized_names().eq(["$top"]));
/// assert!(query.unrecognized_names().eq(["colour"]));
/// assert_eq!(query.hidden_names(), 1);
/// ```
pub struct RawQuery {
    parameters: Vec<Parameter>,
}

pub(crate) struct Parameter {
    encoded: String,
    pub(crate) name: Name,
    /// The decoded value, or `None` if its encoding is invalid.
    pub(crate) value: Option<String>,
}

pub(crate) enum Name {
    /// One of [`OPTIONS`], with or without a value.
    Option(&'static str),
    /// Another name that a log and an error may show.
    Other(String),
    /// A name that can be a secret that was sent without its parameter, or
    /// whose encoding is invalid.
    Hidden,
}

impl RawQuery {
    /// Splits `encoded`, which is the text after the question mark.
    #[must_use]
    pub fn parse(encoded: &str) -> Self {
        let parts = encoded.split('&').filter(|part| !part.is_empty());
        Self {
            parameters: parts.map(Parameter::parse).collect(),
        }
    }

    pub(crate) fn parameters(&self) -> &[Parameter] {
        &self.parameters
    }

    /// The number of characters without the page token, which the client did not
    /// write.
    pub(crate) fn length(&self) -> usize {
        let own = self
            .parameters
            .iter()
            .filter(|parameter| !matches!(parameter.name, Name::Option("$skiptoken")))
            .map(|parameter| parameter.encoded.chars().count());
        let separators = own.clone().count().saturating_sub(1);
        own.sum::<usize>().saturating_add(separators)
    }

    pub(crate) fn asks_for_count(&self) -> bool {
        self.parameters.iter().any(|parameter| {
            matches!(parameter.name, Name::Option("$count"))
                && parameter.value.as_deref() == Some("true")
        })
    }

    pub(crate) fn has_search(&self) -> bool {
        self.recognized_names().any(|name| name == "$search")
    }

    /// The names of the query options that the emulator knows, including those
    /// that it answers with an error.
    pub fn recognized_names(&self) -> impl Iterator<Item = &str> {
        self.parameters
            .iter()
            .filter_map(|parameter| match parameter.name {
                Name::Option(name) => Some(name),
                Name::Other(_) | Name::Hidden => None,
            })
    }

    /// The names of other parameters that a log may show.
    pub fn unrecognized_names(&self) -> impl Iterator<Item = &str> {
        self.parameters
            .iter()
            .filter_map(|parameter| match &parameter.name {
                Name::Other(name) => Some(name.as_str()),
                Name::Option(_) | Name::Hidden => None,
            })
    }

    /// The number of parameters whose name can be a secret.
    #[must_use]
    pub fn hidden_names(&self) -> usize {
        self.parameters
            .iter()
            .filter(|parameter| matches!(parameter.name, Name::Hidden))
            .count()
    }

    /// The notes for the request log that do not depend on the type of the
    /// objects, whether or not the query is valid.
    #[must_use]
    pub fn notes(&self, consistency: ConsistencyLevel) -> Vec<Note> {
        if self.asks_for_count() && consistency == ConsistencyLevel::Default {
            vec![Note::CountIgnored]
        } else {
            Vec::new()
        }
    }

    /// The query string of the link to the next page, which has the original
    /// options and the `token` of [`Page::next_token`](crate::Page::next_token).
    ///
    /// The item of a batch can have characters in its query that an address
    /// cannot, so they are encoded.
    #[must_use]
    pub fn next_page(&self, token: &str) -> String {
        let mut query = String::new();
        for parameter in &self.parameters {
            if !matches!(parameter.name, Name::Option("$skiptoken")) {
                query.extend(encoded(&parameter.encoded));
                query.push('&');
            }
        }
        query.push_str("$skiptoken=");
        query.push_str(token);
        query
    }
}

impl fmt::Debug for RawQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RawQuery")
            .field("parameters", &self.parameters.len())
            .finish_non_exhaustive()
    }
}

impl Parameter {
    fn parse(encoded: &str) -> Self {
        let (name, value) = encoded.split_once('=').unwrap_or((encoded, ""));
        let name = decode_form_text(name.as_bytes()).map_or(Name::Hidden, |name| {
            if let Some(option) = OPTIONS.into_iter().find(|option| *option == name) {
                Name::Option(option)
            } else if is_loggable_parameter(name.strip_prefix('$').unwrap_or(&name), value) {
                Name::Other(name)
            } else {
                Name::Hidden
            }
        });
        Self {
            encoded: encoded.to_owned(),
            name,
            value: decode_form_text(value.as_bytes()),
        }
    }
}

/// The characters that neither a path nor a query can have. A `%` starts an
/// escape and stays.
const INVALID_IN_ADDRESS: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'<')
    .add(b'>')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// Encodes what an address cannot have in `text`, which is a path or a query.
pub(crate) fn encoded(text: &str) -> PercentEncode<'_> {
    utf8_percent_encode(text, INVALID_IN_ADDRESS)
}

/// Whether `name` is an option without its dollar sign.
pub(crate) fn lacks_dollar_sign(name: &str) -> bool {
    OPTIONS
        .into_iter()
        .any(|option| option.strip_prefix('$') == Some(name))
}
