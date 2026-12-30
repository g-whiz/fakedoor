//! Parameters in the encoding `application/x-www-form-urlencoded`, from a
//! request body or a query string.

use std::fmt;

use crate::error::Failure;

const LONGEST_LOGGED_NAME: usize = 64;

/// The decoded parameters of a request body or a query string.
///
/// Parsing never fails. A form that is not valid is marked as malformed, so
/// that the emulator can still record its parameter names and report the fault
/// at the right point of its checks.
#[derive(Default)]
pub struct Form {
    pairs: Vec<(String, String)>,
    loggable_names: Vec<LoggableName>,
    invalid_names: u32,
    malformed: bool,
}

/// The body of a request to an endpoint that reads a form.
#[derive(Debug)]
#[expect(
    clippy::exhaustive_enums,
    reason = "these are all outcomes of reading a body with a limit"
)]
pub enum FormBody {
    /// A body with the content type `application/x-www-form-urlencoded`.
    Form(Form),
    /// No body.
    Empty,
    /// A body with another content type.
    Other,
    /// A body that exceeds the limit of the server.
    TooLarge,
    /// A body that did not arrive in time.
    TimedOut,
    /// A body for which the server has no memory at the moment.
    NoMemory,
    /// A body that the client cut off or framed wrongly.
    Interrupted,
}

impl FormBody {
    /// The parameters, or `empty` for a body that holds none.
    pub(crate) fn form<'a>(&'a self, empty: &'a Form) -> &'a Form {
        match self {
            Self::Form(form) => form,
            Self::Empty
            | Self::Other
            | Self::TooLarge
            | Self::TimedOut
            | Self::NoMemory
            | Self::Interrupted => empty,
        }
    }

    /// Fails if the server could not read the body.
    pub(crate) fn check_received(&self) -> Result<(), Failure> {
        match self {
            Self::Form(_) | Self::Empty | Self::Other => Ok(()),
            Self::TooLarge => Err(Failure::BodyTooLarge),
            Self::TimedOut => Err(Failure::BodyTimedOut),
            Self::NoMemory => Err(Failure::NoMemoryForBody),
            Self::Interrupted => Err(Failure::BodyInterrupted),
        }
    }
}

/// The name of a parameter that a log may show.
pub(crate) struct LoggableName {
    pub(crate) name: String,
    /// Whether the value holds more than equals signs. Base64 text can end in
    /// one, so without such a value the name can be a secret that was sent
    /// without its parameter.
    pub(crate) has_value: bool,
}

impl Form {
    /// Reads the parameters of `encoded`.
    #[must_use]
    pub fn parse(encoded: &[u8]) -> Self {
        let mut form = Self::default();
        for part in encoded.split(|byte| *byte == b'&') {
            if part.is_empty() {
                continue;
            }
            let equals = part.iter().position(|byte| *byte == b'=');
            let (name, value) = match equals.and_then(|at| part.split_at_checked(at)) {
                Some((name, value)) => (name, value.strip_prefix(b"=").unwrap_or(value)),
                None => (part, &[][..]),
            };
            let decoded = (decode(name), decode(value));
            let loggable =
                equals.is_some() && decoded.0.as_deref().is_some_and(is_loggable_parameter_name);
            match &decoded.0 {
                Some(name) if loggable => form.loggable_names.push(LoggableName {
                    name: name.clone(),
                    has_value: has_value(value),
                }),
                Some(_) | None => form.invalid_names = form.invalid_names.saturating_add(1),
            }
            match decoded {
                (Some(name), Some(value)) => form.pairs.push((name, value)),
                (Some(name), None) => {
                    form.malformed = true;
                    form.pairs.push((name, String::new()));
                }
                (None, _) => form.malformed = true,
            }
        }
        form
    }

    /// The first value of the parameter `name`, where an empty value counts as
    /// absent.
    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(candidate, value)| candidate == name && !value.is_empty())
            .map(|(_, value)| value.as_str())
    }

    /// The first value of the parameter `name`, where a value of only spaces
    /// counts as absent too.
    pub(crate) fn get_text(&self, name: &str) -> Option<&str> {
        self.get(name).filter(|value| words(value).next().is_some())
    }

    /// Whether the parameter `name` was sent without a value.
    pub(crate) fn is_empty(&self, name: &str) -> bool {
        self.pairs
            .iter()
            .any(|(candidate, value)| candidate == name && words(value).next().is_none())
    }

    /// The parameters in `known`, encoded as a form again.
    pub(crate) fn encoded(&self, known: &[&str]) -> String {
        let pairs: Vec<_> = self
            .pairs
            .iter()
            .filter(|(name, _)| known.contains(&name.as_str()))
            .map(|(name, value)| format!("{}={}", encode(name), encode(value)))
            .collect();
        pairs.join("&")
    }

    /// Whether the encoding is invalid or one of the `known` parameters
    /// appears twice.
    pub(crate) fn is_malformed(&self, known: &[&str]) -> bool {
        self.malformed
            || known
                .iter()
                .any(|name| self.pairs.iter().filter(|pair| pair.0 == **name).count() > 1)
    }

    /// The names that a log may show.
    pub(crate) fn loggable_names(&self) -> &[LoggableName] {
        &self.loggable_names
    }

    /// The number of parameters whose name a log may not show.
    pub(crate) fn invalid_names(&self) -> u32 {
        self.invalid_names
    }
}

impl fmt::Debug for Form {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Form")
            .field("parameters", &self.pairs.len())
            .field("malformed", &self.malformed)
            .finish_non_exhaustive()
    }
}

/// Whether the text after the first equals sign is a value. A secret in base64
/// that a client sends as a name can end with more equals signs.
fn has_value(text: &[u8]) -> bool {
    text.iter().any(|byte| *byte != b'=')
}

/// The parts of a list such as `scope`, between which only a space stands.
pub(crate) fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(' ').filter(|word| !word.is_empty())
}

/// Whether a log may show `name`, which is decoded, when `encoded_value` follows
/// its equals sign. Any other name can be a secret that was sent without its
/// parameter.
#[must_use]
pub fn is_loggable_parameter(name: &str, encoded_value: &str) -> bool {
    is_loggable_parameter_name(name) && has_value(encoded_value.as_bytes())
}

fn is_loggable_parameter_name(name: &str) -> bool {
    (1..=LONGEST_LOGGED_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

/// Decodes one form-encoded name or value, or returns `None` for an invalid
/// escape or text that is not UTF-8. A plus sign stands for a space.
#[must_use]
pub fn decode(encoded: &[u8]) -> Option<String> {
    let mut decoded = Vec::with_capacity(encoded.len());
    let mut bytes = encoded.iter();
    while let Some(byte) = bytes.next() {
        decoded.push(match byte {
            b'+' => b' ',
            b'%' => hex_digit(*bytes.next()?)? << 4 | hex_digit(*bytes.next()?)?,
            other => *other,
        });
    }
    String::from_utf8(decoded).ok()
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Encodes `text` as one value of a query string.
pub(crate) fn encode(text: &str) -> String {
    const HEX: [char; 16] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F',
    ];
    let digit = |value: u8| HEX.get(usize::from(value)).copied().unwrap_or('0');
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.extend(['%', digit(byte >> 4), digit(byte & 15)]);
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Form, encode};

    proptest! {
        #[test]
        fn encoded_text_decodes_to_the_same_text(text in "\\PC{1,40}") {
            let form = Form::parse(format!("value={}", encode(&text)).as_bytes());
            prop_assert_eq!(form.get("value"), Some(text.as_str()));
            prop_assert!(!form.is_malformed(&["value"]));
        }

        #[test]
        fn arbitrary_bytes_never_panic(bytes: Vec<u8>) {
            drop(format!("{:?}", Form::parse(&bytes)));
        }
    }

    #[test]
    fn spaces_and_quotes_in_a_value_are_kept() {
        let form = Form::parse(b"client_secret=+a%22b+");
        assert_eq!(form.get("client_secret"), Some(" a\"b "));
    }

    #[test]
    fn empty_value_counts_as_absent() {
        assert_eq!(Form::parse(b"scope=&").get("scope"), None);
    }

    #[test]
    fn broken_escapes_text_that_is_not_utf8_and_repeated_names_are_malformed() {
        for body in [
            &b"scope=%"[..],
            b"scope=%4",
            b"scope=%zz",
            b"%ff=1",
            b"scope=%ff",
        ] {
            assert!(Form::parse(body).is_malformed(&["scope"]), "{body:?}");
        }
        assert!(Form::parse(b"scope=a&scope=b").is_malformed(&["scope"]));
        assert!(!Form::parse(b"other=a&other=b").is_malformed(&["scope"]));
    }

    #[test]
    fn names_without_an_equals_sign_or_with_other_characters_are_only_counted() {
        let long = "n".repeat(65);
        let body = format!("fine-1._=x&pasted-secret&sp%20ace=x&{long}=x");
        let form = Form::parse(body.as_bytes());
        assert_eq!(form.invalid_names(), 3);
        let names = form.loggable_names().iter().map(|name| &name.name);
        assert_eq!(names.collect::<Vec<_>>(), ["fine-1._"]);
    }

    #[test]
    fn debug_output_hides_names_and_values() {
        let text = format!("{:?}", Form::parse(b"client_secret=hunter2"));
        assert!(
            !text.contains("hunter2") && !text.contains("client_secret"),
            "{text}"
        );
    }
}
