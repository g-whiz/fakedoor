//! What the path of a request names.

use std::borrow::Cow;

use fakedoor_core::{GRAPH_BATCH, GraphMethod, Guid};
use percent_encoding::percent_decode_str;

use crate::tables::{Operation, Support, Tables};

pub(crate) const VERSION: &str = "v1.0";
const NAMESPACE: &str = "microsoft.graph.";
const COUNT: &str = "$count";

/// The parts of a path.
#[derive(Debug)]
pub(crate) struct Address {
    /// The tenant in front of the resource, which some clients send.
    pub(crate) tenant: Option<Guid>,
    pub(crate) destination: Destination,
}

/// What a path names, whatever the method is.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Destination {
    /// A path that the emulator models with at least one method.
    Known(Route),
    /// The path of a batch, which has no `/$count`.
    Batch,
    /// A path that Microsoft Graph has and the emulator lacks, or of which the
    /// emulator does not know whether it exists.
    NotEmulated,
    /// A path that Microsoft Graph does not have, by the first wrong segment.
    Unknown(String),
}

/// A path that matches a template of the tables.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Route {
    /// The template, such as `/users/{id}`.
    template: &'static str,
    /// Whether the path ends in `/$count`, which the template leaves out.
    pub(crate) is_count: bool,
    /// The value of each `{id}` in the template.
    pub(crate) keys: Vec<Key>,
}

/// The key of an object in a path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Key {
    pub(crate) text: String,
    /// Whether the key was written as `('...')`.
    pub(crate) is_quoted: bool,
}

/// How a segment of the path ends.
#[derive(PartialEq, Eq)]
enum Ending {
    /// Without parentheses, or with empty ones.
    Plain,
    /// As the key in parentheses of the segment before it.
    QuotedKey,
    /// In other parentheses, whose content the emulator does not read.
    Arguments,
}

struct Segment {
    text: String,
    ending: Ending,
}

impl Address {
    /// Reads a path that starts with a slash and a version.
    pub(crate) fn parse(path: &str) -> Self {
        let mut parts = path.trim_start_matches('/').split('/');
        if parts.next() != Some(VERSION) {
            return Self {
                tenant: None,
                destination: Destination::NotEmulated,
            };
        }
        let mut parts = parts.peekable();
        let tenant = parts.peek().and_then(|part| Guid::parse(part));
        if tenant.is_some() {
            parts.next();
        }
        let mut segments = Vec::new();
        for part in parts {
            let Some(text) = decoded(part) else {
                return Self {
                    tenant,
                    destination: Destination::NotEmulated,
                };
            };
            segments.extend(split_key(&text));
        }
        Self {
            tenant,
            destination: Destination::of(segments),
        }
    }
}

/// Decodes a segment, unless an escape lacks its digits or gives no UTF-8.
fn decoded(part: &str) -> Option<Cow<'_, str>> {
    let mut escapes = part.split('%').skip(1);
    let is_valid = escapes.all(|rest| {
        let digits = rest.as_bytes().first_chunk::<2>();
        digits.is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
    });
    is_valid.then(|| percent_decode_str(part).decode_utf8().ok())?
}

/// Splits `users('a')` into the collection and the key.
fn split_key(text: &str) -> Vec<Segment> {
    let plain = |text: &str| Segment {
        text: text.to_owned(),
        ending: Ending::Plain,
    };
    let parts = text
        .strip_suffix(')')
        .and_then(|text| text.split_once('('))
        .filter(|(name, _)| {
            name.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.')
        });
    let Some((name, inner)) = parts else {
        return vec![plain(text)];
    };
    if inner.is_empty() {
        return vec![plain(name)];
    }
    let quoted = inner
        .strip_prefix('\'')
        .and_then(|inner| inner.strip_suffix('\''))
        .filter(|inner| !inner.replace("\'\'", "").contains('\''));
    match quoted {
        Some(key) => vec![
            plain(name),
            Segment {
                text: key.replace("\'\'", "'"),
                ending: Ending::QuotedKey,
            },
        ],
        None => vec![Segment {
            text: name.to_owned(),
            ending: Ending::Arguments,
        }],
    }
}

/// The name of a type, or of a function, without its namespace.
fn without_namespace(text: &str) -> &str {
    text.strip_prefix(NAMESPACE)
        .or_else(|| text.strip_prefix("graph."))
        .unwrap_or(text)
}

impl Segment {
    /// Whether the segment is the fixed part `literal` of a template.
    fn is(&self, literal: &str) -> bool {
        let name = without_namespace(&self.text);
        self.ending == Ending::Plain
            && (self.text == literal
                || (name != self.text
                    && name == without_namespace(literal)
                    && (literal.starts_with(NAMESPACE) || is_function(literal))))
    }
}

/// The type of the objects below a resource, if the tables describe it.
fn type_below(resource: &str) -> Option<&'static str> {
    Some(match resource {
        "applications" => "application",
        "directoryObjects" => "directoryObject",
        "groups" => "group",
        "me" | "users" => "user",
        "oauth2PermissionGrants" => "oAuth2PermissionGrant",
        "organization" => "organization",
        "servicePrincipals" => "servicePrincipal",
        _ => return None,
    })
}

/// Whether the type `name` has the action or function `text`, so that `text` is
/// no key.
fn is_action(type_name: &str, text: &str) -> bool {
    let tables = Tables::embedded();
    [type_name, "directoryObject"].into_iter().any(|name| {
        tables
            .graph_type(name)
            .is_some_and(|graph_type| graph_type.action(without_namespace(text)).is_some())
    })
}

/// Whether any type has the action or function `name`.
fn is_function(name: &str) -> bool {
    ["application", "group", "servicePrincipal", "user"]
        .into_iter()
        .any(|type_name| is_action(type_name, name))
}

impl Destination {
    fn of(mut segments: Vec<Segment>) -> Self {
        if segments.is_empty() || segments.iter().any(|segment| segment.text.is_empty()) {
            return Self::NotEmulated;
        }
        if keys_of(GRAPH_BATCH, &segments).is_some() {
            return Self::Batch;
        }
        let is_count = segments.len() > 1
            && segments
                .last()
                .is_some_and(|last| last.ending == Ending::Plain && last.text == COUNT);
        if is_count {
            segments.pop();
        }
        match find(&segments) {
            Some((template, keys)) => Self::Known(Route {
                template,
                is_count,
                keys,
            }),
            None => first_unknown(&segments).map_or(Self::NotEmulated, |segment| {
                Self::Unknown(segment.text.clone())
            }),
        }
    }

    /// The template of the whole path, if the emulator models it.
    pub(crate) fn template(&self) -> Option<String> {
        match self {
            Self::Known(route) => Some(route.full_template()),
            Self::Batch => Some(GRAPH_BATCH.to_owned()),
            Self::NotEmulated | Self::Unknown(_) => None,
        }
    }
}

/// The template with the most fixed parts that matches, and the keys.
fn find(segments: &[Segment]) -> Option<(&'static str, Vec<Key>)> {
    let named = segments.first().and_then(|first| type_below(&first.text));
    if let (Some(type_name), Some(second)) = (named, segments.get(1))
        && second.ending == Ending::Plain
        && is_action(type_name, &second.text)
        && !Tables::embedded()
            .operations()
            .any(|operation| matches_fixed(operation.path(), segments))
    {
        return None;
    }
    let paths = Tables::embedded().operations().map(Operation::path);
    let found = paths
        .filter(|template| *template != GRAPH_BATCH)
        .filter_map(|template| {
            let keys = keys_of(template, segments)?;
            Some((keys.len(), template, keys))
        })
        .min_by_key(|(count, _, _)| *count);
    found.map(|(_, template, keys)| (template, keys))
}

/// Whether the second segment is a fixed part of `template`, which matches.
fn matches_fixed(template: &str, segments: &[Segment]) -> bool {
    template.split('/').nth(2) != Some("{id}") && keys_of(template, segments).is_some()
}

/// The keys in `segments`, if they match `template`.
fn keys_of(template: &str, segments: &[Segment]) -> Option<Vec<Key>> {
    let parts = template.split('/').skip(1);
    if parts.clone().count() != segments.len() {
        return None;
    }
    let mut keys = Vec::new();
    for (part, segment) in parts.zip(segments) {
        if part == "{id}" {
            if segment.ending == Ending::Arguments {
                return None;
            }
            keys.push(Key {
                text: segment.text.clone(),
                is_quoted: segment.ending == Ending::QuotedKey,
            });
        } else if !segment.is(part) {
            return None;
        }
    }
    Some(keys)
}

/// The first segment that Microsoft Graph certainly does not have.
///
/// The search ends where the tables do, because Microsoft Graph can have a
/// path that they do not describe.
fn first_unknown(segments: &[Segment]) -> Option<&Segment> {
    let tables = Tables::embedded();
    let (first, rest) = segments.split_first()?;
    let is_known =
        first.text.starts_with('$') || tables.resources().any(|resource| resource == first.text);
    if !is_known {
        return Some(first);
    }
    let mut type_name = type_below(&first.text)?;
    let mut is_collection = first.text != "me";
    for segment in rest {
        if segment.ending == Ending::Arguments || segment.text.starts_with('$') {
            return None;
        }
        if is_collection {
            if segment.text.starts_with(NAMESPACE) || is_action(type_name, &segment.text) {
                return None;
            }
            is_collection = false;
            continue;
        }
        if is_action(type_name, &segment.text) || segment.text != without_namespace(&segment.text) {
            return None;
        }
        let graph_type = tables.graph_type(type_name)?;
        match graph_type.navigation(&segment.text) {
            Some(Support::Modelled(navigation)) => {
                type_name = without_namespace(navigation.type_name());
                is_collection = navigation.is_collection();
            }
            Some(Support::NotModelled) => return None,
            None if graph_type.property(&segment.text).is_some() => return None,
            None => return Some(segment),
        }
    }
    None
}

fn count_of(template: &str) -> String {
    format!("{template}/{COUNT}")
}

/// What a template names.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Object,
    Collection,
    /// An action, a function, a reference, or a path below an object whose type
    /// the tables do not describe.
    Other,
}

impl Shape {
    fn of(template: &str) -> Self {
        let mut parts = template.split('/').skip(1);
        let first = parts.next().unwrap_or_default();
        let mut type_name = type_below(first);
        let mut shape = match first {
            "me" => Self::Object,
            _ => Self::Collection,
        };
        for part in parts {
            shape = match (shape, part) {
                (Self::Collection, "{id}") => Self::Object,
                (Self::Object, name) => {
                    let graph_type = type_name.and_then(|name| Tables::embedded().graph_type(name));
                    let Some(Support::Modelled(navigation)) =
                        graph_type.and_then(|graph_type| graph_type.navigation(name))
                    else {
                        return Self::Other;
                    };
                    type_name = Some(without_namespace(navigation.type_name()));
                    if navigation.is_collection() {
                        Self::Collection
                    } else {
                        Self::Object
                    }
                }
                (Self::Collection | Self::Other, _) => return Self::Other,
            };
        }
        shape
    }
}

impl Tables {
    /// The templates of all paths that the tables describe, as a fault names
    /// them. `/$count` follows only a collection.
    pub fn path_templates(&self) -> impl Iterator<Item = String> {
        self.operations().flat_map(|operation| {
            let template = operation.path();
            let count = (Shape::of(template) == Shape::Collection && template != GRAPH_BATCH)
                .then(|| count_of(template));
            [Some(template.to_owned()), count].into_iter().flatten()
        })
    }
}

impl Route {
    /// The template of the tables, without `/$count`.
    pub(crate) const fn template(&self) -> &'static str {
        self.template
    }

    /// The template of the whole path.
    pub(crate) fn full_template(&self) -> String {
        if self.is_count {
            count_of(self.template)
        } else {
            self.template.to_owned()
        }
    }

    /// Whether the kind of path rules `method` out. In the `OData` protocol, a
    /// collection has no method that changes it as a whole, and one object has no
    /// POST.
    pub(crate) fn excludes(&self, method: GraphMethod) -> bool {
        if self.is_count {
            return method != GraphMethod::Get;
        }
        match Shape::of(self.template) {
            Shape::Object => method == GraphMethod::Post,
            Shape::Collection => !matches!(method, GraphMethod::Get | GraphMethod::Post),
            Shape::Other => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Address, Destination};

    fn destination(path: &str) -> String {
        match Address::parse(path).destination {
            Destination::Known(route) => {
                let keys: Vec<_> = route.keys.iter().map(|key| key.text.as_str()).collect();
                format!("{} {}", route.full_template(), keys.join(" "))
                    .trim_end()
                    .to_owned()
            }
            Destination::Batch => "batch".to_owned(),
            Destination::NotEmulated => "not emulated".to_owned(),
            Destination::Unknown(segment) => format!("unknown {segment}"),
        }
    }

    #[test]
    fn path_leads_to_its_template_in_each_form() {
        for (path, expected) in [
            ("/v1.0/users", "/users"),
            ("/v1.0/users/$count", "/users/$count"),
            ("/v1.0/users/a%40b.test", "/users/{id} a@b.test"),
            ("/v1.0/users('o''a%40b.test')", "/users/{id} o'a@b.test"),
            ("/v1.0/users/graph.a%40b.test", "/users/{id} graph.a@b.test"),
            ("/v1.0/users/delta", "/users/delta"),
            ("/v1.0/users/delta()", "/users/delta"),
            ("/v1.0/users/microsoft.graph.delta()", "/users/delta"),
            (
                "/v1.0/directory/deletedItems/graph.user",
                "/directory/deletedItems/microsoft.graph.user",
            ),
            (
                "/v1.0/groups/1/members/2/$ref",
                "/groups/{id}/members/{id}/$ref 1 2",
            ),
            ("/v1.0/$batch", "batch"),
            ("/v1.0/users('%00')", "/users/{id} \0"),
        ] {
            assert_eq!(destination(path), expected, "{path}");
        }
    }

    #[test]
    fn path_that_graph_may_have_is_not_emulated_and_another_one_is_unknown() {
        for (path, expected) in [
            ("/v1.0", "not emulated"),
            ("/v1.0/", "not emulated"),
            ("/v1.0/users/", "not emulated"),
            ("/v1.0/$metadata", "not emulated"),
            ("/v1.0/$batch/$count", "not emulated"),
            ("/v1.0/sites/root", "not emulated"),
            ("/v1.0/users/1/messages", "not emulated"),
            ("/v1.0/users/1/displayName", "not emulated"),
            ("/v1.0/users/validateProperties", "not emulated"),
            ("/v1.0/users/1/memberOf/graph.group", "not emulated"),
            ("/v1.0/groups(uniqueName='a')", "not emulated"),
            ("/v1.0/users/%ff", "not emulated"),
            ("/v1.0/users/%zz", "not emulated"),
            ("/v1.0/users/%4", "not emulated"),
            ("/v1.0/users/%+4", "not emulated"),
            ("/beta/users", "not emulated"),
            ("/v1.0/Users", "unknown Users"),
            ("/v1.0/robots", "unknown robots"),
            ("/v1.0/graph.users", "unknown graph.users"),
            ("/v1.0/me/robots/1", "unknown robots"),
            ("/v1.0/users/1/manager/robots", "unknown robots"),
        ] {
            assert_eq!(destination(path), expected, "{path}");
        }
    }

    #[test]
    fn tenant_in_front_of_the_resource_is_read_and_left_out() {
        let tenant = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        let path = format!("/v1.0/{tenant}/users");
        let found = Address::parse(&path).tenant.map(|id| id.to_string());
        assert_eq!(found.as_deref(), Some(tenant));
        assert_eq!(destination(&path), "/users");
    }
}
