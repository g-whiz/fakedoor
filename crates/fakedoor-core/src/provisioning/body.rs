//! The request bodies: a new resource, and the operations of a PATCH in both
//! dialects.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::Resource;
use super::json::Json;
use super::mapping::{MappedValue, Scalar, manager};
use super::path::{ADDRESS, AttributePath, ENTERPRISE_SCHEMA, Name, USER_SCHEMA, member};
use super::target::Dialect;
use super::target_id::TargetId;

const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const MICROSOFT_GROUP_SCHEMA: &str =
    "http://schemas.microsoft.com/2006/11/ResourceManagement/ADSCIM/2.0/Group";
const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

/// The attributes that come first in a new resource, in this order.
const FIRST: [&str; 3] = ["externalId", "userName", "active"];
/// The parts of a name that come first, in this order.
const FIRST_NAMES: [&str; 3] = ["formatted", "familyName", "givenName"];
/// The body that creates a resource with `values`.
pub(super) fn creation(resource: Resource, values: &[MappedValue]) -> Json {
    let mut attributes: Vec<(String, Json)> = Vec::new();
    let mut enterprise: Vec<(String, Json)> = Vec::new();
    let mut nested: BTreeMap<&Name, Vec<(String, Json)>> = BTreeMap::new();
    let mut lists: BTreeMap<&Name, Vec<Entry<'_>>> = BTreeMap::new();
    for mapped in values {
        let Some(value) = &mapped.value else {
            continue;
        };
        let value = value.to_json();
        match &mapped.path {
            AttributePath::Simple(attribute) => attributes.push((attribute.to_string(), value)),
            AttributePath::Enterprise(attribute) => enterprise.push((attribute.to_string(), value)),
            AttributePath::Nested { attribute, sub } => {
                let parts = nested.entry(attribute).or_default();
                parts.push((sub.to_string(), value));
            }
            AttributePath::Filtered {
                attribute,
                kind,
                sub,
            } => {
                let entries = lists.entry(attribute).or_default();
                let value = (sub.to_string(), value);
                match entries.iter_mut().find(|entry| entry.kind == kind) {
                    Some(entry) => entry.values.push(value),
                    None => entries.push(Entry {
                        kind,
                        values: vec![value],
                    }),
                }
            }
        }
    }
    for (attribute, mut parts) in nested {
        sort_with_first(&mut parts, &FIRST_NAMES);
        attributes.push((attribute.to_string(), Json::Object(parts)));
    }
    for (attribute, mut entries) in lists {
        entries.sort_by_key(|entry| entry.kind);
        let entries = entries
            .into_iter()
            .map(|entry| entry.into_json(attribute))
            .collect();
        attributes.push((attribute.to_string(), Json::List(entries)));
    }
    attributes.push((
        "meta".to_owned(),
        Json::object([("resourceType", Json::text(resource.name()))]),
    ));
    match resource {
        Resource::User => sort_with_first(&mut attributes, &FIRST),
        Resource::Group => sort_with_first(&mut attributes, &["externalId", "displayName"]),
    }
    let schemas = match resource {
        Resource::User => [USER_SCHEMA, ENTERPRISE_SCHEMA],
        Resource::Group => [GROUP_SCHEMA, MICROSOFT_GROUP_SCHEMA],
    };
    attributes.insert(0, ("schemas".to_owned(), Json::texts(&schemas)));
    if !enterprise.is_empty() {
        sort_with_first(&mut enterprise, &[]);
        attributes.push((ENTERPRISE_SCHEMA.to_owned(), Json::Object(enterprise)));
    }
    Json::Object(attributes)
}

/// One entry of a list such as `emails`.
struct Entry<'a> {
    kind: &'a Name,
    values: Vec<(String, Json)>,
}

impl Entry<'_> {
    /// The entry in the list `attribute`, which is one of those that a mapping
    /// can fill: `addresses`, `emails`, or `phoneNumbers`.
    fn into_json(mut self, attribute: &Name) -> Json {
        let is_address = attribute.is_any_of(&["addresses"]);
        if is_address {
            for part in ADDRESS {
                let is_known = |(sub, _): &(String, _)| sub.eq_ignore_ascii_case(part);
                if !self.values.iter().any(is_known) {
                    self.values.push((part.to_owned(), Json::Null));
                }
            }
        }
        sort_with_first(&mut self.values, &[]);
        let is_primary = !is_address && self.kind.is_any_of(&["work"]);
        let primary = ("primary".to_owned(), Json::Flag(is_primary));
        let kind = ("type".to_owned(), Json::text(self.kind.as_str()));
        if attribute.is_any_of(&["emails"]) {
            self.values.insert(0, kind);
            self.values.push(primary);
        } else {
            self.values.splice(0..0, [primary, kind]);
        }
        Json::Object(self.values)
    }
}

/// Sorts by name, except that the names in `first` come first, in their order.
fn sort_with_first(entries: &mut [(String, Json)], first: &[&str]) {
    entries.sort_by_cached_key(|(name, _)| {
        let rank = first
            .iter()
            .position(|known| known.eq_ignore_ascii_case(name));
        (rank.unwrap_or(first.len()), name.to_ascii_lowercase())
    });
}

/// A difference between the directory and the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Change {
    pub(super) path: AttributePath,
    pub(super) value: Scalar,
    /// Whether the target has no value yet.
    is_new: bool,
}

/// What a comparison with a resource of the target found.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Difference {
    pub(super) changes: Vec<Change>,
    /// The paths where only the target has a value.
    pub(super) not_cleared: Vec<String>,
}

pub(super) fn compare(values: &[MappedValue], resource: &Value) -> Difference {
    let mut difference = Difference::default();
    for MappedValue { path, value } in values {
        let current = path.find(resource);
        match value {
            Some(value) if !current.is_some_and(|current| value.equals(current)) => {
                difference.changes.push(Change {
                    path: path.clone(),
                    value: value.clone(),
                    is_new: current.is_none(),
                });
            }
            None if current.is_some() => difference.not_cleared.push(path.to_string()),
            Some(_) | None => {}
        }
    }
    difference
}

/// The manager that a resource of the target shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ShownManager {
    Nobody,
    Known(TargetId),
    /// The target shows a manager without a usable ID.
    Unusable,
    /// The emulator has not read the user yet.
    Unread,
}

impl ShownManager {
    pub(super) fn is(&self, wanted: Option<&TargetId>) -> bool {
        match (self, wanted) {
            (Self::Nobody, None) => true,
            (Self::Known(shown), Some(wanted)) => shown == wanted,
            (Self::Nobody | Self::Known(_) | Self::Unusable | Self::Unread, _) => false,
        }
    }
}

pub(super) fn manager_of(resource: &Value) -> ShownManager {
    let Some(shown) = manager().find(resource) else {
        return ShownManager::Nobody;
    };
    if shown.as_object().is_some_and(Map::is_empty) {
        return ShownManager::Nobody;
    }
    let id = member(shown, "value").unwrap_or(&Value::Bool(false));
    match id.as_str() {
        Some("") => ShownManager::Nobody,
        None if id.is_null() => ShownManager::Nobody,
        id => id
            .and_then(TargetId::new)
            .map_or(ShownManager::Unusable, ShownManager::Known),
    }
}

#[derive(Clone, Copy)]
enum Verb {
    Add,
    Replace,
    Remove,
}

impl Verb {
    const fn in_dialect(self, dialect: Dialect) -> &'static str {
        match (self, dialect) {
            (Self::Add, Dialect::Default) => "Add",
            (Self::Add, Dialect::Flagged) => "add",
            (Self::Replace, Dialect::Default) => "Replace",
            (Self::Replace, Dialect::Flagged) => "replace",
            (Self::Remove, Dialect::Default) => "Remove",
            (Self::Remove, Dialect::Flagged) => "remove",
        }
    }
}

fn operation(dialect: Dialect, verb: Verb, path: &str, value: Json) -> Json {
    Json::object([
        ("op", Json::text(verb.in_dialect(dialect))),
        ("path", Json::text(path)),
        ("value", value),
    ])
}

fn patch(operations: Vec<Json>) -> Json {
    Json::object([
        ("schemas", Json::texts(&[PATCH_SCHEMA])),
        ("Operations", Json::List(operations)),
    ])
}

/// The PATCH body for `changes`, which are in the order of the mappings.
pub(super) fn update(dialect: Dialect, changes: &[Change]) -> Json {
    let single = |change: &Change, verb| {
        let value = change.value.to_patch_json(dialect);
        operation(dialect, verb, &change.path.to_string(), value)
    };
    if dialect == Dialect::Default {
        let verb = |change: &Change| {
            if change.is_new {
                Verb::Add
            } else {
                Verb::Replace
            }
        };
        return patch(
            changes
                .iter()
                .map(|change| single(change, verb(change)))
                .collect(),
        );
    }
    let (filtered, simple): (Vec<_>, Vec<_>) =
        changes.iter().partition(|change| change.path.is_filtered());
    let (added, replaced): (Vec<_>, Vec<_>) = simple.into_iter().partition(|change| change.is_new);
    let mut operations: Vec<_> = filtered
        .into_iter()
        .map(|change| single(change, Verb::Replace))
        .chain(added.into_iter().map(|change| single(change, Verb::Add)))
        .collect();
    match replaced.as_slice() {
        [] => {}
        [change] => operations.push(single(change, Verb::Replace)),
        several => {
            let merged = several
                .iter()
                .map(|change| (change.path.to_string(), change.value.to_patch_json(dialect)))
                .collect();
            operations.push(Json::object([
                ("op", Json::text(Verb::Replace.in_dialect(dialect))),
                ("value", Json::Object(merged)),
            ]));
        }
    }
    patch(operations)
}

/// The PATCH body that sets the manager to a target ID, or clears it.
pub(super) fn manager_update(dialect: Dialect, target_id: Option<&str>) -> Json {
    let verb = target_id.map_or(Verb::Replace, |_| Verb::Add);
    patch(vec![operation(
        dialect,
        verb,
        &manager().to_string(),
        Json::text(target_id.unwrap_or_default()),
    )])
}

/// The PATCH body that adds the members with these target IDs.
pub(super) fn member_addition(dialect: Dialect, target_ids: &[&str]) -> Json {
    let members = target_ids
        .iter()
        .map(|id| Json::object([("$ref", Json::Null), ("value", Json::text(id))]))
        .collect();
    patch(vec![operation(
        dialect,
        Verb::Add,
        "members",
        Json::List(members),
    )])
}

/// The PATCH body that removes the members with these target IDs.
pub(super) fn member_removal(dialect: Dialect, target_ids: &[&str]) -> Json {
    let remove = Json::text(Verb::Remove.in_dialect(dialect));
    patch(match dialect {
        Dialect::Default => {
            let members = target_ids
                .iter()
                .map(|id| Json::object([("value", Json::text(id))]))
                .collect();
            vec![operation(
                dialect,
                Verb::Remove,
                "members",
                Json::List(members),
            )]
        }
        Dialect::Flagged => target_ids
            .iter()
            .map(|id| {
                let id = Value::from(*id);
                let path = format!("members[value eq {id}]");
                Json::object([("op", remove.clone()), ("path", Json::Text(path))])
            })
            .collect(),
    })
}
