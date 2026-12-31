//! The interface through which a query reads an object.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::sync::Arc;

use fakedoor_core::{Guid, UnixTime};

/// The value of a property.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a new kind of value changes how every query compares"
)]
pub enum Value<'a> {
    /// No value.
    Null,
    /// A text.
    Text(Cow<'a, str>),
    /// A Boolean.
    Boolean(bool),
    /// A time in whole seconds.
    DateTime(UnixTime),
    /// A GUID.
    Guid(Guid),
    /// The elements of a collection.
    Collection(Vec<Self>),
}

/// An object that a list can contain.
pub trait Object {
    /// The `id`, which is unique in the list and decides the order of objects
    /// that a query does not sort.
    fn id(&self) -> Cow<'_, str>;

    /// The value at `path`, in the form that
    /// [`ResourceType::property`](crate::ResourceType::property) describes.
    ///
    /// A query asks only for a property that is held there, and reads `id`
    /// through [`Self::id`]. For a value or an element of another kind than the
    /// one described, a comparison is unknown, so that neither it nor its
    /// negation selects the object.
    fn value(&self, path: &str) -> Value<'_>;
}

impl<T: Object + ?Sized> Object for &T {
    fn id(&self) -> Cow<'_, str> {
        (**self).id()
    }

    fn value(&self, path: &str) -> Value<'_> {
        (**self).value(path)
    }
}

impl<T: Object + ?Sized> Object for Arc<T> {
    fn id(&self) -> Cow<'_, str> {
        (**self).id()
    }

    fn value(&self, path: &str) -> Value<'_> {
        (**self).value(path)
    }
}

pub(crate) fn read<'a>(object: &'a impl Object, path: &str) -> Value<'a> {
    if path == "id" {
        Value::Text(object.id())
    } else {
        object.value(path)
    }
}

/// What a query derives from each property of one object, at most once.
pub(crate) struct Cache<'a, T>(Vec<(&'a str, OnceCell<T>)>);

impl<'a, T> Cache<'a, T> {
    pub(crate) fn new(paths: impl IntoIterator<Item = &'a String>) -> Self {
        let entries = paths
            .into_iter()
            .map(|path| (path.as_str(), OnceCell::new()));
        Self(entries.collect())
    }

    /// The entry of `path`, or `None` if the cache was made without the path.
    pub(crate) fn get(&self, path: &str, derive: impl FnOnce() -> T) -> Option<&T> {
        let (_, entry) = self.0.iter().find(|(known, _)| *known == path)?;
        Some(entry.get_or_init(derive))
    }
}

/// The characters of `text` without a difference between cases.
pub(crate) fn folded(text: &str) -> impl DoubleEndedIterator<Item = char> {
    text.chars().flat_map(char::to_lowercase)
}

/// Whether `text` starts with `start`, which is already folded.
pub(crate) fn starts_with(text: &str, start: &str) -> bool {
    let mut characters = folded(text);
    start
        .chars()
        .all(|expected| characters.next() == Some(expected))
}
