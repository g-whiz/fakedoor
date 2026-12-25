//! The `id` that a target gave to a resource.

use std::fmt;
use std::sync::Arc;

use serde::{Serialize, Serializer};
use serde_json::Value;

use crate::form::encode;
use crate::secret::Secret;

const MOST_BYTES: usize = 1024;

/// An ID from a target. Clones share the text, because a run copies the links
/// of its job.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TargetId(Arc<str>);

impl TargetId {
    /// Returns `None` for an empty text, for one of more than 1 KiB, and for `.`
    /// and `..`, which name another path even if they are percent-encoded.
    pub(super) fn new(text: &str) -> Option<Self> {
        let is_usable = (1..=MOST_BYTES).contains(&text.len()) && ![".", ".."].contains(&text);
        is_usable.then(|| Self(text.into()))
    }

    pub(super) fn as_str(&self) -> &str {
        &self.0
    }

    /// The ID as one segment of a path.
    pub(super) fn segment(&self) -> String {
        encode(&self.0)
    }

    /// Whether a report would show `token` through this ID, in any of the forms
    /// that a request has it in.
    pub(super) fn reveals(&self, token: &Secret) -> bool {
        let json = Value::from(self.as_str()).to_string();
        let twice = Value::from(json.as_str()).to_string();
        let segment = self.segment();
        let token = token.reveal();
        let is_in_a_path = ["/Users/", "/Groups/"]
            .iter()
            .any(|parent| !parent.contains(token) && format!("{parent}{segment}").contains(token));
        is_in_a_path
            || [self.as_str(), &segment, &json, &twice]
                .iter()
                .any(|form| form.contains(token))
    }
}

impl fmt::Display for TargetId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Serialize for TargetId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}
