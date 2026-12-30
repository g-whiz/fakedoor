//! The Microsoft Graph logic of fakedoor, an unofficial Microsoft Entra ID
//! emulator for CI, without HTTP or asynchronous code.
//!
//! A [`RawQuery`] splits the query string of a request. [`ListQuery`],
//! [`ObjectQuery`], and [`CountQuery`] check its options for one kind of
//! request each, and a list then has a [`Page`] of the objects that match.
//! Like `fakedoor-core`, on which it depends, the crate reads no clock and
//! draws no entropy.
//!
//! # Features
//!
//! This crate has no Cargo features.

mod error;
mod filter;
mod logic;
mod object;
mod options;
mod order;
mod page;
mod property;
mod raw_query;
mod rules;
mod search;
mod target;

pub use error::{GraphError, GraphErrorCode, LimitStatus};
pub use object::{Object, Value};
pub use options::{CountQuery, ListQuery, MOST_EXPANDED_OBJECTS, ObjectQuery};
pub use page::{Page, PageKey};
pub use property::{Cardinality, Property, Relationship, ResourceType, TypeName, ValueType};
pub use raw_query::{ConsistencyLevel, Note, RawQuery};
pub use target::{Source, Target};
