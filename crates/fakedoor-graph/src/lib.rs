//! The Microsoft Graph logic of fakedoor, an unofficial Microsoft Entra ID
//! emulator for CI, without HTTP or asynchronous code.
//!
//! A [`RawQuery`] splits the query string of a request. [`ListQuery`],
//! [`ObjectQuery`], and [`CountQuery`] check its options for one kind of
//! request each, and a list then has a [`Page`] of the objects that match.
//! [`Tables`] says which types, permissions, and operations Microsoft Graph
//! has, and which of them the emulator models. [`begin`] puts all of it
//! together and answers a [`Request`].
//!
//! Like `fakedoor-core`, on which it depends, the crate reads no clock and
//! draws no entropy.
//!
//! # Features
//!
//! This crate has no Cargo features.

mod access;
mod batch;
mod error;
mod filter;
mod granting;
mod json;
mod kind;
mod logic;
mod object;
mod options;
mod order;
mod page;
mod path;
mod property;
mod raw_query;
mod read;
mod reply;
mod request;
mod rules;
mod search;
mod service;
mod tables;
mod target;

pub use error::{GraphError, GraphErrorCode, LimitStatus};
pub use object::{Object, Value};
pub use options::{CountQuery, ListQuery, MOST_EXPANDED_OBJECTS, ObjectQuery};
pub use page::{Page, PageKey};
pub use property::{Cardinality, Property, Relationship, ResourceType, TypeName, ValueType};
pub use raw_query::{ConsistencyLevel, Note, RawQuery};
pub use reply::{HeaderName, Reply};
pub use request::{LONGEST_TARGET_BYTES, Request};
pub use service::{Progress, Room, Work, begin, preflight};
pub use tables::{
    Alternative, ApplicationPermission, Consent, Coverage, DelegatedPermission, GraphType,
    Navigation, NeededPermissions, NoPublishedId, Operation, OperationPermissions,
    PermissionsByType, PropertyDefinition, Reach, Requirement, Support, Tables,
};
pub use target::{Source, Target};
