//! The protocol logic of fakedoor, an unofficial Microsoft Entra ID emulator
//! for CI, without HTTP or asynchronous code.
//!
//! An [`Emulator`] holds tenants and answers requests to the emulated
//! endpoints and to the control API. It never reads a clock and draws no
//! entropy, so the same inputs give the same answers. The crate
//! `fakedoor-server` puts it behind HTTPS.
//!
//! The keys that sign tokens are committed with this crate and public. No
//! system that holds real data may trust them.
//!
//! # Features
//!
//! This crate has no Cargo features.

mod agent;
mod assertion;
mod authorize;
mod base_url;
mod capped;
mod catalogue;
mod certificate;
mod claims;
mod claims_mapping;
mod client_auth;
mod code_grant;
mod codes;
mod control;
mod directory_role;
mod emulator;
mod entropy;
mod error;
mod extension;
mod fault;
mod form;
mod graph;
mod graph_permission;
mod graph_token;
mod group;
mod id;
mod keys;
mod lifetime;
mod log;
mod logout;
mod metadata;
mod mint;
mod model;
mod on_behalf_of;
mod operation;
mod page;
mod permission;
mod provisioning;
mod redirect_uri;
mod refresh_grant;
mod refresh_tokens;
mod reply;
mod return_address;
mod scope;
mod secret;
mod session;
mod tenant;
mod text;
mod time;
mod token;
mod user;
mod userinfo;

pub use base_url::{BaseUrl, InvalidBaseUrl};
pub use client_auth::BasicCredentials;
pub use control::{ControlBody, ControlError, ControlErrorCode, error_json};
pub use directory_role::DirectoryRole;
pub use emulator::{Collection, Emulator, Limits, RunMode};
pub use entropy::Entropy;
pub use extension::EXTENSION_PREFIX;
pub use fault::{
    AppliedFault, BatchPlace, GRAPH_BATCH, GraphCall, GraphMethod, InjectedGraphCode,
    InjectedGraphError, UsualGraphError,
};
pub use form::{Form, FormBody, decode as decode_form_text, is_loggable_parameter};
pub use graph::{GraphCaller, GraphDirectory, GraphExchange, Organization};
pub use graph_permission::{
    ApplicationGraphPermission, ConsentBy, DelegatedGraphPermission, GraphPermissions,
};
pub use graph_token::GraphTokenError;
pub use group::Group;
pub use id::Guid;
pub use log::GraphRecord;
pub use operation::Operation;
pub use page::{
    Account, Action, ConsentPage, ErrorPage, FormPost, LoginPage, Permission, SignedOutPage,
    StartPage,
};
pub use provisioning::{
    NoRequestOutstanding, PlannedRequest, ProvisioningRun, Step, TargetOutcome, TransportFailure,
};
pub use reply::{Body, Reply, Request};
pub use session::{Browser, SessionToken};
pub use tenant::GRAPH_VERSIONS;
pub use tenant::change_log::{Change, ChangeKind};
pub use tenant::directory::{ObjectDraft, ObjectType, TenantDirectory};
pub use time::UnixTime;
pub use user::User;
pub use userinfo::BearerToken;
