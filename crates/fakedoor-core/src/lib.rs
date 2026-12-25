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

mod assertion;
mod base_url;
mod catalogue;
mod certificate;
mod control;
mod emulator;
mod entropy;
mod error;
mod fault;
mod form;
mod id;
mod keys;
mod log;
mod metadata;
mod model;
mod operation;
mod reply;
mod secret;
mod tenant;
mod time;
mod token;

pub use base_url::{BaseUrl, InvalidBaseUrl};
pub use control::{ControlBody, ControlError, ControlErrorCode};
pub use emulator::{Collection, Emulator, Limits};
pub use entropy::Entropy;
pub use error::Presentation;
pub use fault::AppliedFault;
pub use form::Form;
pub use id::Guid;
pub use operation::Operation;
pub use reply::{Body, Reply, Request};
pub use time::UnixTime;
pub use token::{BasicCredentials, TokenBody};
