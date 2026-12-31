//! The HTTP server of fakedoor, an unofficial Microsoft Entra ID emulator for
//! CI, which serves the protocol logic of the crate `fakedoor-core`.
//!
//! [`Server::bind`] prepares a server from a [`Config`], and [`Server::run`]
//! serves the emulated endpoints and the control API over HTTPS.
//! [`check_health`] asks a running server whether it is ready. This crate
//! supplies what the core leaves to its caller: routes, TLS, the real time,
//! and entropy. The crate `fakedoor-cli` turns a command line into a
//! [`Config`].
//!
//! # Features
//!
//! This crate has no Cargo features.

mod body;
mod ca_file;
mod config;
mod connection;
mod control;
mod error;
mod graph;
mod health;
mod listener;
mod memory;
mod outbound;
mod page;
mod process_log;
mod protocol;
mod server;
mod tls;

pub use config::{Certificates, Config};
pub use error::StartError;
pub use fakedoor_core::{BaseUrl, InvalidBaseUrl, Limits};
pub use health::{HealthError, check_health};
pub use server::Server;
