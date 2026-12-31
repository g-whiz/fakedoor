//! Integration tests of `fakedoor-server` over real HTTPS. Each test starts
//! its own server on a free port.

#[cfg(test)]
mod agent;
#[cfg(test)]
mod authorize;
#[cfg(test)]
mod browser;
#[cfg(test)]
mod certificate;
#[cfg(test)]
mod code;
#[cfg(test)]
mod control;
#[cfg(test)]
mod custom_claims;
#[cfg(test)]
mod custom_claims_settings;
#[cfg(test)]
mod directory;
#[cfg(test)]
mod directory_properties;
#[cfg(test)]
mod error_table;
#[cfg(test)]
mod errors;
#[cfg(test)]
mod fault;
#[cfg(test)]
mod graph;
#[cfg(test)]
mod graph_address;
#[cfg(test)]
mod graph_batch;
#[cfg(test)]
mod graph_errors;
#[cfg(test)]
mod graph_faults;
#[cfg(test)]
mod graph_permissions;
#[cfg(test)]
mod groups;
#[cfg(test)]
mod isolation;
#[cfg(test)]
mod logout;
#[cfg(test)]
mod metadata;
#[cfg(test)]
mod mint;
#[cfg(test)]
mod on_behalf_of;
#[cfg(test)]
mod provisioning_failures;
#[cfg(test)]
mod provisioning_groups;
#[cfg(test)]
mod provisioning_job;
#[cfg(test)]
mod provisioning_replay;
#[cfg(test)]
mod provisioning_state;
#[cfg(test)]
mod provisioning_users;
#[cfg(test)]
mod refresh;
#[cfg(test)]
mod request_log;
#[cfg(test)]
mod scim_target;
#[cfg(test)]
mod signing_keys;
#[cfg(test)]
mod start;
#[cfg(test)]
mod start_page;
#[cfg(test)]
mod support;
#[cfg(test)]
mod token;
#[cfg(test)]
mod userinfo;
