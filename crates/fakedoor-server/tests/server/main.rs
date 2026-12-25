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
mod directory;
#[cfg(test)]
mod fault;
#[cfg(test)]
mod groups;
#[cfg(test)]
mod logout;
#[cfg(test)]
mod metadata;
#[cfg(test)]
mod mint;
#[cfg(test)]
mod on_behalf_of;
#[cfg(test)]
mod refresh;
#[cfg(test)]
mod request_log;
#[cfg(test)]
mod signing_keys;
#[cfg(test)]
mod start;
#[cfg(test)]
mod support;
#[cfg(test)]
mod token;
#[cfg(test)]
mod userinfo;
