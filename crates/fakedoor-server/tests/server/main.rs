//! Integration tests of `fakedoor-server` over real HTTPS. Each test starts
//! its own server on a free port.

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
mod metadata;
#[cfg(test)]
mod request_log;
#[cfg(test)]
mod start;
#[cfg(test)]
mod support;
#[cfg(test)]
mod token;
#[cfg(test)]
mod userinfo;
