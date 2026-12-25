//! Integration tests of `fakedoor-server` over real HTTPS. Each test starts
//! its own server on a free port.

#[cfg(test)]
mod certificate;
#[cfg(test)]
mod control;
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
