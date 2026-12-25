//! The one public address of an emulator.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

pub(crate) const HTTPS_PORT: u16 = 443;

/// The public address of an emulator, such as `https://localhost:8443`.
///
/// Every address that the emulator advertises, and the issuer of a version
/// 2.0 token, starts with it. It has no path, and the default port 443 is left
/// out of its text.
///
/// # Examples
///
/// ```
/// use fakedoor_core::BaseUrl;
///
/// let base: BaseUrl = "https://Entra.test:443".parse()?;
/// assert_eq!(base.to_string(), "https://entra.test");
/// assert!("http://entra.test".parse::<BaseUrl>().is_err());
/// # Ok::<(), fakedoor_core::InvalidBaseUrl>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BaseUrl {
    host: String,
    port: u16,
}

impl BaseUrl {
    /// The address `https://localhost` with `port`.
    #[must_use]
    pub fn localhost(port: u16) -> Self {
        Self {
            host: "localhost".to_owned(),
            port,
        }
    }

    /// The host name or IP address in lowercase, without the brackets of an
    /// IPv6 address.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The host, with the port unless it is 443.
    pub(crate) fn authority(&self) -> String {
        join_authority(&self.host, self.port, HTTPS_PORT)
    }
}

impl fmt::Display for BaseUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "https://{}", self.authority())
    }
}

impl FromStr for BaseUrl {
    type Err = InvalidBaseUrl;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match split_https(text) {
            Some((base, "")) => Ok(base),
            _ => Err(InvalidBaseUrl),
        }
    }
}

/// The error for text that is no base URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct InvalidBaseUrl;

impl fmt::Display for InvalidBaseUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("expected https://HOST or https://HOST:PORT, without a path and with a port from 1 to 65535")
    }
}

impl std::error::Error for InvalidBaseUrl {}

/// Joins a host without brackets and a port, which is left out if it is
/// `default_port`.
pub(crate) fn join_authority(host: &str, port: u16, default_port: u16) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == default_port {
        host
    } else {
        format!("{host}:{port}")
    }
}

/// Splits an `https` URL into its origin and the rest, which is empty or
/// starts with `/`, `?`, or `#`.
pub(crate) fn split_https(url: &str) -> Option<(BaseUrl, &str)> {
    let (host, port, tail) = split_authority(url.strip_prefix("https://")?, HTTPS_PORT)?;
    Some((BaseUrl { host, port }, tail))
}

/// Splits what follows `://` in a URL into the host in lowercase without
/// brackets, the port, and the rest.
pub(crate) fn split_authority(rest: &str, default_port: u16) -> Option<(String, u16, &str)> {
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at_checked(end)?;
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (address, port) = bracketed.split_once(']')?;
        (address.parse::<Ipv6Addr>().ok()?.to_string(), port)
    } else {
        let (host, port) = authority.split_at_checked(authority.find(':').unwrap_or(end))?;
        (parse_name_or_ipv4(host)?, port)
    };
    let port = match port.strip_prefix(':') {
        Some(digits) if digits.bytes().all(|byte| byte.is_ascii_digit()) => {
            digits.parse().ok().filter(|port| *port != 0)?
        }
        None if port.is_empty() => default_port,
        Some(_) | None => return None,
    };
    Some((host, port, tail))
}

fn parse_name_or_ipv4(host: &str) -> Option<String> {
    let host = host.to_ascii_lowercase();
    let looks_numeric = host
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.');
    if looks_numeric {
        return host
            .parse::<Ipv4Addr>()
            .ok()
            .map(|address| address.to_string());
    }
    is_dns_name(&host).then_some(host)
}

/// Whether `name` is a DNS name in lowercase, with any number of labels.
pub(crate) fn is_dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{BaseUrl, split_https};

    proptest! {
        #[test]
        fn printed_base_url_parses_to_the_same_value(
            host in "[a-z][a-z0-9]{0,8}(\\.[a-z][a-z0-9]{0,8}){0,2}",
            port in 1..=u16::MAX,
        ) {
            let base: BaseUrl = format!("https://{host}:{port}").parse()?;
            prop_assert_eq!(base.to_string().parse::<BaseUrl>()?, base);
        }

        #[test]
        fn arbitrary_text_never_panics(text in "https://\\PC{0,40}") {
            drop(split_https(&text));
        }
    }

    #[test]
    fn ipv6_host_keeps_its_brackets_only_in_the_address() {
        let base: BaseUrl = "https://[::1]:8443".parse().expect("the address is valid");
        assert_eq!(base.host(), "::1");
        assert_eq!(base.to_string(), "https://[::1]:8443");
    }

    #[test]
    fn anything_but_an_https_origin_is_rejected() {
        for text in [
            "",
            "https://",
            "https://host/",
            "https://host/path",
            "https://user@host",
            "https://host:",
            "https://host:+1",
            "https://host:0",
            "https://host:65536",
            "https://256.1.1.1",
            "https://-host",
            "https://a..b",
            "https://[::1",
            "https://[::1]8443",
        ] {
            assert!(text.parse::<BaseUrl>().is_err(), "{text}");
        }
    }
}
