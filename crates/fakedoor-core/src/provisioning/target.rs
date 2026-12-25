//! The address of a provisioning target and the dialect that it selects.

use serde::Serialize;

use crate::base_url::{HTTPS_PORT, join_authority, split_authority};
use crate::control::ControlError;
use crate::form::{has_value, is_loggable_parameter_name};

const FIELD: &str = "tenantUrl";
const HTTP_PORT: u16 = 80;

/// The form of the PATCH bodies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Dialect {
    Default,
    /// The form that the flag `aadOptscim062020` selects.
    Flagged,
}

/// The service at which a target listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Origin {
    pub(super) is_https: bool,
    /// The host in lowercase, without the brackets of an IPv6 address.
    pub(super) host: String,
    pub(super) port: u16,
    /// The host with the port, unless that is the default of the scheme.
    authority: String,
}

impl Origin {
    pub(super) fn authority(&self) -> &str {
        &self.authority
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TargetUrl {
    configured: String,
    origin: Origin,
    /// The path without one slash at the end.
    path: String,
    dialect: Dialect,
}

impl TargetUrl {
    pub(super) fn parse(text: String) -> Result<Self, ControlError> {
        let invalid = || {
            ControlError::invalid(
                FIELD,
                "expected an https or http URL without user information and without a fragment",
            )
        };
        let (scheme, rest) = text.split_once("://").ok_or_else(invalid)?;
        let default_port = match scheme {
            "https" => HTTPS_PORT,
            "http" => HTTP_PORT,
            _ => return Err(invalid()),
        };
        let (host, port, tail) = split_authority(rest, default_port).ok_or_else(invalid)?;
        let (path, query) = tail
            .split_once('?')
            .map_or((tail, None), |(path, query)| (path, Some(query)));
        if !path.bytes().all(is_path_byte) {
            return Err(invalid());
        }
        let dialect = dialect(query.unwrap_or_default())?;
        let origin = Origin {
            is_https: scheme == "https",
            authority: join_authority(&host, port, default_port),
            host,
            port,
        };
        let path = path.strip_suffix('/').unwrap_or(path).to_owned();
        Ok(Self {
            configured: text,
            origin,
            path,
            dialect,
        })
    }

    /// The URL as the configuration gave it.
    pub(super) fn as_configured(&self) -> &str {
        &self.configured
    }

    pub(super) const fn origin(&self) -> &Origin {
        &self.origin
    }

    /// The path of the target, then `path`.
    pub(super) fn with_path(&self, path: &str) -> String {
        format!("{}{path}", self.path)
    }

    /// Whether both name one service, whatever their dialects are.
    pub(super) fn has_same_address(&self, other: &Self) -> bool {
        (&self.origin, &self.path) == (&other.origin, &other.path)
    }

    pub(super) const fn dialect(&self) -> Dialect {
        self.dialect
    }
}

/// Reads the dialect from a query that can hold nothing else.
fn dialect(query: &str) -> Result<Dialect, ControlError> {
    let mut chosen = None;
    for parameter in query.split('&').filter(|parameter| !parameter.is_empty()) {
        let dialect = match parameter {
            "aadOptscim062020" => Dialect::Flagged,
            "AzureAdScimPatch2017" => Dialect::Default,
            _ => {
                let name = parameter
                    .split_once('=')
                    .filter(|(_, value)| has_value(value.as_bytes()))
                    .map(|(name, _)| name);
                let what = match name.filter(|name| is_loggable_parameter_name(name)) {
                    Some(name) => format!("the query parameter '{name}' is not emulated"),
                    None => "a query parameter is not emulated".to_owned(),
                };
                return Err(ControlError::invalid(FIELD, what));
            }
        };
        if chosen.is_some_and(|chosen| chosen != dialect) {
            return Err(ControlError::invalid(
                FIELD,
                "aadOptscim062020 and AzureAdScimPatch2017 exclude each other",
            ));
        }
        chosen = Some(dialect);
    }
    Ok(chosen.unwrap_or(Dialect::Default))
}

const fn is_path_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
                | b'%'
                | b'/'
        )
}

#[cfg(test)]
mod tests {
    use super::{Dialect, TargetUrl};

    #[test]
    fn query_selects_the_dialect_and_never_reaches_the_target() {
        for (url, dialect) in [
            ("https://app.example/scim/v2/", Dialect::Default),
            (
                "https://app.example/scim/v2?AzureAdScimPatch2017",
                Dialect::Default,
            ),
            (
                "https://app.example/scim/v2/?aadOptscim062020",
                Dialect::Flagged,
            ),
        ] {
            let target = TargetUrl::parse(url.to_owned()).expect("the URL is valid");
            assert_eq!(target.dialect(), dialect, "{url}");
            assert_eq!(target.with_path("/Users"), "/scim/v2/Users");
            assert_eq!(target.as_configured(), url);
        }
    }

    #[test]
    fn only_another_service_or_path_is_another_address() {
        let parse = |url: &str| TargetUrl::parse(url.to_owned()).expect("the URL is valid");
        let target = parse("https://app.example/scim");
        for same in [
            "https://App.Example/scim",
            "https://app.example:443/scim/",
            "https://app.example/scim?aadOptscim062020",
        ] {
            assert!(target.has_same_address(&parse(same)), "{same}");
        }
        for other in [
            "http://app.example/scim",
            "http://app.example:443/scim",
            "https://app.example:8443/scim",
            "https://app.example/Scim",
            "https://api.example/scim",
        ] {
            assert!(!target.has_same_address(&parse(other)), "{other}");
        }
    }

    #[test]
    fn url_with_anything_else_is_refused() {
        for (url, reason) in [
            ("app.example", "expected an https"),
            ("ftp://app.example", "expected an https"),
            ("https://user:hunter2@app.example", "expected an https"),
            ("https://app.example/#part", "expected an https"),
            ("https://app.example/a b", "expected an https"),
            ("http://app.example:0/", "expected an https"),
            ("https://app.example/?api-version=hunter2", "'api-version'"),
            (
                "https://app.example/?sk_live-hunter2.a",
                "a query parameter is",
            ),
            ("https://app.example/?hunter2==", "a query parameter is"),
            ("https://app.example/?hunter2%20a=1", "a query parameter is"),
            (
                "https://app.example/?aadOptscim062020&AzureAdScimPatch2017",
                "exclude each other",
            ),
        ] {
            let error = TargetUrl::parse(url.to_owned())
                .expect_err("the URL is refused")
                .to_string();
            assert!(
                error.contains(reason) && !error.contains("hunter2"),
                "{error}"
            );
        }
    }
}
