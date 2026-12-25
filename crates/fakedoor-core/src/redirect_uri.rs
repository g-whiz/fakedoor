//! The addresses to which an application lets the emulator send a browser.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::control::{ControlError, ControlErrorCode, Object, Property};

const MOST_URIS: usize = 256;
const LONGEST_URI: usize = 256;
const LONGEST_PORT: usize = 5;

/// The characters that Entra ID does not support in a redirect URI, and the
/// wildcard, which it does support and the emulator does not.
const UNSUPPORTED: [char; 8] = ['!', '$', '\'', '(', ')', ',', ';', '*'];

/// Schemes whose address a browser runs or shows in place of leaving the page.
const UNSAFE_SCHEMES: [&str; 8] = [
    "about",
    "blob",
    "data",
    "file",
    "filesystem",
    "javascript",
    "vbscript",
    "view-source",
];

/// The kind of client that a redirect URI belongs to, which decides how a code
/// that was sent there is redeemed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Platform {
    /// A server, which authenticates with a credential.
    Web,
    /// A program on the device of the user, which has no credential.
    PublicClient,
    /// A page that runs in the browser.
    Spa,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub(crate) struct PlatformSpec {
    redirect_uris: Property<Vec<String>>,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PlatformView {
    redirect_uris: Vec<String>,
}

/// The redirect URIs of one application.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RedirectUris {
    web: PlatformView,
    public_client: PlatformView,
    spa: PlatformView,
}

/// The parts of a URI such as `http://localhost:3000/callback`.
struct Parts<'a> {
    scheme: &'a str,
    host: &'a str,
    /// The text after the colon that follows the host.
    port: Option<&'a str>,
    /// The path, query, and fragment.
    rest: &'a str,
}

impl<'a> Parts<'a> {
    fn split(uri: &'a str) -> Option<Self> {
        let (scheme, rest) = uri.split_once("://")?;
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, rest) = rest.split_at_checked(end)?;
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        Some(Self {
            scheme,
            host,
            port,
            rest,
        })
    }

    fn has_valid_port(&self) -> bool {
        self.port.is_none_or(|port| {
            port.bytes().all(|byte| byte.is_ascii_digit()) && port.parse::<u16>().is_ok()
        })
    }
}

impl RedirectUris {
    pub(crate) fn apply(
        &mut self,
        platform: Platform,
        change: Property<Object<PlatformSpec>>,
    ) -> Result<(), ControlError> {
        let uris = match change {
            Property::Absent => return Ok(()),
            Property::Null => Property::Null,
            Property::Set(Object(spec)) => spec.redirect_uris,
        };
        let (name, target) = match platform {
            Platform::Web => ("web", &mut self.web),
            Platform::PublicClient => ("publicClient", &mut self.public_client),
            Platform::Spa => ("spa", &mut self.spa),
        };
        uris.apply_to(&mut target.redirect_uris);
        for (index, uri) in target.redirect_uris.iter().enumerate() {
            validate(uri, platform).map_err(|reason| {
                ControlError::invalid(format!("{name}.redirectUris[{index}]"), reason)
            })?;
        }
        Ok(())
    }

    /// Refuses too many URIs, and one that is registered twice.
    pub(crate) fn check(&self) -> Result<(), ControlError> {
        let mut seen = HashSet::new();
        for (uri, _) in self.all() {
            if !seen.insert(uri) {
                return Err(ControlError::conflict(
                    "",
                    "a redirect URI is registered twice, but belongs to one platform",
                ));
            }
        }
        if seen.len() > MOST_URIS {
            return Err(ControlError::new(
                ControlErrorCode::LimitExceeded,
                format!("an application has at most {MOST_URIS} redirect URIs"),
            ));
        }
        Ok(())
    }

    fn all(&self) -> impl Iterator<Item = (&str, Platform)> {
        [
            (&self.web, Platform::Web),
            (&self.public_client, Platform::PublicClient),
            (&self.spa, Platform::Spa),
        ]
        .into_iter()
        .flat_map(|(uris, platform)| {
            uris.redirect_uris
                .iter()
                .map(move |uri| (uri.as_str(), platform))
        })
    }

    /// The first registered URI, for a request that names none.
    pub(crate) fn first(&self) -> Option<(&str, Platform)> {
        self.all().next()
    }

    /// The platform of the first registered URI that `requested` matches.
    ///
    /// A text that is longer than every match is compared with none, because
    /// it could have the size of a request body.
    pub(crate) fn platform(&self, requested: &str) -> Option<Platform> {
        if requested.len() > LONGEST_URI + 1 + LONGEST_PORT {
            return None;
        }
        self.all()
            .find(|(registered, _)| matches(registered, requested))
            .map(|(_, platform)| platform)
    }
}

/// Whether the two addresses are equal, apart from the port of `localhost`.
fn matches(registered: &str, requested: &str) -> bool {
    if registered == requested {
        return true;
    }
    let (Some(registered), Some(requested)) = (Parts::split(registered), Parts::split(requested))
    else {
        return false;
    };
    registered.host == "localhost"
        && requested.host == "localhost"
        && requested.port.is_none_or(|port| port.len() <= LONGEST_PORT)
        && requested.has_valid_port()
        && registered.scheme == requested.scheme
        && registered.rest == requested.rest
}

fn validate(uri: &str, platform: Platform) -> Result<(), &'static str> {
    if uri.len() > LONGEST_URI {
        return Err("expected at most 256 characters");
    }
    if uri.contains(UNSUPPORTED) {
        return Err("expected a URI without any of ! $ ' ( ) , ; and without a wildcard");
    }
    if !uri.bytes().all(|byte| byte.is_ascii_graphic()) || uri.contains('#') {
        return Err("expected a URI of printable ASCII characters without a space or a fragment");
    }
    if uri.contains("[::1]") {
        return Err("expected another host, because Entra ID does not support [::1]");
    }
    let scheme = uri.split(':').next().unwrap_or_default();
    let is_web_address = ["http", "https"]
        .iter()
        .any(|known| scheme.eq_ignore_ascii_case(known));
    if !is_web_address {
        let has_scheme = scheme.len() < uri.len()
            && scheme.starts_with(|first: char| first.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'));
        let is_safe = !UNSAFE_SCHEMES.contains(&scheme.to_ascii_lowercase().as_str());
        return if platform == Platform::PublicClient && has_scheme && is_safe {
            Ok(())
        } else {
            Err("expected an https URI, or an http URI of localhost or 127.0.0.1")
        };
    }
    let parts = Parts::split(uri).ok_or("expected a URI such as https://app.example/callback")?;
    if parts.host.is_empty() || parts.host.contains('@') || !parts.has_valid_port() {
        return Err("expected a URI such as https://app.example/callback");
    }
    match (parts.scheme, parts.host) {
        ("https", _) | ("http", "localhost" | "127.0.0.1") => Ok(()),
        _ => Err("expected an https URI, or an http URI of localhost or 127.0.0.1"),
    }
}

/// The address of a response in the query or the fragment, in which a URI
/// without a path gets one.
pub(crate) fn with_path(uri: &str) -> String {
    match Parts::split(uri) {
        Some(parts) if matches!(parts.scheme, "http" | "https") && !parts.rest.starts_with('/') => {
            let origin = uri.strip_suffix(parts.rest).unwrap_or(uri);
            format!("{origin}/{}", parts.rest)
        }
        Some(_) | None => uri.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Platform, PlatformView, RedirectUris, matches, validate, with_path};

    #[test]
    fn only_the_port_of_localhost_is_ignored() {
        for (registered, requested, expected) in [
            ("http://localhost/a", "http://localhost:5000/a", true),
            ("http://localhost:3000/a", "http://localhost/a", true),
            (
                "https://localhost:1/a?b=c",
                "https://localhost:2/a?b=c",
                true,
            ),
            ("http://localhost/a", "https://localhost/a", false),
            ("http://localhost/a", "http://localhost:5000/A", false),
            ("http://localhost/a", "http://localhost:5000/a?b=c", false),
            (
                "http://localhost/a",
                "http://localhost:x@evil.example/a",
                false,
            ),
            ("http://localhost/a", "http://localhost:70000/a", false),
            ("http://localhost/a", "http://localhost:05000/a", true),
            ("http://localhost/a", "http://localhost:005000/a", false),
            ("http://127.0.0.1/a", "http://127.0.0.1:5000/a", false),
            ("https://app.example/a", "https://app.example:444/a", false),
            ("https://app.example/a", "https://APP.example/a", false),
        ] {
            assert_eq!(matches(registered, requested), expected, "{requested}");
        }
    }

    #[test]
    fn port_can_make_an_address_longer_than_every_registered_one() {
        let path = "a".repeat(238);
        let uris = PlatformView {
            redirect_uris: vec![format!("https://localhost/{path}")],
        };
        assert!(uris.redirect_uris.iter().all(|uri| uri.len() == 256));
        let uris = RedirectUris {
            web: uris,
            ..RedirectUris::default()
        };
        let requested = format!("https://localhost:65535/{path}");
        assert_eq!(uris.platform(&requested), Some(Platform::Web));
    }

    #[test]
    fn registration_accepts_https_the_loopback_host_and_schemes_of_public_clients() {
        use Platform::{PublicClient, Spa, Web};
        for (uri, platform, accepted) in [
            ("https://app.example", Web, true),
            ("https://app.example:8443/callback?x=1", Spa, true),
            ("https://app.example:000443/callback", Web, true),
            ("http://localhost:3000/callback", Web, true),
            ("http://127.0.0.1/callback", PublicClient, true),
            ("msal6666://auth", PublicClient, true),
            ("urn:ietf:wg:oauth:2.0:oob", PublicClient, true),
            ("msal6666://auth", Web, false),
            ("http://app.example/callback", Web, false),
            ("http://localhost@app.example/", Web, false),
            ("https:///callback", Web, false),
            ("https://[::1]/callback", Web, false),
            ("https://*.app.example/", Web, false),
            ("https://app.example/a,b", Web, false),
            ("https://app.example/#part", Web, false),
            ("https://app.example/a b", Web, false),
            ("https://app.example/\r\nX: y", Web, false),
            ("javascript:alert", PublicClient, false),
            ("view-source:https://app.example", PublicClient, false),
            ("JavaScript://app.example/%0aalert", PublicClient, false),
            ("callback", PublicClient, false),
        ] {
            assert_eq!(validate(uri, platform).is_ok(), accepted, "{uri}");
        }
        let long = format!("https://app.example/{}", "a".repeat(237));
        assert!(validate(&long, Web).is_err());
        assert!(validate(long.get(..256).expect("the text is long"), Web).is_ok());
    }

    #[test]
    fn address_without_a_path_gets_a_slash() {
        for (uri, expected) in [
            ("https://app.example", "https://app.example/"),
            ("http://localhost:7071", "http://localhost:7071/"),
            ("https://app.example?x=1", "https://app.example/?x=1"),
            ("https://app.example/abc", "https://app.example/abc"),
            ("msal6666://auth", "msal6666://auth"),
        ] {
            assert_eq!(with_path(uri), expected);
        }
    }

    proptest! {
        #[test]
        fn arbitrary_addresses_never_panic(first: String, second: String) {
            prop_assert!(validate(&first, Platform::PublicClient).is_err() || first.contains(':'));
            drop(with_path(&first));
            prop_assert_eq!(matches(&first, &second), first == second);
        }
    }
}
