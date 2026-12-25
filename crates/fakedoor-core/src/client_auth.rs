//! Client authentication at the token endpoint.

use std::fmt;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use serde::Serialize;

use crate::assertion::{Assertion, Expected};
use crate::error::{Aadsts, Failure};
use crate::form::{Form, decode};
use crate::model::{Application, SecretCheck};
use crate::tenant::Tenant;
use crate::time::UnixTime;

/// Client credentials in the form of HTTP Basic authentication.
#[derive(Default)]
pub struct BasicCredentials(Basic);

#[derive(Default)]
enum Basic {
    #[default]
    Absent,
    Malformed,
    Present {
        client_id: String,
        secret: String,
    },
}

impl BasicCredentials {
    /// Decodes the base64 text that follows `Basic` in the header
    /// `Authorization`, whose two halves are form-encoded.
    #[must_use]
    pub fn parse(encoded: &str) -> Self {
        let pair = BASE64_STANDARD.decode(encoded).ok().and_then(|decoded| {
            let colon = decoded.iter().position(|byte| *byte == b':')?;
            let (client_id, secret) = decoded.split_at_checked(colon)?;
            Some((decode(client_id)?, decode(secret.strip_prefix(b":")?)?))
        });
        Self(match pair {
            Some((client_id, secret)) => Basic::Present { client_id, secret },
            None => Basic::Malformed,
        })
    }

    pub(crate) const fn is_malformed(&self) -> bool {
        matches!(self.0, Basic::Malformed)
    }

    /// The client ID in the body, or else the one in the header.
    pub(crate) fn client_id<'a>(&'a self, form: &'a Form) -> Option<&'a str> {
        form.get("client_id").or(match &self.0 {
            Basic::Present { client_id, .. } => Some(client_id),
            Basic::Absent | Basic::Malformed => None,
        })
    }
}

impl fmt::Debug for BasicCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self.0 {
            Basic::Absent => "BasicCredentials(absent)",
            Basic::Malformed => "BasicCredentials(malformed)",
            Basic::Present { .. } => "BasicCredentials(..)",
        })
    }
}

/// How a client authenticated, in the form of `appidacr` and `azpacr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) enum ClientAuthentication {
    /// The client is public.
    #[serde(rename = "0")]
    Public,
    #[serde(rename = "1")]
    Secret,
    /// The client signed an assertion, such as one with a certificate.
    #[serde(rename = "2")]
    Assertion,
}

/// The one credential of a request.
pub(crate) enum Credential<'a> {
    Secret(&'a str),
    Assertion(Assertion<'a>),
}

/// The client ID and the credential of a request.
pub(crate) struct Client<'a> {
    pub(crate) id: Option<&'a str>,
    pub(crate) credential: Option<Credential<'a>>,
}

/// The address and the times that decide whether a credential is valid.
pub(crate) struct Circumstances {
    pub(crate) base_url: String,
    /// The emulated time of the tenant.
    pub(crate) now: UnixTime,
    /// The real time.
    pub(crate) real: UnixTime,
}

impl<'a> Client<'a> {
    /// Reads the client ID and the one credential of a request.
    pub(crate) fn read(form: &'a Form, basic: &'a BasicCredentials) -> Result<Self, Failure> {
        let mut id = form.get("client_id");
        let mut secret = form.get("client_secret");
        if let Basic::Present {
            client_id,
            secret: basic_secret,
        } = &basic.0
        {
            let present = |text: &'a str| (!text.is_empty()).then_some(text);
            let basic_id = present(client_id);
            if id
                .zip(basic_id)
                .is_some_and(|(id, basic_id)| !id.eq_ignore_ascii_case(basic_id))
            {
                return Err(Failure::unmodelled(
                    "invalid_request",
                    "client_id with another value than HTTP Basic",
                ));
            }
            let basic_secret = present(basic_secret);
            if basic_secret.is_some() && secret.is_some() {
                return Err(two_methods());
            }
            id = id.or(basic_id);
            secret = secret.or(basic_secret);
        }
        let assertion = form.get("client_assertion").map(|token| Assertion {
            token,
            kind: form.get("client_assertion_type"),
        });
        let credential = match (secret, assertion) {
            (Some(_), Some(_)) => return Err(two_methods()),
            (Some(secret), None) => Some(Credential::Secret(secret)),
            (None, assertion) => assertion.map(Credential::Assertion),
        };
        Ok(Self { id, credential })
    }
}

fn two_methods() -> Failure {
    Failure::unmodelled(
        "invalid_request",
        "two methods of client authentication in one request",
    )
}

impl Credential<'_> {
    /// Checks the credential, and returns how it authenticates the client.
    ///
    /// `client_id` names `application` as the request writes it.
    pub(crate) fn check(
        &self,
        (client_id, application): (&str, &Application),
        tenant: &Tenant,
        circumstances: &Circumstances,
    ) -> Result<ClientAuthentication, Failure> {
        match self {
            Self::Secret(secret) => {
                check_secret(application, secret, circumstances.now)?;
                Ok(ClientAuthentication::Secret)
            }
            Self::Assertion(assertion) => {
                assertion.check(&Expected {
                    application,
                    client_id,
                    is_audience: &|audience| {
                        is_token_endpoint(audience, &circumstances.base_url, tenant)
                    },
                    real: circumstances.real,
                })?;
                Ok(ClientAuthentication::Assertion)
            }
        }
    }
}

fn check_secret(application: &Application, secret: &str, now: UnixTime) -> Result<(), Aadsts> {
    let client = application.app_id;
    match application.check_secret(secret, now) {
        SecretCheck::Valid => Ok(()),
        SecretCheck::Expired => Err(Aadsts::SecretExpired { client }),
        SecretCheck::Wrong => Err(Aadsts::WrongSecret { client }),
        SecretCheck::NothingConfigured => Err(Aadsts::NoConfiguredKeys),
    }
}

/// Whether `audience` is the address of the token endpoint under the GUID or a
/// domain of `tenant`.
fn is_token_endpoint(audience: &str, base_url: &str, tenant: &Tenant) -> bool {
    audience
        .strip_prefix(base_url)
        .and_then(|path| path.strip_prefix('/'))
        .and_then(|path| path.strip_suffix("/oauth2/v2.0/token"))
        .is_some_and(|segment| {
            segment == tenant.id.to_string()
                || tenant
                    .settings
                    .domains
                    .iter()
                    .any(|domain| domain == segment)
        })
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use base64::prelude::BASE64_STANDARD;
    use proptest::prelude::*;

    use super::{Basic, BasicCredentials};

    #[test]
    fn debug_output_hides_basic_credentials() {
        let basic = BasicCredentials::parse(&BASE64_STANDARD.encode("client:hunter2"));
        assert_eq!(format!("{basic:?}"), "BasicCredentials(..)");
    }

    #[test]
    fn corrupt_basic_credentials_are_malformed() {
        for encoded in [
            "",
            "?",
            "Y2xpZW50",
            "Y2xpZW50OnNlY3JldA",
            "Y2xpZW50OiV6eg==",
        ] {
            let basic = BasicCredentials::parse(encoded);
            assert!(matches!(basic.0, Basic::Malformed), "{encoded}");
        }
    }

    proptest! {
        #[test]
        fn arbitrary_basic_credentials_never_panic(text: String) {
            drop(BasicCredentials::parse(&text));
        }
    }
}
