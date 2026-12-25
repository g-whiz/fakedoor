//! Signed client assertions, which prove that a client has the private key of
//! a registered certificate.

use std::time::Duration;

use aws_lc_rs::signature::{
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512,
    RSA_PSS_2048_8192_SHA256, RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512, RsaParameters,
    UnparsedPublicKey,
};
use base64::Engine;
use base64::alphabet::{STANDARD, URL_SAFE};
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde::de::{DeserializeOwned, IgnoredAny};
use serde_json::{Map, Number, Value};

use crate::certificate::Thumbprint;
use crate::control::{Object, Property};
use crate::error::{Aadsts, Failure};
use crate::model::Application;
use crate::time::UnixTime;

const TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// How far the clock of a client can be ahead.
const CLOCK_SKEW_SECONDS: u64 = 300;

const THUMBPRINT_CONFIG: GeneralPurposeConfig =
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent);

/// The parameters `client_assertion` and `client_assertion_type`.
#[derive(Clone, Copy)]
pub(crate) struct Assertion<'a> {
    pub(crate) token: &'a str,
    pub(crate) kind: Option<&'a str>,
}

/// What an assertion has to match.
pub(crate) struct Expected<'a> {
    pub(crate) application: &'a Application,
    /// The client ID as the request writes it.
    pub(crate) client_id: &'a str,
    /// Whether a text is the address of the token endpoint of the tenant.
    pub(crate) is_audience: &'a dyn Fn(&str) -> bool,
    /// The real time, which the client also uses, and not the emulated one.
    pub(crate) real: UnixTime,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    x5t: Option<String>,
    #[serde(rename = "x5t#S256")]
    x5t_s256: Option<String>,
    kid: Option<String>,
    /// The names of extensions that the reader of the assertion must support.
    #[serde(default)]
    crit: Property<IgnoredAny>,
}

/// A signed JWT in its compact form, whose signature nobody has checked.
pub(crate) struct Jwt<'a, H, C> {
    pub(crate) header: H,
    pub(crate) claims: C,
    /// The encoded header and claims, with the dot between them.
    pub(crate) signed: &'a str,
    pub(crate) signature: Vec<u8>,
}

impl Assertion<'_> {
    pub(crate) fn check(self, expected: &Expected<'_>) -> Result<(), Failure> {
        if self.kind != Some(TYPE) {
            return Err(Aadsts::UnsupportedValue {
                parameter: "client_assertion_type",
            }
            .into());
        }
        let jwt = Jwt::<Header, Map<_, _>>::parse(self.token).ok_or(Aadsts::MalformedAssertion)?;
        if !matches!(jwt.header.crit, Property::Absent) {
            return Err(Failure::unmodelled(
                "invalid_request",
                "client_assertion with the header crit",
            ));
        }
        let algorithm = algorithm(&jwt.header.alg).ok_or_else(|| Aadsts::UnsupportedAlgorithm {
            algorithm: jwt.header.alg.clone(),
        })?;
        if !jwt.header.names_a_certificate() {
            return Err(Aadsts::ThumbprintMissing.into());
        }
        let is_signed = jwt.header.thumbprints().is_some_and(|thumbprints| {
            expected
                .application
                .certificate(&thumbprints, expected.real)
                .is_some_and(|certificate| {
                    UnparsedPublicKey::new(algorithm, certificate.public_key())
                        .verify(jwt.signed.as_bytes(), &jwt.signature)
                        .is_ok()
                })
        });
        if !is_signed {
            return Err(Aadsts::InvalidAssertionSignature.into());
        }
        Ok(jwt.check_claims(expected)?)
    }
}

impl<'a, H: DeserializeOwned, C: DeserializeOwned> Jwt<'a, H, C> {
    pub(crate) fn parse(token: &'a str) -> Option<Self> {
        let (signed, signature) = token.rsplit_once('.')?;
        let (header, claims) = signed.split_once('.')?;
        Some(Self {
            header: part(header)?,
            claims: part(claims)?,
            signed,
            signature: BASE64_URL_SAFE_NO_PAD.decode(signature).ok()?,
        })
    }
}

impl Jwt<'_, Header, Map<String, Value>> {
    fn check_claims(&self, expected: &Expected<'_>) -> Result<(), Aadsts> {
        let text = |name| self.claims.get(name).and_then(Value::as_str);
        if ["iss", "sub"].map(text) != [Some(expected.client_id); 2] {
            return Err(Aadsts::AssertionOfOtherClient);
        }
        if !text("aud").is_some_and(expected.is_audience) {
            return Err(Aadsts::WrongAssertionAudience);
        }
        let not_before = self.claims.get("nbf").map(numeric_date);
        let expiry = self.claims.get("exp").and_then(numeric_date);
        let latest_start = expected.real.saturating_add(CLOCK_SKEW_SECONDS);
        let has_started =
            not_before.is_none_or(|start| start.is_some_and(|start| start <= latest_start));
        if !has_started || expiry.is_none_or(|end| end <= expected.real) {
            return Err(Aadsts::AssertionOutsideItsTime {
                now: expected.real,
                not_before: not_before.flatten(),
                expiry,
            });
        }
        Ok(())
    }
}

impl Header {
    fn names_a_certificate(&self) -> bool {
        self.x5t.is_some() || self.x5t_s256.is_some() || self.kid.is_some()
    }

    /// The thumbprints that the certificate must have, or `None` if a text is
    /// no thumbprint. The key ID counts only in a header without the others,
    /// because it can then be anything.
    fn thumbprints(&self) -> Option<Vec<Thumbprint>> {
        let mut thumbprints = Vec::new();
        if let Some(text) = &self.x5t {
            thumbprints.push(Thumbprint::Sha1(decode_thumbprint(text)?));
        }
        if let Some(text) = &self.x5t_s256 {
            thumbprints.push(Thumbprint::Sha256(decode_thumbprint(text)?));
        }
        if let Some(text) = self.kid.as_ref().filter(|_| thumbprints.is_empty()) {
            thumbprints.push(
                decode_thumbprint(text)
                    .map(Thumbprint::Sha1)
                    .or_else(|| decode_thumbprint(text).map(Thumbprint::Sha256))?,
            );
        }
        Some(thumbprints)
    }
}

fn algorithm(name: &str) -> Option<&'static RsaParameters> {
    Some(match name {
        "RS256" => &RSA_PKCS1_2048_8192_SHA256,
        "RS384" => &RSA_PKCS1_2048_8192_SHA384,
        "RS512" => &RSA_PKCS1_2048_8192_SHA512,
        "PS256" => &RSA_PSS_2048_8192_SHA256,
        "PS384" => &RSA_PSS_2048_8192_SHA384,
        "PS512" => &RSA_PSS_2048_8192_SHA512,
        _ => return None,
    })
}

/// Reads one part of a JWT, a JSON object in base64url.
pub(crate) fn part<T: DeserializeOwned>(encoded: &str) -> Option<T> {
    let json = BASE64_URL_SAFE_NO_PAD.decode(encoded).ok()?;
    let Object(value) = serde_json::from_slice(&json).ok()?;
    Some(value)
}

/// Reads a thumbprint in base64url or in standard base64, with or without
/// padding.
fn decode_thumbprint<const LENGTH: usize>(text: &str) -> Option<[u8; LENGTH]> {
    [URL_SAFE, STANDARD].iter().find_map(|alphabet| {
        GeneralPurpose::new(alphabet, THUMBPRINT_CONFIG)
            .decode(text)
            .ok()?
            .try_into()
            .ok()
    })
}

/// The time in a claim such as `exp`, which can have a fraction. A time after
/// the last one that the emulator knows counts as the last one.
pub(crate) fn numeric_date(value: &Value) -> Option<UnixTime> {
    let seconds = value.as_number().and_then(Number::as_f64)?;
    let last = Duration::from_secs(UnixTime::LAST.as_seconds());
    let since_epoch = Duration::try_from_secs_f64(seconds.min(last.as_secs_f64())).ok()?;
    UnixTime::from_seconds(since_epoch.as_secs())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use serde::de::IgnoredAny;

    use super::{Header, Jwt};

    proptest! {
        #[test]
        fn arbitrary_assertion_never_panics(text: String) {
            drop(Jwt::<Header, IgnoredAny>::parse(&text).map(|jwt| jwt.header.thumbprints()));
        }
    }
}
