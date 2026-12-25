//! The committed signing keys, which are public test keys.
//!
//! Anyone can read these private keys, so anyone can forge a token that they
//! sign. No system that holds real data may trust them.

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    KeyPair, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256, RsaKeyPair, UnparsedPublicKey,
};
use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::assertion::part;
use crate::control::List;
use crate::model::TokenVersion;

struct PublicTestKey {
    private_key: &'static [u8],
    certificate: &'static [u8],
}

const PUBLIC_TEST_KEYS: [PublicTestKey; 4] = [
    PublicTestKey {
        private_key: include_bytes!("../public-test-keys/public-test-key-1.der"),
        certificate: include_bytes!("../public-test-keys/public-test-key-1.cert.der"),
    },
    PublicTestKey {
        private_key: include_bytes!("../public-test-keys/public-test-key-2.der"),
        certificate: include_bytes!("../public-test-keys/public-test-key-2.cert.der"),
    },
    PublicTestKey {
        private_key: include_bytes!("../public-test-keys/public-test-key-3.der"),
        certificate: include_bytes!("../public-test-keys/public-test-key-3.cert.der"),
    },
    PublicTestKey {
        private_key: include_bytes!("../public-test-keys/public-test-key-4.der"),
        certificate: include_bytes!("../public-test-keys/public-test-key-4.cert.der"),
    },
];

/// The header of a token, with its fields in the order of Entra ID.
#[derive(Serialize)]
struct Header<'a> {
    typ: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<&'a str>,
    alg: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    x5t: Option<&'a str>,
    kid: &'a str,
}

/// The fields of a header that differ between the tokens of one key.
#[derive(Deserialize)]
struct ReceivedHeader {
    nonce: Option<String>,
    x5t: Option<String>,
}

/// One RSA key that signs tokens, with its public values in the encodings of
/// the key set.
pub(crate) struct SigningKey {
    key: RsaKeyPair,
    /// The base64url SHA-1 thumbprint of the certificate, which is both `kid`
    /// and `x5t`.
    pub(crate) key_id: String,
    pub(crate) modulus: String,
    pub(crate) exponent: String,
    /// The certificate in standard base64.
    pub(crate) certificate: String,
}

impl SigningKey {
    #[expect(
        clippy::expect_used,
        reason = "the keys are compiled into the crate, and a test reads each of them"
    )]
    fn load(source: &PublicTestKey) -> Self {
        let key = RsaKeyPair::from_der(source.private_key).expect("the key is valid RSA");
        let public = key.public_key();
        let modulus = public.modulus().big_endian_without_leading_zero();
        let exponent = public.exponent().big_endian_without_leading_zero();
        let thumbprint = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, source.certificate);
        Self {
            key_id: BASE64_URL_SAFE_NO_PAD.encode(thumbprint),
            modulus: BASE64_URL_SAFE_NO_PAD.encode(modulus),
            exponent: BASE64_URL_SAFE_NO_PAD.encode(exponent),
            key,
            certificate: BASE64_STANDARD.encode(source.certificate),
        }
    }

    /// The encoded header of a token.
    #[expect(clippy::expect_used, reason = "a header holds only texts")]
    fn header(&self, version: TokenVersion, nonce: Option<&str>) -> String {
        BASE64_URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&Header {
                typ: "JWT",
                nonce,
                alg: "RS256",
                x5t: (version == TokenVersion::V1).then_some(&self.key_id),
                kid: &self.key_id,
            })
            .expect("the header serializes"),
        )
    }

    /// The header that the signature covers, with the hash of the nonce.
    fn signed_header(&self, version: TokenVersion, nonce: Option<&str>) -> String {
        let hash = nonce
            .map(|nonce| digest::digest(&digest::SHA256, nonce.as_bytes()))
            .map(|hash| BASE64_URL_SAFE_NO_PAD.encode(hash));
        self.header(version, hash.as_deref())
    }

    /// Signs `claims` as a JSON Web Token (JWT) with RS256.
    ///
    /// Only the header of a version 1.0 token repeats the key ID as `x5t`. With a
    /// `nonce`, the signature covers a header that holds the hash of the value
    /// in place of the value, so a normal validation of the token fails.
    ///
    /// This kind of signature uses no random numbers, although the library asks
    /// for a source of them.
    #[expect(
        clippy::expect_used,
        reason = "the key is a valid RSA key, and claims serialize to JSON objects"
    )]
    pub(crate) fn sign(
        &self,
        claims: &impl Serialize,
        version: TokenVersion,
        nonce: Option<&str>,
    ) -> String {
        let claims = serde_json::to_vec(claims).expect("the claims serialize");
        let claims = BASE64_URL_SAFE_NO_PAD.encode(claims);
        let signed = format!("{}.{claims}", self.signed_header(version, nonce));
        let mut signature = vec![0; self.key.public_modulus_len()];
        self.key
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                signed.as_bytes(),
                &mut signature,
            )
            .expect("the buffer has the length of the signature");
        format!(
            "{}.{claims}.{}",
            self.header(version, nonce),
            BASE64_URL_SAFE_NO_PAD.encode(signature)
        )
    }
}

/// The committed key that signs the tokens of a tenant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ActiveKey {
    #[default]
    First,
    Second,
    Third,
    Fourth,
}

impl ActiveKey {
    /// The key that a rotation activates. The first follows the fourth.
    pub(crate) const fn next(self) -> Self {
        match self {
            Self::First => Self::Second,
            Self::Second => Self::Third,
            Self::Third => Self::Fourth,
            Self::Fourth => Self::First,
        }
    }
}

/// What a tenant does with a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
enum KeyState {
    /// The key signs new tokens and is published.
    Active,
    /// The key signed tokens before the last rotation and is published.
    Previous,
    /// The key is not published.
    Withdrawn,
}

#[derive(Serialize)]
pub(crate) struct SigningKeyView<'a> {
    kid: &'a str,
    state: KeyState,
}

/// The four committed keys, in the order in which they take over.
pub(crate) struct KeyRing([SigningKey; 4]);

impl KeyRing {
    pub(crate) fn load() -> Self {
        Self(PUBLIC_TEST_KEYS.each_ref().map(SigningKey::load))
    }

    /// The key that signs, then the key before it, which stays published.
    pub(crate) const fn published(&self, active: ActiveKey) -> [&SigningKey; 2] {
        let [first, second, third, fourth] = &self.0;
        match active {
            ActiveKey::First => [first, fourth],
            ActiveKey::Second => [second, first],
            ActiveKey::Third => [third, second],
            ActiveKey::Fourth => [fourth, third],
        }
    }

    /// Every key with its state, in the order in which they take over.
    pub(crate) fn view(&self, active: ActiveKey) -> List<SigningKeyView<'_>> {
        let [signing, previous] = self.published(active).map(|key| &key.key_id);
        let state = |id: &String| {
            if id == signing {
                KeyState::Active
            } else if id == previous {
                KeyState::Previous
            } else {
                KeyState::Withdrawn
            }
        };
        List {
            value: self
                .0
                .iter()
                .map(|key| SigningKeyView {
                    kid: &key.key_id,
                    state: state(&key.key_id),
                })
                .collect(),
        }
    }

    /// Finds a key by its ID, also if no tenant publishes it.
    pub(crate) fn find(&self, key_id: &str) -> Option<&SigningKey> {
        self.0.iter().find(|key| key.key_id == key_id)
    }

    /// Reads the claims of a token that a published key signed, also if its
    /// header has a nonce. The caller checks the claims.
    pub(crate) fn verify<T: DeserializeOwned>(&self, active: ActiveKey, token: &str) -> Option<T> {
        let (rest, signature) = token.rsplit_once('.')?;
        let (sent_header, claims) = rest.split_once('.')?;
        let header: ReceivedHeader = part(sent_header)?;
        let nonce = header.nonce.as_deref();
        let version = match header.x5t {
            Some(_) => TokenVersion::V1,
            None => TokenVersion::V2,
        };
        let key = self
            .published(active)
            .into_iter()
            .find(|key| key.header(version, nonce) == sent_header)?;
        let signed = format!("{}.{claims}", key.signed_header(version, nonce));
        let signature = BASE64_URL_SAFE_NO_PAD.decode(signature).ok()?;
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, key.key.public_key())
            .verify(signed.as_bytes(), &signature)
            .ok()?;
        part(claims)
    }

    /// The key that signs new tokens.
    pub(crate) const fn signing(&self, active: ActiveKey) -> &SigningKey {
        let [signing, _] = self.published(active);
        signing
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use base64::Engine;
    use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};

    use proptest::prelude::*;
    use serde_json::{Value, json};

    use super::{ActiveKey, KeyRing};
    use crate::model::TokenVersion;

    #[test]
    fn token_verifies_only_as_it_was_signed_and_with_a_published_key() {
        let ring = KeyRing::load();
        let claims = json!({"sub": "x"});
        for (version, nonce) in [(TokenVersion::V2, None), (TokenVersion::V1, Some("n"))] {
            let [active, unpublished, ..] = &ring.0;
            let token = active.sign(&claims, version, nonce);
            let verify = |token: &str| ring.verify::<Value>(ActiveKey::First, token);
            assert_eq!(verify(&token), Some(claims.clone()));
            let unknown = unpublished.sign(&claims, version, nonce);
            assert_eq!(verify(&unknown), None);
            for index in 0..token.len() {
                let mut changed = token.clone().into_bytes();
                changed[index] = if changed[index] == b'A' { b'B' } else { b'A' };
                let changed = String::from_utf8(changed).expect("ASCII");
                assert_eq!(verify(&changed), None, "{index}");
                assert_eq!(verify(&token[..index]), None, "{index}");
            }
        }
    }

    proptest! {
        #[test]
        fn arbitrary_token_never_panics(text: String) {
            prop_assert_eq!(KeyRing::load().verify::<Value>(ActiveKey::First, &text), None);
        }
    }

    #[test]
    fn every_committed_key_loads_and_has_its_own_key_id() {
        let ring = KeyRing::load();
        let ids: BTreeSet<_> = ring.0.iter().map(|key| &key.key_id).collect();
        assert_eq!(ids.len(), 4);
    }

    #[test]
    fn every_certificate_holds_the_public_key_that_belongs_to_its_private_key() {
        for key in &KeyRing::load().0 {
            let certificate = BASE64_STANDARD.decode(&key.certificate).expect("base64");
            let modulus = BASE64_URL_SAFE_NO_PAD
                .decode(&key.modulus)
                .expect("base64url");
            assert_eq!(modulus.len(), 256);
            let mut windows = certificate.windows(modulus.len());
            assert!(windows.any(|window| window == modulus), "{}", key.key_id);
        }
    }
}
