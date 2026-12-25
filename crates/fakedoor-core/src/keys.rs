//! The committed signing keys, which are public test keys.
//!
//! Anyone can read these private keys, so anyone can forge a token that they
//! sign. No system that holds real data may trust them.

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair};
use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use serde::Serialize;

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

    /// Signs `claims` as a JSON Web Token (JWT) with RS256.
    ///
    /// With `x5t`, the header repeats the key ID under that name. With a
    /// `nonce`, the signature covers a header that holds the hash of the value
    /// in place of the value, so a normal validation of the token fails.
    ///
    /// This kind of signature uses no random numbers, although the library asks
    /// for a source of them.
    #[expect(
        clippy::expect_used,
        reason = "the key is a valid RSA key, and headers and claims serialize to JSON objects"
    )]
    pub(crate) fn sign(&self, claims: &impl Serialize, x5t: bool, nonce: Option<&str>) -> String {
        let header = |nonce: Option<&str>| {
            BASE64_URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&Header {
                    typ: "JWT",
                    nonce,
                    alg: "RS256",
                    x5t: x5t.then_some(&self.key_id),
                    kid: &self.key_id,
                })
                .expect("the header serializes"),
            )
        };
        let claims = serde_json::to_vec(claims).expect("the claims serialize");
        let claims = BASE64_URL_SAFE_NO_PAD.encode(claims);
        let hash = nonce
            .map(|nonce| digest::digest(&digest::SHA256, nonce.as_bytes()))
            .map(|hash| BASE64_URL_SAFE_NO_PAD.encode(hash));
        let signed = format!("{}.{claims}", header(hash.as_deref()));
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
            header(nonce),
            BASE64_URL_SAFE_NO_PAD.encode(signature)
        )
    }
}

/// The four committed keys, in the order in which they take over.
pub(crate) struct KeyRing([SigningKey; 4]);

impl KeyRing {
    pub(crate) fn load() -> Self {
        Self(PUBLIC_TEST_KEYS.each_ref().map(SigningKey::load))
    }

    /// The key that signs, then the key before it, which stays published.
    pub(crate) fn published(&self) -> [&SigningKey; 2] {
        let [active, .., previous] = &self.0;
        [active, previous]
    }

    pub(crate) fn active(&self) -> &SigningKey {
        let [active, _] = self.published();
        active
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use base64::Engine;
    use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};

    use super::KeyRing;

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
