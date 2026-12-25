//! The certificates that an application can authenticate with.

use aws_lc_rs::digest;
use aws_lc_rs::rsa::PublicKey;
use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use x509_cert::Certificate;
use x509_cert::der::Decode;
use x509_cert::der::oid::ObjectIdentifier;
use x509_cert::time::Time;

use crate::time::UnixTime;

const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const MODULUS_BITS: std::ops::RangeInclusive<usize> = 2048..=8192;

/// A digest of the DER form of a certificate, by which an assertion names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Thumbprint {
    Sha1([u8; 20]),
    Sha256([u8; 32]),
}

impl Thumbprint {
    /// The SHA-256 thumbprint that `text` holds in base64url.
    pub(crate) fn sha256(text: &str) -> Option<Self> {
        let bytes = BASE64_URL_SAFE_NO_PAD.decode(text).ok()?;
        bytes.try_into().ok().map(Self::Sha256)
    }
}

/// The parts of a registered certificate that the emulator uses.
#[derive(Clone, Debug)]
pub(crate) struct ClientCertificate {
    sha1: [u8; 20],
    sha256: [u8; 32],
    not_before: UnixTime,
    not_after: UnixTime,
    /// The key in the DER form of PKCS #1.
    public_key: Vec<u8>,
}

impl ClientCertificate {
    /// Reads one certificate as PEM text, or as DER in base64. Tools such as
    /// OpenSSL write other lines around the PEM text, which have no effect. The
    /// error says what was expected.
    pub(crate) fn parse(text: &str) -> Result<Self, &'static str> {
        const BEGIN: &str = "-----BEGIN ";
        const FORM: &str = "expected one X.509 certificate, as PEM text or as DER in base64";
        let encoded = match text.split_once("-----BEGIN CERTIFICATE-----") {
            None => text,
            Some((before, rest)) => rest
                .split_once("-----END CERTIFICATE-----")
                .filter(|(_, after)| ![before, *after].iter().any(|text| text.contains(BEGIN)))
                .map(|(encoded, _)| encoded)
                .ok_or(FORM)?,
        };
        let encoded: String = encoded.split_ascii_whitespace().collect();
        let der = BASE64_STANDARD.decode(encoded).ok().ok_or(FORM)?;
        let parsed = Certificate::from_der(&der).ok().ok_or(FORM)?;
        let certificate = parsed.tbs_certificate();
        let key = certificate.subject_public_key_info();
        let public_key = key.subject_public_key.raw_bytes();
        let is_usable = key.algorithm.oid == RSA
            && PublicKey::from_der(public_key).is_ok_and(|key| {
                MODULUS_BITS.contains(&bit_length(key.modulus().big_endian_without_leading_zero()))
            });
        if !is_usable {
            return Err(
                "expected a certificate with a key of 2048 to 8192 bits and the type rsaEncryption",
            );
        }
        let validity = certificate.validity();
        let seconds = |time: Time| UnixTime::from_seconds(time.to_unix_duration().as_secs());
        Ok(Self {
            sha1: hash(&digest::SHA1_FOR_LEGACY_USE_ONLY, &der),
            sha256: hash(&digest::SHA256, &der),
            not_before: seconds(validity.not_before).ok_or(FORM)?,
            not_after: seconds(validity.not_after).ok_or(FORM)?,
            public_key: public_key.to_vec(),
        })
    }

    pub(crate) fn has(&self, thumbprint: Thumbprint) -> bool {
        match thumbprint {
            Thumbprint::Sha1(sent) => sent == self.sha1,
            Thumbprint::Sha256(sent) => sent == self.sha256,
        }
    }

    pub(crate) fn is_in_date(&self, real: UnixTime) -> bool {
        (self.not_before..=self.not_after).contains(&real)
    }

    pub(crate) fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The SHA-1 and the SHA-256 thumbprint in base64url.
    pub(crate) fn thumbprints(&self) -> [String; 2] {
        [
            BASE64_URL_SAFE_NO_PAD.encode(self.sha1),
            BASE64_URL_SAFE_NO_PAD.encode(self.sha256),
        ]
    }
}

/// The length in bits of a big-endian number that has no leading zero byte.
fn bit_length(bytes: &[u8]) -> usize {
    let unused = bytes.first().map_or(0, |byte| byte.leading_zeros());
    (bytes.len() * 8).saturating_sub(usize::try_from(unused).unwrap_or_default())
}

#[expect(
    clippy::expect_used,
    reason = "each caller asks for the length of its algorithm, and a test runs both"
)]
fn hash<const LENGTH: usize>(algorithm: &'static digest::Algorithm, data: &[u8]) -> [u8; LENGTH] {
    digest::digest(algorithm, data)
        .as_ref()
        .try_into()
        .expect("the digest has the length of its algorithm")
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{ClientCertificate, bit_length};

    #[test]
    fn leading_zero_bits_of_a_key_do_not_count() {
        assert_eq!(bit_length(&[0x80, 0]), 16);
        assert_eq!(bit_length(&[0x7f, 0xff]), 15);
    }

    proptest! {
        #[test]
        fn arbitrary_text_never_panics(text: String) {
            drop(ClientCertificate::parse(&text));
        }
    }
}
