//! The seeded generator of every identifier, secret, and random lifetime.

use std::fmt;
use std::ops::RangeInclusive;

use aws_lc_rs::hmac;
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;

use crate::id::Guid;

const BLOCK_LENGTH: usize = 32;

/// 32 random bytes that the caller draws from a secure source.
///
/// The emulator draws no random numbers itself. It derives every random value
/// from the entropy that it was given.
pub struct Entropy([u8; BLOCK_LENGTH]);

impl From<[u8; BLOCK_LENGTH]> for Entropy {
    fn from(bytes: [u8; BLOCK_LENGTH]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for Entropy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Entropy(..)")
    }
}

/// A deterministic generator, which computes HMAC-SHA-256 over a counter.
pub(crate) struct Generator {
    key: hmac::Key,
    counter: u64,
}

impl Generator {
    pub(crate) fn from_entropy(entropy: &Entropy) -> Self {
        Self::from_key(&entropy.0)
    }

    pub(crate) fn from_seed(seed: u64) -> Self {
        Self::from_key(&seed.to_be_bytes())
    }

    fn from_key(key: &[u8]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, key),
            counter: 0,
        }
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        const { assert!(N <= BLOCK_LENGTH, "one block has to fill the array") }
        let block = hmac::sign(&self.key, &self.counter.to_be_bytes());
        self.counter = self.counter.wrapping_add(1);
        let mut bytes = [0; N];
        for (byte, random) in bytes.iter_mut().zip(block.as_ref()) {
            *byte = *random;
        }
        bytes
    }

    /// Entropy for another generator.
    pub(crate) fn entropy(&mut self) -> Entropy {
        Entropy(self.bytes())
    }

    pub(crate) fn guid(&mut self) -> Guid {
        Guid::from_random_bytes(self.bytes())
    }

    /// `N` random bytes as base64url text without padding.
    pub(crate) fn text<const N: usize>(&mut self) -> String {
        BASE64_URL_SAFE_NO_PAD.encode(self.bytes::<N>())
    }

    /// A number in `range`, with a bias that is negligible for a range far
    /// below 2^64.
    pub(crate) fn number(&mut self, range: &RangeInclusive<u32>) -> u32 {
        let width = u64::from(range.end().saturating_sub(*range.start())) + 1;
        let step = u64::from_be_bytes(self.bytes()) % width;
        range
            .start()
            .saturating_add(u32::try_from(step).unwrap_or(u32::MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::{Entropy, Generator};

    #[test]
    fn same_seed_gives_the_same_sequence_and_another_seed_a_different_one() {
        let draw = |seed| {
            let mut generator = Generator::from_seed(seed);
            [generator.guid(), generator.guid()]
        };
        assert_eq!(draw(7), draw(7));
        assert_ne!(draw(7), draw(8));
        let [first, second] = draw(7);
        assert_ne!(first, second);
    }

    #[test]
    fn numbers_reach_both_ends_of_the_range_and_never_leave_it() {
        let mut generator = Generator::from_seed(1);
        let drawn: std::collections::BTreeSet<_> =
            (0..200).map(|_| generator.number(&(3..=5))).collect();
        assert_eq!(drawn.into_iter().collect::<Vec<_>>(), [3, 4, 5]);
    }

    #[test]
    fn debug_output_hides_the_entropy() {
        assert_eq!(format!("{:?}", Entropy::from([171; 32])), "Entropy(..)");
    }
}
