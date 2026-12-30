//! Pages of a list, and the tokens that lead from one to the next.

use std::fmt;

use aws_lc_rs::aead::{AES_256_GCM_SIV, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use serde::Serialize;

use crate::error::GraphError;
use crate::order::{Order, Position};

/// Separates page tokens from any other token under the same key.
const PURPOSE: &str = "page";

/// The key of a tenant that encrypts and authenticates its page tokens.
///
/// Each tenant needs a key of its own, because the key is what makes a token
/// invalid in another tenant.
///
/// Every token has the same nonce, because the crate draws no entropy. The
/// cipher, AES-256-GCM-SIV, stays secure then, and only shows that two tokens
/// for the same place in the same list are equal.
pub struct PageKey(LessSafeKey);

impl From<[u8; 32]> for PageKey {
    #[expect(clippy::expect_used, reason = "the cipher takes every key of 32 bytes")]
    fn from(bytes: [u8; 32]) -> Self {
        let key = UnboundKey::new(&AES_256_GCM_SIV, &bytes).expect("the key has 32 bytes");
        Self(LessSafeKey::new(key))
    }
}

impl fmt::Debug for PageKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PageKey(..)")
    }
}

/// Everything that decides which objects a list contains and in what order. A
/// page token is valid only where all of it is the same.
#[derive(Serialize)]
pub(crate) struct Listing<'a> {
    pub(crate) resource: &'static str,
    pub(crate) source: &'static str,
    pub(crate) has_cast: bool,
    pub(crate) list: &'a str,
    pub(crate) filter: Option<&'a str>,
    pub(crate) search: Option<&'a str>,
    pub(crate) order: Option<&'a Order>,
}

impl PageKey {
    /// Writes a token for the place after `position` in `listing`.
    #[expect(
        clippy::expect_used,
        reason = "the content holds only texts and numbers, which JSON can always represent, and is far below the size limit of the cipher"
    )]
    pub(crate) fn seal(&self, listing: &Listing<'_>, position: &Position) -> String {
        let mut token = serde_json::to_vec(position).expect("the content is representable in JSON");
        self.0
            .seal_in_place_append_tag(nonce(), context(listing), &mut token)
            .expect("the content is short enough for the cipher");
        BASE64_URL_SAFE_NO_PAD.encode(token)
    }

    /// Reads a token of [`Self::seal`]. It fails if another key wrote the token
    /// or if the token belongs to another listing.
    pub(crate) fn open(&self, listing: &Listing<'_>, token: &str) -> Result<Position, GraphError> {
        self.position(listing, token)
            .ok_or_else(GraphError::unrecognized_page_token)
    }

    fn position(&self, listing: &Listing<'_>, token: &str) -> Option<Position> {
        let mut bytes = BASE64_URL_SAFE_NO_PAD.decode(token).ok()?;
        let content = self
            .0
            .open_in_place(nonce(), context(listing), &mut bytes)
            .ok()?;
        serde_json::from_slice(content).ok()
    }
}

fn nonce() -> Nonce {
    Nonce::assume_unique_for_key([0; NONCE_LEN])
}

#[expect(
    clippy::expect_used,
    reason = "a listing holds only texts and a Boolean, which JSON can always represent"
)]
fn context(listing: &Listing<'_>) -> Aad<Vec<u8>> {
    let context = serde_json::to_vec(&(PURPOSE, listing));
    Aad::from(context.expect("the listing is representable in JSON"))
}

/// One page of the objects that match a query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page<O> {
    pub(crate) objects: Vec<O>,
    pub(crate) count: Option<usize>,
    pub(crate) next_token: Option<String>,
}

impl<O> Page<O> {
    /// The objects in the order of the list.
    #[must_use]
    pub fn objects(&self) -> &[O] {
        &self.objects
    }

    /// The value of `@odata.count`, which is the number of matching objects on
    /// all pages. It is absent if the response does not show it.
    #[must_use]
    pub const fn count(&self) -> Option<usize> {
        self.count
    }

    /// The `$skiptoken` of the next page, if there is one.
    /// [`RawQuery::next_page`](crate::RawQuery::next_page) puts it into a link.
    #[must_use]
    pub fn next_token(&self) -> Option<&str> {
        self.next_token.as_deref()
    }
}
