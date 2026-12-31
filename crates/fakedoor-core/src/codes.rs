//! The authorization codes of a tenant.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;

use crate::capped::Capped;
use crate::entropy::Generator;
use crate::error::Aadsts;
use crate::id::{ClientId, ObjectId};
use crate::session::Authorization;
use crate::time::UnixTime;

const CODE_SECONDS: u64 = 60;

/// The number of base64url characters of a code, which encode 32 random bytes.
const CODE_LENGTH: usize = 43;

/// Whether `text` has the form of a code that the emulator issues.
pub(crate) fn is_code(text: &str) -> bool {
    text.len() == CODE_LENGTH
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub(crate) struct Code {
    authorization: Authorization,
    expiry: UnixTime,
    is_redeemed: bool,
}

impl Code {
    /// What the code stands for, also if it is no longer valid.
    pub(crate) const fn origin(&self) -> &Authorization {
        &self.authorization
    }

    /// What a client gets for the code at `now`, or why it gets nothing.
    pub(crate) fn authorization(&self, now: UnixTime) -> Result<&Authorization, Aadsts> {
        if self.is_redeemed {
            return Err(Aadsts::CodeAlreadyRedeemed);
        }
        if self.expiry <= now {
            return Err(Aadsts::GrantExpired);
        }
        Ok(&self.authorization)
    }
}

/// The newest codes, in the order of their issue. One that is used up or has
/// expired stays among them, so that a client learns why it fails.
pub(crate) struct Codes(Capped<Code>);

impl Codes {
    pub(crate) fn new(limit: NonZeroUsize) -> Self {
        Self(Capped::new(limit))
    }

    pub(crate) fn issue(
        &mut self,
        authorization: Authorization,
        now: UnixTime,
        generator: &mut Generator,
    ) -> String {
        let text = generator.text::<32>();
        self.0.insert(
            text.clone(),
            Code {
                authorization,
                expiry: now.saturating_add(CODE_SECONDS),
                is_redeemed: false,
            },
        );
        text
    }

    pub(crate) fn get(&self, text: &str) -> Option<&Code> {
        self.0.get(text)
    }

    pub(crate) fn redeem(&mut self, text: &str) {
        if let Some(code) = self.0.get_mut(text) {
            code.is_redeemed = true;
        }
    }

    pub(crate) fn forget_users(&mut self, users: &BTreeSet<ObjectId>) {
        self.0
            .retain(|code| !users.contains(&code.authorization.grant.sign_in.user));
    }

    pub(crate) fn forget_clients(&mut self, clients: &BTreeSet<ClientId>) {
        self.0
            .retain(|code| !clients.contains(&code.authorization.grant.client));
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use super::{Codes, is_code};
    use crate::entropy::Generator;
    use crate::error::Aadsts;
    use crate::session::{Authorization, UserGrant};
    use crate::time::UnixTime;

    #[test]
    fn code_is_valid_for_less_than_a_minute() {
        let at = |seconds| UnixTime::from_seconds(seconds).expect("the time is valid");
        let authorization = Authorization {
            grant: UserGrant::example(1).into(),
            redirect_uri: String::new(),
            challenge: None,
            nonce: None,
            has_capability: false,
        };
        let mut codes = Codes::new(NonZeroUsize::MIN);
        let text = codes.issue(authorization, at(0), &mut Generator::from_seed(1));
        assert!(is_code(&text));
        let code = codes.get(&text).expect("the code is stored");
        assert!(code.authorization(at(59)).is_ok());
        assert_eq!(code.authorization(at(60)).err(), Some(Aadsts::GrantExpired));
    }
}
