//! The refresh tokens of a tenant.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::sync::Arc;

use crate::capped::Capped;
use crate::entropy::Generator;
use crate::error::Aadsts;
use crate::id::{ClientId, ObjectId};
use crate::session::UserGrant;
use crate::time::UnixTime;

const LIFETIME_SECONDS: u64 = 90 * 24 * 60 * 60;

pub(crate) struct RefreshToken {
    pub(crate) grant: Arc<UserGrant>,
    issued: UnixTime,
}

impl RefreshToken {
    pub(crate) fn check_age(&self, now: UnixTime) -> Result<(), Aadsts> {
        if self.issued.saturating_add(LIFETIME_SECONDS) < now {
            return Err(Aadsts::RefreshTokenExpired {
                issued: self.issued,
            });
        }
        Ok(())
    }
}

/// The newest refresh tokens, in the order of their issue. A token stays after
/// its use, because it can be used again.
pub(crate) struct RefreshTokens(Capped<RefreshToken>);

impl RefreshTokens {
    pub(crate) fn new(limit: NonZeroUsize) -> Self {
        Self(Capped::new(limit))
    }

    pub(crate) fn issue(
        &mut self,
        grant: Arc<UserGrant>,
        now: UnixTime,
        generator: &mut Generator,
    ) -> String {
        let text = [(); 3].map(|()| generator.text::<32>()).concat();
        self.0
            .insert(text.clone(), RefreshToken { grant, issued: now });
        text
    }

    pub(crate) fn get(&self, text: &str) -> Option<&RefreshToken> {
        self.0.get(text)
    }

    pub(crate) fn forget_users(&mut self, users: &BTreeSet<ObjectId>) {
        self.0
            .retain(|token| !users.contains(&token.grant.sign_in.user));
    }

    pub(crate) fn forget_clients(&mut self, clients: &BTreeSet<ClientId>) {
        self.0
            .retain(|token| !clients.contains(&token.grant.client));
    }
}

#[cfg(test)]
mod tests {
    use super::{LIFETIME_SECONDS, RefreshToken};
    use crate::session::UserGrant;
    use crate::time::UnixTime;

    #[test]
    fn refresh_token_is_valid_until_it_is_older_than_its_lifetime() {
        let at = |seconds| UnixTime::from_seconds(seconds).expect("the time is valid");
        let token = RefreshToken {
            grant: UserGrant::example(1).into(),
            issued: at(0),
        };
        assert!(token.check_age(at(LIFETIME_SECONDS)).is_ok());
        assert!(token.check_age(at(LIFETIME_SECONDS + 1)).is_err());
    }
}
