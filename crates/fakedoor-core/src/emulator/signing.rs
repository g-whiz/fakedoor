//! The operations of the control API on the signing keys and on minted tokens.

use super::Emulator;
use crate::control::{ControlBody, ControlError, parse, parse_nothing};
use crate::mint::{self, MintSpec};
use crate::time::UnixTime;

impl Emulator {
    /// Lists the four signing keys, each with the state that it has in a
    /// tenant: `active`, `previous`, or `withdrawn`.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant does not exist.
    pub fn signing_keys(&self, tenant: &str) -> Result<ControlBody, ControlError> {
        let active = self.with_tenant(tenant, |tenant| Ok(tenant.active_key))?;
        Ok(ControlBody::new(&self.keys().view(active)))
    }

    /// Activates the next signing key of a tenant and withdraws the previous
    /// one, then lists the keys. `json` is empty or an object without fields.
    ///
    /// A token therefore validates after one rotation and fails after two. No
    /// other tenant is affected.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant does not exist, and if `json` is neither
    /// empty nor an object without fields.
    pub fn rotate_signing_keys(
        &self,
        tenant: &str,
        json: &[u8],
    ) -> Result<ControlBody, ControlError> {
        parse_nothing(json)?;
        let active = self.with_tenant(tenant, |tenant| {
            tenant.active_key = tenant.active_key.next();
            Ok(tenant.active_key)
        })?;
        Ok(ControlBody::new(&self.keys().view(active)))
    }

    /// Signs an access token with the claims that `json` asks for, on top of
    /// those that a token between the same parties has at the real time `now`.
    ///
    /// The emulator checks no claim, so a test can have a token that is
    /// expired, for another audience, or signed with a withdrawn key.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant does not exist, for an invalid request or
    /// one whose fields contradict each other, and if `json` names a client, a
    /// resource, a user, or a key that does not exist.
    pub fn mint_token(
        &self,
        tenant: &str,
        json: &[u8],
        now: UnixTime,
    ) -> Result<ControlBody, ControlError> {
        let spec: MintSpec = parse(json)?;
        let key = spec.key(self.keys())?;
        let (token, active) = self.with_tenant(tenant, |tenant| {
            let now = tenant.now(now);
            let token = mint::mint(tenant, &self.issuer(tenant.id), now, spec)?;
            Ok((token, tenant.active_key))
        })?;
        let key = key.unwrap_or_else(|| self.keys().signing(active));
        Ok(ControlBody::new(
            &serde_json::json!({"token": token.sign(key)}),
        ))
    }
}
