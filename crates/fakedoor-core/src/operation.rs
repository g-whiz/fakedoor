//! The emulated operations, and the faults that apply to them.

use crate::emulator::Emulator;
use crate::fault::{AppliedFault, Endpoint, Traits};
use crate::form::Form;
use crate::id::Guid;
use crate::reply::{Reply, Request};
use crate::token::{BasicCredentials, TokenBody};

/// What a request asks of an emulated endpoint.
#[non_exhaustive]
#[derive(Debug)]
pub enum Operation {
    /// `GET /{tenant}/v2.0/.well-known/openid-configuration`.
    Discovery,
    /// `GET /{tenant}/discovery/v2.0/keys`.
    KeySet,
    /// `GET /common/discovery/instance`, which belongs to no tenant.
    InstanceDiscovery,
    /// `POST /{tenant}/oauth2/v2.0/token`.
    Token {
        /// The body of the request.
        body: TokenBody,
        /// The content of the header `Authorization`.
        basic: BasicCredentials,
    },
}

impl Emulator {
    /// Takes the oldest injected fault that matches, and reduces its count.
    ///
    /// The caller waits for [`AppliedFault::delay`] and then passes the fault
    /// in [`Request::fault`] to [`Emulator::answer`]. No lock is held in
    /// between.
    #[must_use]
    pub fn take_fault(&self, request: &Request<'_>, operation: &Operation) -> Option<AppliedFault> {
        let metadata = |endpoint| Traits {
            endpoint,
            grant_type: None,
            app_id: request.query.get("appid").and_then(Guid::parse),
            scope: None,
            resource: None,
        };
        let traits = match operation {
            Operation::Discovery => metadata(Endpoint::Discovery),
            Operation::KeySet => metadata(Endpoint::Keys),
            Operation::InstanceDiscovery => return None,
            Operation::Token { body, basic } => {
                let empty = Form::default();
                return self.take_matching_fault(request, &body.traits(basic, &empty));
            }
        };
        self.take_matching_fault(request, &traits)
    }

    /// Answers a request, or carries out the fault that applies to it.
    #[must_use]
    pub fn answer(&self, request: &Request<'_>, operation: &Operation) -> Reply {
        match operation {
            Operation::Discovery => self.discovery(request),
            Operation::KeySet => self.key_set(request),
            Operation::InstanceDiscovery => self.instance_discovery(request),
            Operation::Token { body, basic } => self.token(request, body, basic),
        }
    }
}
