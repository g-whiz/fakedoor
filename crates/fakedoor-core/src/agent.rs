//! Agent identities, which are the clients that artificial intelligence (AI)
//! agents use.

use serde::{Deserialize, Serialize};

use crate::entropy::Generator;
use crate::id::{ClientId, Guid, ObjectId};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct AgentIdentitySpec {
    app_id: Option<Guid>,
    id: Option<Guid>,
    blueprint_app_id: Guid,
}

/// The identity of one agent. It has a client ID of its own, and an application
/// as its blueprint. No grant issues a token to it.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AgentIdentity {
    pub(crate) app_id: ClientId,
    pub(crate) id: ObjectId,
    /// The client ID of the parent application.
    pub(crate) blueprint_app_id: ClientId,
}

impl AgentIdentity {
    pub(crate) fn from_spec(spec: &AgentIdentitySpec, generator: &mut Generator) -> Self {
        Self {
            app_id: ClientId(spec.app_id.unwrap_or_else(|| generator.guid())),
            id: ObjectId(spec.id.unwrap_or_else(|| generator.guid())),
            blueprint_app_id: ClientId(spec.blueprint_app_id),
        }
    }
}
