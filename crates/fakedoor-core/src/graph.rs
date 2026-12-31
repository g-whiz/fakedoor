//! The part of a request to Microsoft Graph that needs the tenant: its token,
//! the objects that it reads, its fault, and its entry in the request log.

use std::fmt;
use std::sync::{Arc, Mutex};

use crate::emulator::{Emulator, lock};
use crate::fault::{AppliedFault, Endpoint, GraphCall, Traits};
use crate::graph_token::{GraphClaims, GraphTokenError};
use crate::group::Group;
use crate::id::{Guid, ObjectId};
use crate::log::{Entry, GraphPermissionNames, GraphRecord};
use crate::tenant::Tenant;
use crate::time::UnixTime;
use crate::user::User;
use crate::userinfo::BearerToken;

/// Separates the key of the page tokens from the other values that a tenant
/// derives from its secret.
const PAGE_KEY: Guid = Guid::from_u128(0x7061_6765_0000_4000_8000_0000_0000_0001);

/// The client that calls Microsoft Graph, and the user for whom it acts.
///
/// It holds no lock. [`Self::read`] takes that of the tenant for a short time.
pub struct GraphCaller {
    shared: Arc<Mutex<Tenant>>,
    tenant: Guid,
    client: Guid,
    user: Option<Guid>,
    permissions: Vec<String>,
}

impl GraphCaller {
    /// The ID of the tenant.
    #[must_use]
    pub const fn tenant(&self) -> Guid {
        self.tenant
    }

    /// The object ID of the user in a delegated token. An app-only token has
    /// none.
    #[must_use]
    pub const fn user(&self) -> Option<Guid> {
        self.user
    }

    /// The scopes of a delegated token, or the app roles of an app-only one.
    #[must_use]
    pub fn permissions(&self) -> &[String] {
        &self.permissions
    }

    /// Runs `select` on the directory under the lock of the tenant.
    ///
    /// `select` should only copy, because every other request to the tenant
    /// waits for it. A tenant that was deleted since the check of the token
    /// still answers.
    pub fn read<T>(&self, select: impl FnOnce(&GraphDirectory<'_>) -> T) -> T {
        select(&GraphDirectory(&lock(&self.shared)))
    }

    fn permission_names(&self) -> GraphPermissionNames<'_> {
        match self.user {
            Some(_) => GraphPermissionNames {
                scopes: &self.permissions,
                roles: &[],
            },
            None => GraphPermissionNames {
                scopes: &[],
                roles: &self.permissions,
            },
        }
    }
}

impl fmt::Debug for GraphCaller {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GraphCaller")
            .field("tenant", &self.tenant)
            .field("client", &self.client)
            .field("user", &self.user)
            .field("permissions", &self.permissions)
            .finish_non_exhaustive()
    }
}

/// The tenant of Microsoft Graph as an object of the directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Organization {
    pub(crate) id: Guid,
    pub(crate) display_name: String,
    pub(crate) domains: Vec<String>,
}

impl Organization {
    /// The ID of the tenant.
    #[must_use]
    pub const fn id(&self) -> Guid {
        self.id
    }

    /// The name of the tenant.
    #[must_use]
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// The domains, of which the first is the default one.
    #[must_use]
    pub fn domains(&self) -> &[String] {
        &self.domains
    }
}

/// The directory of a tenant while its lock is held.
///
/// Each method copies pointers to the objects that it returns, so that the
/// caller can release the lock before it filters, sorts, or writes anything. A
/// write stores a new object, so a returned one never changes.
pub struct GraphDirectory<'a>(pub(crate) &'a Tenant);

impl fmt::Debug for GraphDirectory<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("GraphDirectory(..)")
    }
}

/// One request to Microsoft Graph after the check of its token.
///
/// It holds no lock. [`Self::take_fault`] and [`Self::record`] each take the
/// lock of the tenant for a short time.
pub struct GraphExchange {
    /// Where the log is, whether or not the token is valid.
    tenant: Option<Arc<Mutex<Tenant>>>,
    request_id: Guid,
    now: UnixTime,
    caller: Result<GraphCaller, GraphTokenError>,
    /// The client that the token names, whether or not the token is valid.
    client: Option<Guid>,
    page_key: [u8; 32],
}

/// Leaves out the page key, because it is a secret.
impl fmt::Debug for GraphExchange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GraphExchange")
            .field("request_id", &self.request_id)
            .field("now", &self.now)
            .field("caller", &self.caller)
            .finish_non_exhaustive()
    }
}

impl GraphExchange {
    /// The new identifier of the request.
    #[must_use]
    pub const fn request_id(&self) -> Guid {
        self.request_id
    }

    /// The emulated time of the tenant, or the real one without a tenant.
    #[must_use]
    pub const fn now(&self) -> UnixTime {
        self.now
    }

    /// The caller, or the reason why the token is not accepted.
    ///
    /// # Errors
    ///
    /// Returns the first check that the token fails.
    pub fn caller(&self) -> Result<&GraphCaller, GraphTokenError> {
        self.caller.as_ref().map_err(|error| *error)
    }

    /// The secret key of the tenant for page tokens.
    #[must_use]
    pub const fn page_key(&self) -> [u8; 32] {
        self.page_key
    }

    /// Takes the oldest injected fault that matches the request, and reduces its
    /// count. A request without a valid token matches none.
    ///
    /// The caller waits for [`AppliedFault::delay`] before it answers. No lock
    /// is held in between.
    #[must_use]
    pub fn take_fault(&self, call: GraphCall) -> Option<AppliedFault> {
        let caller = self.caller.as_ref().ok()?;
        let mut tenant = lock(&caller.shared);
        let traits = Traits {
            app_id: Some(caller.client),
            user_id: caller.user,
            graph: Some(call),
            ..Traits::of(Endpoint::Graph)
        };
        tenant.faults.take(&traits, |_, _| false, Vec::new)
    }

    /// Adds the request to the log of its tenant. Without a tenant, it returns
    /// the line for the process log instead.
    #[must_use]
    pub fn record(&self, record: GraphRecord<'_>) -> Option<String> {
        let permissions = self
            .caller
            .as_ref()
            .map_or_default(GraphCaller::permission_names);
        let entry = Entry::of_graph(record, self.client, permissions, self.request_id, self.now);
        match &self.tenant {
            None => serde_json::to_string(&entry).ok(),
            Some(tenant) => {
                let mut tenant = lock(tenant);
                tenant.log.push(entry);
                None
            }
        }
    }
}

impl Emulator {
    /// Checks the token of a request to Microsoft Graph at the real time `now`.
    #[must_use]
    pub fn graph_exchange(&self, token: &BearerToken, now: UnixTime) -> GraphExchange {
        let client = token.named("appid");
        let tenant = token.tenant().and_then(|tenant| {
            self.find_tenant(&tenant.to_string())
                .ok_or(GraphTokenError::UnknownTenant)
        });
        match tenant {
            Err(error) => GraphExchange {
                tenant: None,
                request_id: self.draw_guid(),
                now,
                caller: Err(error),
                client,
                page_key: [0; 32],
            },
            Ok(shared) => {
                let mut tenant = lock(&shared);
                let request_id = tenant.generator.guid();
                let now = tenant.now(now);
                let claims = GraphClaims::check(&tenant, self.keys(), token, now);
                let caller = claims.map(|claims| GraphCaller {
                    shared: Arc::clone(&shared),
                    tenant: tenant.id.0,
                    client: claims.client,
                    user: claims.user.map(|user| user.0),
                    permissions: claims.permissions,
                });
                let page_key = tenant.derived_key(PAGE_KEY);
                drop(tenant);
                GraphExchange {
                    tenant: Some(shared),
                    request_id,
                    now,
                    caller,
                    client,
                    page_key,
                }
            }
        }
    }
}

impl GraphDirectory<'_> {
    /// The tenant itself.
    #[must_use]
    pub fn organization(&self) -> Organization {
        self.0.organization()
    }

    /// The user with the object ID `id`.
    #[must_use]
    pub fn user(&self, id: Guid) -> Option<Arc<User>> {
        self.0.graph_user(ObjectId(id))
    }

    /// The user with a user principal name, compared without case.
    #[must_use]
    pub fn user_named(&self, principal_name: &str) -> Option<Arc<User>> {
        self.0.user_named(principal_name).cloned()
    }

    /// All users except the deleted ones.
    #[must_use]
    pub fn users(&self) -> Vec<Arc<User>> {
        self.0.graph_users()
    }

    /// The group with the object ID `id`.
    #[must_use]
    pub fn group(&self, id: Guid) -> Option<Arc<Group>> {
        self.0.graph_group(ObjectId(id))
    }

    /// All groups except the deleted ones.
    #[must_use]
    pub fn groups(&self) -> Vec<Arc<Group>> {
        self.0.graph_groups()
    }

    /// The groups of which the object `id` is a direct member.
    #[must_use]
    pub fn groups_of(&self, id: Guid) -> Vec<Arc<Group>> {
        self.0.direct_groups_of(ObjectId(id))
    }
}

#[cfg(test)]
mod tests {
    use crate::base_url::BaseUrl;
    use crate::emulator::{Emulator, Limits};
    use crate::entropy::Entropy;
    use crate::time::UnixTime;
    use crate::userinfo::BearerToken;

    #[test]
    fn debug_output_hides_the_page_key() {
        let entropy = Entropy::from([7; 32]);
        let emulator = Emulator::new(BaseUrl::localhost(8443), Limits::default(), &entropy);
        let exchange = emulator.graph_exchange(&BearerToken::default(), UnixTime::EPOCH);
        let text = format!("{exchange:?}");
        assert!(!text.contains("page_key"), "{text}");
    }
}
