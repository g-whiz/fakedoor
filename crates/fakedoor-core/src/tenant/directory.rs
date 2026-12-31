//! The writes of directory objects that several interfaces share.

use std::fmt;

use super::Tenant;
use super::change_log::Change;
use crate::control::{ControlBody, ControlError, parse};
use crate::directory_role::DirectoryRole;
use crate::group::{GroupSpec, MemberSpec};
use crate::id::{Guid, ObjectId};
use crate::model::{ApplicationSpec, Secrets, ServicePrincipalSpec};
use crate::time::UnixTime;
use crate::user::UserSpec;

/// The type of a directory object that can be deleted softly and that the
/// change log covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a caller has to treat every type of object"
)]
pub enum ObjectType {
    /// A user.
    User,
    /// A group.
    Group,
    /// An application.
    Application,
    /// A service principal.
    ServicePrincipal,
}

impl ObjectType {
    /// The value of `@odata.type` for an object of the type.
    #[must_use]
    pub const fn odata_type(self) -> &'static str {
        match self {
            Self::User => "#microsoft.graph.user",
            Self::Group => "#microsoft.graph.group",
            Self::Application => "#microsoft.graph.application",
            Self::ServicePrincipal => "#microsoft.graph.servicePrincipal",
        }
    }
}

/// The properties of a new object, or a change of some properties of one.
///
/// A change leaves out what stays, and `null` clears a property. The names are
/// those of the control API.
pub struct ObjectDraft(Draft);

/// Prints only the type, because a client can send a secret in any property.
impl fmt::Debug for ObjectDraft {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ObjectDraft")
            .field("object_type", &self.object_type())
            .finish_non_exhaustive()
    }
}

enum Draft {
    User(Box<UserSpec>),
    Group(Box<GroupSpec>),
    Application(Box<ApplicationSpec>),
    ServicePrincipal(Box<ServicePrincipalSpec>),
}

impl ObjectDraft {
    /// Reads the properties of an object of the type `kind` from JSON.
    ///
    /// # Errors
    ///
    /// Returns an error that names the field for invalid JSON and for an unknown
    /// property. A rule that depends on the directory is checked only when the
    /// draft is used.
    pub fn parse(kind: ObjectType, json: &[u8]) -> Result<Self, ControlError> {
        Ok(Self(match kind {
            ObjectType::User => Draft::User(parse(json)?),
            ObjectType::Group => Draft::Group(parse(json)?),
            ObjectType::Application => Draft::Application(parse(json)?),
            ObjectType::ServicePrincipal => Draft::ServicePrincipal(parse(json)?),
        }))
    }

    /// The type of the object that the draft describes.
    const fn object_type(&self) -> ObjectType {
        match self.0 {
            Draft::User(_) => ObjectType::User,
            Draft::Group(_) => ObjectType::Group,
            Draft::Application(_) => ObjectType::Application,
            Draft::ServicePrincipal(_) => ObjectType::ServicePrincipal,
        }
    }

    /// The client secrets that the draft creates.
    fn new_secrets(&self) -> Secrets {
        match &self.0 {
            Draft::Application(spec) => spec.new_secrets(),
            Draft::User(_) | Draft::Group(_) | Draft::ServicePrincipal(_) => Secrets::Hidden,
        }
    }
}

impl Tenant {
    /// The type of the object `id`, unless it is deleted or of another type.
    pub(crate) fn object_type(&self, id: ObjectId) -> Option<ObjectType> {
        if self.users.contains_key(&id) {
            Some(ObjectType::User)
        } else if self.groups.contains_key(&id) {
            Some(ObjectType::Group)
        } else if self.principal_by_id(id).is_ok() {
            Some(ObjectType::ServicePrincipal)
        } else if self.application_by_id(id).is_ok() {
            Some(ObjectType::Application)
        } else {
            None
        }
    }

    /// Creates an object, and returns its ID and the object with its new client
    /// secrets.
    pub(crate) fn create_object(
        &mut self,
        draft: ObjectDraft,
        now: UnixTime,
    ) -> Result<(ObjectId, ControlBody), ControlError> {
        let secrets = draft.new_secrets();
        let id = match draft.0 {
            Draft::User(spec) => self.create_user(*spec, now),
            Draft::Group(spec) => self.create_group(*spec, now),
            Draft::Application(spec) => self.create_application(*spec, now),
            Draft::ServicePrincipal(spec) => self.create_service_principal(*spec, now),
        }?;
        Ok((id, self.object(id, &secrets)?))
    }

    /// Changes an object, and returns it with its new client secrets.
    pub(crate) fn update_object(
        &mut self,
        id: ObjectId,
        draft: ObjectDraft,
        now: UnixTime,
    ) -> Result<ControlBody, ControlError> {
        let secrets = draft.new_secrets();
        match draft.0 {
            Draft::User(spec) => self.update_user(id, *spec, now),
            Draft::Group(spec) => self.update_group(id, *spec, now),
            Draft::Application(spec) => self.update_application(id, *spec, now),
            Draft::ServicePrincipal(spec) => self.update_service_principal(id, *spec, now),
        }?;
        self.object(id, &secrets)
    }

    /// The object `id` as the control API shows it.
    pub(crate) fn object(
        &self,
        id: ObjectId,
        secrets: &Secrets,
    ) -> Result<ControlBody, ControlError> {
        let kind = self
            .object_type(id)
            .ok_or_else(|| ControlError::not_found("object"))?;
        Ok(match kind {
            ObjectType::User => ControlBody::new(&self.user(id)?.view()),
            ObjectType::Group => ControlBody::new(&self.group_view(self.group(id)?)),
            ObjectType::Application => {
                let application = self.application_by_id(id)?;
                ControlBody::new(&self.application_view(application, secrets))
            }
            ObjectType::ServicePrincipal => {
                ControlBody::new(&self.principal_view(self.principal_by_id(id)?))
            }
        })
    }
}

/// The directory of one tenant at one moment, for a caller that decides and
/// writes without letting go of it.
///
/// [`Emulator::with_directory`](crate::Emulator::with_directory) lends it. Every
/// object is named by its `id`, also an application. A deleted object counts as
/// unknown, except where a method says otherwise. A method that returns an error
/// has changed nothing, but nothing rolls back what an earlier one did.
///
/// # Examples
///
/// ```
/// use fakedoor_core::{BaseUrl, Emulator, Entropy, Limits, ObjectDraft, ObjectType, UnixTime};
///
/// let entropy = Entropy::from([7; 32]);
/// let emulator = Emulator::new(BaseUrl::localhost(8443), Limits::default(), &entropy);
/// let id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
/// let tenant = format!(r#"{{"id": "{id}"}}"#);
/// emulator.create_tenant(tenant.as_bytes(), &entropy, UnixTime::EPOCH)?;
/// let draft = ObjectDraft::parse(ObjectType::Group, br#"{"displayName": "Buyers"}"#)?;
/// let restored = emulator.with_directory(id, UnixTime::EPOCH, |directory| {
///     let (group, _) = directory.create(draft)?;
///     directory.delete(group)?;
///     directory.restore(group, None)?;
///     Ok(directory.object_type(group))
/// })?;
/// assert_eq!(restored, Some(ObjectType::Group));
/// # Ok::<(), fakedoor_core::ControlError>(())
/// ```
pub struct TenantDirectory<'a> {
    tenant: &'a mut Tenant,
    now: UnixTime,
}

impl fmt::Debug for TenantDirectory<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TenantDirectory")
            .field("now", &self.now)
            .finish_non_exhaustive()
    }
}

impl<'a> TenantDirectory<'a> {
    pub(crate) const fn new(tenant: &'a mut Tenant, now: UnixTime) -> Self {
        Self { tenant, now }
    }

    /// The type of an object, or `None` for an unknown one.
    #[must_use]
    pub fn object_type(&self, id: Guid) -> Option<ObjectType> {
        self.tenant.object_type(ObjectId(id))
    }

    /// The type of a deleted object that can be restored.
    #[must_use]
    pub fn deleted_type(&self, id: Guid) -> Option<ObjectType> {
        self.tenant.deleted_type(ObjectId(id))
    }

    /// Returns an object as the control API shows it, without client secrets.
    ///
    /// # Errors
    ///
    /// Returns an error if the object does not exist.
    pub fn object(&self, id: Guid) -> Result<ControlBody, ControlError> {
        self.tenant.object(ObjectId(id), &Secrets::Hidden)
    }

    /// Lists the deleted objects of one type as the control API shows them.
    #[must_use]
    pub fn deleted_objects(&self, kind: ObjectType) -> ControlBody {
        self.tenant.deleted_items(Some(kind))
    }

    /// Creates an object. It returns the `id`, and the object as the control API
    /// shows it with the client secrets that it created. No later call shows
    /// them.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid object, for one that contradicts
    /// another, and for a reached limit.
    pub fn create(&mut self, draft: ObjectDraft) -> Result<(Guid, ControlBody), ControlError> {
        let (id, body) = self.tenant.create_object(draft, self.now)?;
        Ok((id.0, body))
    }

    /// Changes the properties of an object that the draft names, among them the
    /// owners and the manager. It returns the object as [`Self::create`] does.
    ///
    /// # Errors
    ///
    /// Returns an error if no object of the type of the draft has the `id`, and
    /// for a change that is invalid.
    pub fn update(&mut self, id: Guid, draft: ObjectDraft) -> Result<ControlBody, ControlError> {
        self.tenant.update_object(ObjectId(id), draft, self.now)
    }

    /// Deletes an object softly. Its memberships, owners, assignments, and grants
    /// are hidden and come back with a restore. [`Self::object`] still shows the
    /// ID of a deleted manager and of a deleted user in `autoApproveUser`. The
    /// service principal of an application is deleted with it.
    ///
    /// # Errors
    ///
    /// Returns an error if the object does not exist.
    pub fn delete(&mut self, id: Guid) -> Result<(), ControlError> {
        self.tenant.delete_softly(ObjectId(id), self.now)
    }

    /// Restores a deleted object. `principal_name` replaces the user principal
    /// name of a user. The service principal of an application is restored on
    /// its own, after the application.
    ///
    /// # Errors
    ///
    /// Returns an error if no deleted object has the `id`, if another object has
    /// taken the user principal name or the place of the service principal
    /// meanwhile, if the application of a service principal is deleted, and for a
    /// name that is invalid or meant for no user.
    pub fn restore(
        &mut self,
        id: Guid,
        principal_name: Option<String>,
    ) -> Result<(), ControlError> {
        self.tenant.restore(ObjectId(id), principal_name, self.now)
    }

    /// Deletes a deleted object permanently, with everything that refers to it.
    ///
    /// # Errors
    ///
    /// Returns an error if no deleted object has the `id`.
    pub fn purge(&mut self, id: Guid) -> Result<(), ControlError> {
        self.tenant.purge_deleted(ObjectId(id), self.now)
    }

    /// Adds a user or a group to a group.
    ///
    /// # Errors
    ///
    /// Returns an error if the group or the member does not exist, if the group
    /// has the member or is the member, and for a reached limit.
    pub fn add_member(&mut self, group: Guid, member: Guid) -> Result<(), ControlError> {
        let spec = MemberSpec { id: member };
        self.tenant
            .add_member(ObjectId(group), &spec, self.now)
            .map(drop)
    }

    /// Adds several users and groups to a group, or none of them.
    ///
    /// # Errors
    ///
    /// Returns an error as [`Self::add_member`] does, with the place of the
    /// member at fault, and for a member that occurs twice.
    pub fn add_members(&mut self, group: Guid, members: &[Guid]) -> Result<(), ControlError> {
        self.tenant.add_members(ObjectId(group), members, self.now)
    }

    /// Removes a member from a group.
    ///
    /// # Errors
    ///
    /// Returns an error if the group does not exist or does not have the member.
    pub fn remove_member(&mut self, group: Guid, member: Guid) -> Result<(), ControlError> {
        self.tenant
            .delete_member(ObjectId(group), ObjectId(member), self.now)
    }

    /// Makes a user or a service principal an owner of a group, an application,
    /// or a service principal.
    ///
    /// # Errors
    ///
    /// Returns an error if either object does not exist or has another type, if
    /// the object has the owner, and for a reached limit.
    pub fn add_owner(&mut self, object: Guid, owner: Guid) -> Result<(), ControlError> {
        self.tenant
            .add_owner(ObjectId(object), ObjectId(owner), self.now)
    }

    /// Removes an owner of a group, an application, or a service principal.
    ///
    /// # Errors
    ///
    /// Returns an error if the object does not exist or does not have the owner.
    pub fn remove_owner(&mut self, object: Guid, owner: Guid) -> Result<(), ControlError> {
        self.tenant
            .remove_owner(ObjectId(object), ObjectId(owner), self.now)
    }

    /// The directory roles of a user, and none for any other ID.
    #[must_use]
    pub fn roles(&self, user: Guid) -> Vec<DirectoryRole> {
        let user = ObjectId(user);
        if self.tenant.object_type(user) == Some(ObjectType::User) {
            self.tenant.roles_of(user).collect()
        } else {
            Vec::new()
        }
    }

    /// The identifier of the change log. A tenant that is deleted and created
    /// again gets a new one, also with the same ID and the same seed. A number of
    /// a change means nothing in another log.
    #[must_use]
    pub const fn change_log_id(&self) -> Guid {
        self.tenant.history.id()
    }

    /// The number of the last change, from which [`Self::changes_since`] can go
    /// on later.
    #[must_use]
    pub fn last_change(&self) -> u64 {
        self.tenant.history.sequence()
    }

    /// The changes after the number `sequence`, oldest first, or `None` if the
    /// log no longer holds all of them, or if there was no such number yet.
    #[must_use]
    pub fn changes_since(&self, sequence: u64) -> Option<Vec<&Change>> {
        Some(self.tenant.history.since(sequence)?.collect())
    }
}
