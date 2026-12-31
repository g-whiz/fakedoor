//! The permissions in the form in which the core grants them.

use fakedoor_core::{
    ApplicationGraphPermission, ConsentBy, DelegatedGraphPermission, GraphPermissions,
};

use crate::tables::{ApplicationPermission, Consent, DelegatedPermission, Tables};

impl Tables {
    /// Returns every permission that a tenant can grant for Microsoft Graph, and
    /// the names of the delegated ones that it cannot.
    ///
    /// # Examples
    ///
    /// ```
    /// use fakedoor_core::{BaseUrl, Emulator, Entropy, Limits};
    /// use fakedoor_graph::Tables;
    ///
    /// let entropy = Entropy::from([7; 32]);
    /// let emulator = Emulator::new(BaseUrl::localhost(8443), Limits::default(), &entropy)
    ///     .with_graph_permissions(Tables::embedded().permissions());
    /// ```
    #[must_use]
    pub fn permissions(&self) -> GraphPermissions {
        GraphPermissions::new(
            self.delegated_permissions().map(delegated),
            self.application_permissions().filter_map(application),
        )
    }
}

fn delegated(permission: &DelegatedPermission) -> DelegatedGraphPermission {
    let consent_by = match permission.consent() {
        Consent::Admin => ConsentBy::Admin,
        Consent::User => ConsentBy::User,
    };
    DelegatedGraphPermission::new(permission.name(), permission.id().ok(), consent_by)
        .with_admin_texts([
            permission.admin_consent_display_name(),
            permission.admin_consent_description(),
        ])
        .with_user_texts([
            permission.user_consent_display_name(),
            permission.user_consent_description(),
        ])
}

/// Leaves out a permission without a GUID, by which alone an assignment can
/// name it.
fn application(permission: &ApplicationPermission) -> Option<ApplicationGraphPermission> {
    let id = permission.id().ok()?;
    let texts =
        [permission.display_name(), permission.description()].map(Option::unwrap_or_default);
    Some(ApplicationGraphPermission::new(permission.name(), id).with_texts(texts[0], texts[1]))
}
