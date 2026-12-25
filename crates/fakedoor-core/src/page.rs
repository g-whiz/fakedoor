//! What the start page, the pages of the sign-in, the page that ends a logout,
//! and the error page show, without their markup.
//!
//! Only the login page and the consent page send the fields `request`,
//! `session`, `user`, and `action`, to the login endpoint of their tenant.

use std::fmt;

use crate::id::Guid;
use crate::user::User;

/// What a person answers on a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Action {
    /// Signs in with the chosen account.
    SignIn,
    /// Leaves the login page.
    Cancel,
    /// Allows the client to act for the person.
    Accept,
    /// Allows the client nothing.
    Decline,
}

impl Action {
    /// The value of the field `action`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SignIn => "sign-in",
            Self::Cancel => "cancel",
            Self::Accept => "accept",
            Self::Decline => "decline",
        }
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        [Self::SignIn, Self::Cancel, Self::Accept, Self::Decline]
            .into_iter()
            .find(|action| action.as_str() == text)
    }
}

/// The login page, on which a person picks an account.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LoginPage {
    /// The tenant whose login endpoint takes the form.
    pub tenant: Guid,
    /// The name of the client, if it is registered.
    pub client_name: Option<String>,
    /// The field `request`, which holds the parameters of the authorize
    /// request.
    pub request: String,
    /// The accounts to choose from.
    pub accounts: Vec<Account>,
    /// Whether the tenant has more accounts than `accounts`.
    pub is_cut: bool,
    /// The account that is selected already.
    pub hinted: Option<Guid>,
    /// Whether the person sent the page without the choice of an account that
    /// exists.
    pub has_no_choice: bool,
}

/// The page on which a person allows a client to act for them.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConsentPage {
    /// The tenant whose login endpoint takes the form.
    pub tenant: Guid,
    /// The name of the client.
    pub client_name: String,
    /// The field `request`, which holds the parameters of the authorize
    /// request.
    pub request: String,
    /// The field `session`, so that another person cannot answer.
    pub session: Guid,
    /// The person who signed in.
    pub account: Account,
    /// The permissions that the client asks for.
    pub permissions: Vec<Permission>,
}

/// A user on a page.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Account {
    /// The object ID, which is the field `user`.
    pub id: Guid,
    /// The user principal name.
    pub principal_name: String,
    /// The display name, if the user has one.
    pub display_name: Option<String>,
}

impl Account {
    pub(crate) fn of(user: &User) -> Self {
        Self {
            id: user.id.0,
            principal_name: user.principal_name.clone(),
            display_name: user.profile.display_name.clone(),
        }
    }
}

/// One permission on the consent page.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Permission {
    /// The name of the API.
    pub resource_name: String,
    /// The value of the scope.
    pub value: String,
    /// The name of the scope for people, if it has one.
    pub display_name: Option<String>,
    /// The description of the scope, if it has one.
    pub description: Option<String>,
}

/// Fields that a page has to send to a redirect URI by itself.
#[derive(PartialEq, Eq)]
#[non_exhaustive]
pub struct FormPost {
    /// The redirect URI.
    pub address: String,
    /// The names and values, in their order. One of them can be a code.
    pub fields: Vec<(String, String)>,
}

/// Leaves out the fields, because a code is a secret.
impl fmt::Debug for FormPost {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FormPost(..)")
    }
}

/// The page at the base URL, which tells a person what answers there.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StartPage {
    /// The public address of the emulator.
    pub base_url: String,
}

/// The page that ends a logout.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignedOutPage {
    /// Whether the browser still has a session, because `logout_hint` is not
    /// the claim `login_hint` of its user.
    pub keeps_session: bool,
}

/// A page that tells a person what failed.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ErrorPage {
    /// The message, with its AADSTS code if there is one.
    pub text: String,
    /// The value of the line `Trace ID`.
    pub trace_id: Guid,
    /// The value of the line `Correlation ID`.
    pub correlation_id: Guid,
    /// The value of the line `Timestamp`.
    pub timestamp: String,
}
