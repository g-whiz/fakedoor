//! The operations that read the directory.

use std::sync::Arc;

use fakedoor_core::{
    GraphCaller, GraphDirectory, GraphExchange, GraphMethod, GraphTokenError, Group, Guid, User,
};

use crate::access::{Grants, Visibility};
use crate::error::GraphError;
use crate::json::{Fields, Json};
use crate::kind::{Entity, GROUP, Kind, ORGANIZATION, USER, View};
use crate::options::{CountQuery, ListQuery, ObjectQuery};
use crate::page::PageKey;
use crate::path::{Key, Route};
use crate::raw_query::{ConsistencyLevel, Note, RawQuery};
use crate::tables::{Operation, Tables};
use crate::target::{Source, Target};

/// An operation that reads the directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Read {
    Organization,
    Own(Own),
    Users,
    User,
    Groups,
    Group,
}

/// What an operation below `/me` reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Own {
    Profile,
    Memberships,
}

/// The body of a success.
#[derive(Debug, PartialEq)]
pub(crate) enum Success {
    Json(Json),
    /// The number of objects, which is no JSON document.
    Count(usize),
}

/// What an operation needs of its request.
pub(crate) struct Context<'a> {
    pub(crate) exchange: &'a GraphExchange,
    pub(crate) caller: &'a GraphCaller,
    pub(crate) route: &'a Route,
    pub(crate) query: &'a RawQuery,
    pub(crate) consistency: ConsistencyLevel,
    /// Whether the request asks for the older form of `$search`.
    pub(crate) has_legacy_search: bool,
    /// The address of the version, such as `https://localhost:8443/v1.0`.
    pub(crate) root: &'a str,
    /// The address of the request without its query.
    pub(crate) address: &'a str,
    pub(crate) notes: &'a mut Vec<Note>,
}

/// The objects of a list, apart from its query.
struct Listed<'a> {
    view: View,
    source: Source,
    /// The path that names the list for every caller.
    list: &'a str,
    /// The collection in the context of the response.
    set: &'static str,
}

impl Read {
    /// The operation of a route, if this version of the emulator has it.
    pub(crate) fn of(method: GraphMethod, route: &Route) -> Option<Self> {
        if method != GraphMethod::Get {
            return None;
        }
        let read = match route.template() {
            "/organization" => Self::Organization,
            "/me" => Self::Own(Own::Profile),
            "/me/memberOf" => Self::Own(Own::Memberships),
            "/users" => Self::Users,
            "/users/{id}" => Self::User,
            "/groups" => Self::Groups,
            "/groups/{id}" => Self::Group,
            _ => return None,
        };
        let is_list = match read {
            Self::Own(Own::Memberships) | Self::Users | Self::Groups => true,
            Self::Organization | Self::Own(Own::Profile) | Self::User | Self::Group => false,
        };
        (is_list || !route.is_count).then_some(read)
    }

    /// Checks the permissions for `operation` and runs it.
    pub(crate) fn run(
        self,
        operation: &'static Operation,
        mut context: Context<'_>,
    ) -> Result<Success, GraphError> {
        let caller = context.caller;
        let grants = || granted(operation, caller);
        let every = || {
            grants()?
                .for_every_object()
                .ok_or_else(GraphError::request_denied)
        };
        match self {
            Self::Organization => context.organization(every()?),
            Self::Own(own) => own.run(operation, context),
            Self::Users => context.list(
                Listed {
                    view: View::new(&USER, every()?),
                    source: Source::Collection,
                    list: "/users",
                    set: USER.set,
                },
                all_users,
            ),
            Self::User => context.user(&grants()?),
            Self::Groups => context.list(
                Listed {
                    view: View::new(&GROUP, every()?),
                    source: Source::Collection,
                    list: "/groups",
                    set: GROUP.set,
                },
                all_groups,
            ),
            Self::Group => context.group(every()?),
        }
    }
}

impl Own {
    fn run(
        self,
        operation: &'static Operation,
        context: Context<'_>,
    ) -> Result<Success, GraphError> {
        let user = context.caller.user();
        let user = user.ok_or_else(GraphError::no_signed_in_user)?;
        let visibility = granted(operation, context.caller)?
            .for_own_user()
            .ok_or_else(GraphError::request_denied)?;
        match self {
            Self::Profile => context.me(visibility, user),
            Self::Memberships => context.memberships(visibility, user),
        }
    }
}

/// What the permissions of a caller allow, which is at least something.
fn granted(operation: &'static Operation, caller: &GraphCaller) -> Result<Grants, GraphError> {
    let grants = Grants::of(operation, caller);
    if grants.is_empty() {
        return Err(GraphError::request_denied());
    }
    Ok(grants)
}

fn all_users(directory: &GraphDirectory<'_>) -> Vec<Arc<User>> {
    directory.users()
}

fn all_groups(directory: &GraphDirectory<'_>) -> Vec<Arc<Group>> {
    directory.groups()
}

fn parse_group_key(key: &Key) -> Result<Guid, GraphError> {
    Guid::parse(&key.text).ok_or_else(|| GraphError::invalid_identifier(&key.text))
}

impl Context<'_> {
    fn key(&self) -> Result<&Key, GraphError> {
        let mut keys = self.route.keys.iter();
        keys.next().ok_or_else(|| GraphError::unknown_segment(""))
    }

    fn organization(mut self, visibility: Visibility) -> Result<Success, GraphError> {
        self.list(
            Listed {
                view: View::new(&ORGANIZATION, visibility),
                source: Source::Collection,
                list: "/organization",
                set: ORGANIZATION.set,
            },
            |directory| vec![directory.organization()],
        )
    }

    fn me(&self, visibility: Visibility, user: Guid) -> Result<Success, GraphError> {
        let view = View::new(&USER, visibility);
        let query = ObjectQuery::new(self.query, &view)?;
        let user = self.caller.read(|directory| directory.user(user));
        let gone = || GraphError::invalid_token(GraphTokenError::UnknownUser);
        let user = user.ok_or_else(gone)?;
        Ok(self.object(&view, &query, &user))
    }

    /// Reads the user that the path names. A token that covers only its own
    /// user learns nothing about any other key.
    fn user(&self, grants: &Grants) -> Result<Success, GraphError> {
        let key = self.key()?;
        let found: Option<Arc<User>> = match Guid::parse(&key.text) {
            Some(id) => self.caller.read(|directory| directory.user(id)),
            None if key.text.starts_with('$') && !key.is_quoted => {
                return Err(GraphError::refused(
                    "a user principal name that starts with '$' needs the form /users('{name}').",
                ));
            }
            None => self
                .caller
                .read(|directory| directory.user_named(&key.text)),
        };
        let is_own = found
            .as_ref()
            .is_some_and(|user| Some(user.id()) == self.caller.user());
        let visibility = if is_own {
            grants.for_own_user()
        } else {
            grants.for_every_object()
        };
        let view = View::new(&USER, visibility.ok_or_else(GraphError::request_denied)?);
        let query = ObjectQuery::new(self.query, &view)?;
        let user = found.ok_or_else(|| GraphError::resource_not_found(&key.text))?;
        Ok(self.object(&view, &query, &user))
    }

    fn group(&self, visibility: Visibility) -> Result<Success, GraphError> {
        let view = View::new(&GROUP, visibility);
        let query = ObjectQuery::new(self.query, &view)?;
        let key = self.key()?;
        let id = parse_group_key(key)?;
        let group: Option<Arc<Group>> = self.caller.read(|directory| directory.group(id));
        let group = group.ok_or_else(|| GraphError::resource_not_found(&key.text))?;
        Ok(self.object(&view, &query, &group))
    }

    /// Lists the groups of the signed-in user. A token that can read a group by
    /// its ID sees all of it here, and any other token what the operation shows.
    fn memberships(mut self, visibility: Visibility, user: Guid) -> Result<Success, GraphError> {
        let by_id = Tables::embedded()
            .operation(GraphMethod::Get, "/groups/{id}")
            .and_then(|operation| Grants::of(operation, self.caller).for_every_object());
        self.list(
            Listed {
                view: View::of_related(&GROUP, visibility.or(by_id)),
                source: Source::Memberships,
                list: &format!("/users/{user}/memberOf"),
                set: "directoryObjects",
            },
            |directory| directory.groups_of(user),
        )
    }

    fn list<E: Entity>(
        &mut self,
        listed: Listed<'_>,
        copy: impl FnOnce(&GraphDirectory<'_>) -> Vec<E>,
    ) -> Result<Success, GraphError> {
        let Listed {
            view,
            source,
            list,
            set,
        } = listed;
        if self.has_legacy_search {
            return Err(GraphError::not_emulated_form(
                "'$search' with the header 'Prefer: legacySearch'",
            ));
        }
        let target = Target::new(&view, source);
        if self.route.is_count {
            let query = CountQuery::new(self.query, &target, self.consistency)?;
            self.notes.extend(query.note());
            return Ok(Success::Count(query.count(self.caller.read(copy))));
        }
        let query = ListQuery::new(self.query, &target, self.consistency)?;
        self.notes.extend(query.note());
        let objects = self.caller.read(copy);
        let page = query.page(objects, &PageKey::from(self.exchange.page_key()), list)?;
        let mut fields =
            Fields::default().with("@odata.context", self.context(set, query.select()));
        if let Some(count) = page.count() {
            fields.push("@odata.count", count);
        }
        if let Some(token) = page.next_token() {
            let link = format!("{}?{}", self.address, self.query.next_page(token));
            fields.push("@odata.nextLink", link);
        }
        let objects = page.objects().iter();
        let value: Vec<Json> = objects
            .map(|object| view.render(object, query.select()).into())
            .collect();
        Ok(Success::Json(
            fields.with("value", Json::List(value)).into(),
        ))
    }

    fn object(&self, view: &View, query: &ObjectQuery, object: &impl Entity) -> Success {
        let kind: &Kind = object.kind();
        let context = self.context(kind.set, query.select());
        let mut fields = Fields::default().with("@odata.context", format!("{context}/$entity"));
        fields.append(view.render(object, query.select()));
        Success::Json(fields.into())
    }

    fn context(&self, set: &str, select: Option<&[String]>) -> String {
        let names = select.map_or_default(|names| format!("({})", names.join(",")));
        format!("{}/$metadata#{set}{names}", self.root)
    }
}
