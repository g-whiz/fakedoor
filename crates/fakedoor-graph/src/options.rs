//! The checked options of a query, and their effect on a list.

use std::fmt;

use fakedoor_core::EXTENSION_PREFIX;

use crate::error::GraphError;
use crate::filter::Filter;
use crate::object::Object;
use crate::order::{Order, Position};
use crate::page::{Listing, Page, PageKey};
use crate::property::{Property, Relationship, ResourceType, TypeName};
use crate::raw_query::{ConsistencyLevel, Name, Note, RawQuery, lacks_dollar_sign};
use crate::search::Search;
use crate::target::{QueryMode, Source, Target};

/// The largest number of related objects that `$expand` returns for each
/// object, without a link to more.
pub const MOST_EXPANDED_OBJECTS: usize = 20;

/// Microsoft applies this limit to the whole address, which holds more than the
/// query. A query that exceeds it by itself is always too long.
const LONGEST_ADVANCED_QUERY: usize = 2048;

const DEFAULT_PAGE_SIZE: usize = 100;
const LARGEST_PAGE_SIZE: usize = 999;
const LARGEST_PAGE_SIZE_OF_SERVICE_PRINCIPALS: usize = 100;

const LIST_OPTIONS: [&str; 9] = [
    "$count",
    "$expand",
    "$filter",
    "$format",
    "$orderby",
    "$search",
    "$select",
    "$skiptoken",
    "$top",
];
const OBJECT_OPTIONS: [&str; 3] = ["$expand", "$format", "$select"];
const COUNT_OPTIONS: [&str; 3] = ["$filter", "$format", "$search"];

/// The query of a list, checked against the type of its objects.
///
/// # Examples
///
/// ```
/// use std::borrow::Cow;
///
/// use fakedoor_graph::{
///     Cardinality, ConsistencyLevel, GraphError, ListQuery, Object, PageKey, Property, RawQuery,
///     Relationship, ResourceType, Source, Target, TypeName, Value, ValueType,
/// };
///
/// struct Users;
///
/// impl ResourceType for Users {
///     fn name(&self) -> TypeName {
///         TypeName::User
///     }
///
///     fn property(&self, path: &str) -> Option<Property> {
///         matches!(path, "id" | "displayName").then(|| Property::Held {
///             value_type: ValueType::Text,
///             cardinality: Cardinality::One,
///         })
///     }
///
///     fn relationship(&self, _: &str) -> Option<Relationship> {
///         None
///     }
/// }
///
/// struct User(&'static str);
///
/// impl Object for User {
///     fn id(&self) -> Cow<'_, str> {
///         self.0.into()
///     }
///
///     fn value(&self, _: &str) -> Value<'_> {
///         Value::Text(self.0.into())
///     }
/// }
///
/// let query = RawQuery::parse("$filter=startsWith(displayName,'a')");
/// let target = Target::new(&Users, Source::Collection);
/// let query = ListQuery::new(&query, &target, ConsistencyLevel::Default)?;
/// let page = query.page([User("Adele"), User("Ben")], &PageKey::from([0; 32]), "users")?;
/// assert_eq!(page.objects().len(), 1);
/// # Ok::<(), GraphError>(())
/// ```
pub struct ListQuery {
    select: Option<Vec<String>>,
    expand: Option<String>,
    selection: Selection,
    order: Option<Order>,
    page_size: usize,
    skip_token: Option<String>,
    shows_count: bool,
    resource: TypeName,
    source: Source,
    has_cast: bool,
}

/// The query of a request for one object, checked against its type.
pub struct ObjectQuery {
    select: Option<Vec<String>>,
    expand: Option<String>,
}

/// The query of a path that ends in `/$count`, checked against the type of the
/// objects that it counts.
pub struct CountQuery(Selection);

/// The conditions that an object has to meet, with the text of each.
struct Selection {
    filter: Option<(String, Filter)>,
    search: Option<(String, Search)>,
}

/// The value of each option that a request has.
#[derive(Default)]
struct Values<'a> {
    count: Option<&'a str>,
    expand: Option<&'a str>,
    filter: Option<&'a str>,
    format: Option<&'a str>,
    orderby: Option<&'a str>,
    search: Option<&'a str>,
    select: Option<&'a str>,
    skip_token: Option<&'a str>,
    top: Option<&'a str>,
}

impl ListQuery {
    /// Checks each option of `query` for the objects of `target`.
    ///
    /// # Errors
    ///
    /// Returns the error of Microsoft Graph for a query that it refuses. The
    /// code is [`GraphErrorCode::NotEmulated`](crate::GraphErrorCode::NotEmulated)
    /// for a query that only the emulator refuses because it lacks a feature,
    /// and [`GraphErrorCode::EmulatorLimit`](crate::GraphErrorCode::EmulatorLimit)
    /// for a filter or search that is too long or too deep.
    pub fn new(
        query: &RawQuery,
        target: &Target<'_>,
        consistency: ConsistencyLevel,
    ) -> Result<Self, GraphError> {
        let &Target {
            resource,
            source,
            has_cast,
        } = target;
        let values = Values::of(query, &LIST_OPTIONS, resource.name())?;
        let mode = match (values.count, consistency) {
            (Some("true"), ConsistencyLevel::Eventual) => QueryMode::Advanced,
            (Some("true" | "false") | None, _) => QueryMode::Simple,
            (Some(_), _) => {
                return Err(GraphError::refused(
                    "the value of '$count' has to be true or false.",
                ));
            }
        };
        values.check_combination(target, mode, consistency)?;
        let select = values.select.map(|text| selected_names(text, resource));
        let select = select.transpose()?;
        let expand = values.expand.map(|text| relationship(text, resource, mode));
        let expand = expand.transpose()?;
        let selection = Selection::new(query, &values, target, mode)?;
        let order = values.orderby.map(|text| Order::parse(text, target, mode));
        Ok(Self {
            select,
            expand,
            selection,
            order: order.transpose()?,
            page_size: page_size(values.top, resource.name())?,
            skip_token: values.skip_token.map(str::to_owned),
            shows_count: mode == QueryMode::Advanced && values.skip_token.is_none(),
            resource: resource.name(),
            source,
            has_cast,
        })
    }

    /// The properties that `$select` names, each once, or `None` if the
    /// response has the default ones. One that is
    /// [`Property::Hidden`](crate::Property::Hidden) is among them, and the
    /// response has to show it as null.
    #[must_use]
    pub fn select(&self) -> Option<&[String]> {
        self.select.as_deref()
    }

    /// The relationship whose objects each result contains, up to
    /// [`MOST_EXPANDED_OBJECTS`].
    #[must_use]
    pub fn expand(&self) -> Option<&str> {
        self.expand.as_deref()
    }

    /// The note for the request log about a filter that selects nothing.
    #[must_use]
    pub fn note(&self) -> Option<Note> {
        self.selection.note()
    }

    /// Selects a page of the `objects` that match, in the order of the query,
    /// or in the order of `id` without one. `key` belongs to the tenant, and
    /// `list` is the whole path of the list, because `memberOf` and
    /// `transitiveMemberOf` of one object are different lists.
    ///
    /// # Errors
    ///
    /// Fails if the request has a `$skiptoken` that was not issued with `key`
    /// for the same list, filter, search, and order.
    pub fn page<O: Object>(
        &self,
        objects: impl IntoIterator<Item = O>,
        key: &PageKey,
        list: &str,
    ) -> Result<Page<O>, GraphError> {
        let order = self.order.as_ref();
        let listing = Listing {
            resource: self.resource.as_str(),
            source: self.source.as_str(),
            has_cast: self.has_cast,
            list,
            filter: self
                .selection
                .filter
                .as_ref()
                .map(|(text, _)| text.as_str()),
            search: self
                .selection
                .search
                .as_ref()
                .map(|(text, _)| text.as_str()),
            order,
        };
        let token = self.skip_token.as_deref();
        let start = token.map(|token| key.open(&listing, token)).transpose()?;
        let mut count = 0_usize;
        let mut found = Vec::new();
        for object in objects {
            if !self.selection.matches(&object) {
                continue;
            }
            count = count.saturating_add(1);
            let position = Position::of(&object, order);
            if start
                .as_ref()
                .is_none_or(|start| start.compare(&position, order).is_lt())
            {
                found.push((position, object));
            }
        }
        let compare =
            |(first, _): &(Position, O), (second, _): &(Position, O)| first.compare(second, order);
        let has_more = found.len() > self.page_size;
        if has_more {
            found.select_nth_unstable_by(self.page_size, compare);
            found.truncate(self.page_size);
        }
        found.sort_unstable_by(compare);
        let end = found.last().filter(|_| has_more);
        let next_token = end.map(|(position, _)| key.seal(&listing, position));
        Ok(Page {
            objects: found.into_iter().map(|(_, object)| object).collect(),
            count: self.shows_count.then_some(count),
            next_token,
        })
    }
}

impl ObjectQuery {
    /// Checks each option of `query` for an object of the type `resource`.
    ///
    /// # Errors
    ///
    /// Fails like [`ListQuery::new`].
    pub fn new(query: &RawQuery, resource: &dyn ResourceType) -> Result<Self, GraphError> {
        let values = Values::of(query, &OBJECT_OPTIONS, resource.name())?;
        let select = values.select.map(|text| selected_names(text, resource));
        let expand = |text| relationship(text, resource, QueryMode::Simple);
        Ok(Self {
            select: select.transpose()?,
            expand: values.expand.map(expand).transpose()?,
        })
    }

    /// The same as [`ListQuery::select`].
    #[must_use]
    pub fn select(&self) -> Option<&[String]> {
        self.select.as_deref()
    }

    /// The same as [`ListQuery::expand`].
    #[must_use]
    pub fn expand(&self) -> Option<&str> {
        self.expand.as_deref()
    }
}

impl CountQuery {
    /// Checks each option of `query` for the objects of `target`.
    ///
    /// # Errors
    ///
    /// Fails like [`ListQuery::new`], and without the header
    /// `ConsistencyLevel: eventual`.
    pub fn new(
        query: &RawQuery,
        target: &Target<'_>,
        consistency: ConsistencyLevel,
    ) -> Result<Self, GraphError> {
        let values = Values::of(query, &COUNT_OPTIONS, target.resource.name())?;
        if consistency == ConsistencyLevel::Default {
            return Err(GraphError::raw_count_without_header());
        }
        Selection::new(query, &values, target, QueryMode::Advanced).map(Self)
    }

    /// The same as [`ListQuery::note`].
    #[must_use]
    pub fn note(&self) -> Option<Note> {
        self.0.note()
    }

    /// The number of the `objects` that match.
    pub fn count<O: Object>(&self, objects: impl IntoIterator<Item = O>) -> usize {
        objects
            .into_iter()
            .filter(|object| self.0.matches(object))
            .count()
    }
}

impl Selection {
    fn new(
        query: &RawQuery,
        values: &Values<'_>,
        target: &Target<'_>,
        mode: QueryMode,
    ) -> Result<Self, GraphError> {
        let filter = values.filter.map(|text| {
            let filter = Filter::parse(text, target, mode)?;
            Ok((text.to_owned(), filter))
        });
        let filter = filter.transpose()?;
        if filter.is_some()
            && mode == QueryMode::Advanced
            && query.length() > LONGEST_ADVANCED_QUERY
        {
            return Err(GraphError::query_too_long(LONGEST_ADVANCED_QUERY));
        }
        let search = values.search.map(|text| {
            let search = Search::parse(text, target)?;
            Ok((text.to_owned(), search))
        });
        Ok(Self {
            filter,
            search: search.transpose()?,
        })
    }

    fn note(&self) -> Option<Note> {
        let (_, filter) = self.filter.as_ref()?;
        filter
            .names_a_hidden_property()
            .then_some(Note::FilterOnHiddenProperty)
    }

    fn matches(&self, object: &impl Object) -> bool {
        self.filter
            .as_ref()
            .is_none_or(|(_, filter)| filter.matches(object))
            && self
                .search
                .as_ref()
                .is_none_or(|(_, search)| search.matches(object))
    }
}

impl fmt::Debug for ListQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ListQuery")
            .field("page_size", &self.page_size)
            .field("shows_count", &self.shows_count)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ObjectQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ObjectQuery")
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for CountQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("CountQuery").finish_non_exhaustive()
    }
}

/// Whether every request for `resource` refuses the option `name`, although its
/// kind of request has it for other types.
fn lacks_option(resource: TypeName, name: &str) -> bool {
    match resource {
        TypeName::Organization => !matches!(name, "$format" | "$select"),
        TypeName::Application
        | TypeName::AppRoleAssignment
        | TypeName::DirectoryObject
        | TypeName::Group
        | TypeName::OAuth2PermissionGrant
        | TypeName::ServicePrincipal
        | TypeName::User => false,
    }
}

impl<'a> Values<'a> {
    /// Reads the options, of which the kind of request has those in `accepted`.
    fn of(query: &'a RawQuery, accepted: &[&str], resource: TypeName) -> Result<Self, GraphError> {
        let mut values = Self::default();
        for parameter in query.parameters() {
            let name = match &parameter.name {
                Name::Option(name) => *name,
                Name::Other(name) if name.starts_with('$') => {
                    return Err(GraphError::not_emulated("query option", name));
                }
                Name::Other(name) if lacks_dollar_sign(name) => {
                    return Err(GraphError::not_emulated(
                        "query option without a dollar sign",
                        name,
                    ));
                }
                Name::Other(name) => return Err(GraphError::unknown_parameter(name)),
                Name::Hidden => {
                    return Err(GraphError::refused(
                        "the query has a parameter without a value or with an invalid name.",
                    ));
                }
            };
            if name == "$skip" {
                return Err(GraphError::skip());
            }
            let slot = match name {
                _ if !accepted.contains(&name) || lacks_option(resource, name) => {
                    return Err(GraphError::not_emulated("query option", name));
                }
                "$count" => &mut values.count,
                "$expand" => &mut values.expand,
                "$filter" => &mut values.filter,
                "$format" => &mut values.format,
                "$orderby" => &mut values.orderby,
                "$search" => &mut values.search,
                "$select" => &mut values.select,
                "$skiptoken" => &mut values.skip_token,
                "$top" => &mut values.top,
                _ => return Err(GraphError::not_emulated("query option", name)),
            };
            let value = parameter.value.as_deref().ok_or_else(|| {
                GraphError::refused(format_args!(
                    "the value of '{name}' has an invalid encoding."
                ))
            })?;
            if slot.replace(value).is_some() {
                return Err(GraphError::refused(format_args!(
                    "the query option '{name}' appears twice."
                )));
            }
        }
        if values.format.is_some_and(|format| format != "json") {
            return Err(GraphError::not_emulated_form("a '$format' other than json"));
        }
        Ok(values)
    }

    /// Fails if the options of a list need an advanced query together, or
    /// because of their `target`.
    fn check_combination(
        &self,
        target: &Target<'_>,
        mode: QueryMode,
        consistency: ConsistencyLevel,
    ) -> Result<(), GraphError> {
        if mode == QueryMode::Advanced {
            return Ok(());
        }
        if target.has_cast {
            return Err(GraphError::advanced_query_needed("a type in the path"));
        }
        if self.search.is_some() {
            if consistency == ConsistencyLevel::Default {
                return Err(GraphError::search_without_header());
            }
            if target.needs_advanced_query() {
                return Err(GraphError::advanced_query_needed(
                    "'$search' on a relationship",
                ));
            }
        }
        if self.filter.is_some() && self.orderby.is_some() {
            return Err(GraphError::unsupported_sorting());
        }
        Ok(())
    }
}

fn page_size(top: Option<&str>, resource: TypeName) -> Result<usize, GraphError> {
    let Some(text) = top else {
        return Ok(DEFAULT_PAGE_SIZE);
    };
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(GraphError::page_size_is_no_number(text));
    }
    let largest = match resource {
        TypeName::ServicePrincipal => LARGEST_PAGE_SIZE_OF_SERVICE_PRINCIPALS,
        TypeName::Application
        | TypeName::AppRoleAssignment
        | TypeName::DirectoryObject
        | TypeName::Group
        | TypeName::OAuth2PermissionGrant
        | TypeName::Organization
        | TypeName::User => LARGEST_PAGE_SIZE,
    };
    text.parse()
        .ok()
        .filter(|size| (1..=largest).contains(size))
        .ok_or_else(|| GraphError::page_size_out_of_range(text, largest))
}

fn selected_names(text: &str, resource: &dyn ResourceType) -> Result<Vec<String>, GraphError> {
    let mut names: Vec<String> = Vec::new();
    for name in text.split(',').map(str::trim) {
        if name.is_empty() {
            return Err(GraphError::refused("'$select' has an empty name."));
        }
        if name == "*" || name.contains('/') {
            return Err(GraphError::not_emulated_form(
                "'$select' with an asterisk or a path",
            ));
        }
        match resource.property(name) {
            Some(Property::Held { .. } | Property::Hidden { .. } | Property::Constant) => {}
            Some(Property::NotHeld) => return Err(GraphError::not_emulated("property", name)),
            None if resource.relationship(name).is_some() || name.starts_with(EXTENSION_PREFIX) => {
                return Err(GraphError::not_emulated("property", name));
            }
            None => return Err(GraphError::unknown_property(name, resource.name())),
        }
        if !names.iter().any(|known| known == name) {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

fn relationship(
    text: &str,
    resource: &dyn ResourceType,
    mode: QueryMode,
) -> Result<String, GraphError> {
    if mode == QueryMode::Advanced {
        return Err(GraphError::refused(
            "'$expand' is not supported in an advanced query.",
        ));
    }
    if let Some((_, nested)) = text.split_once('(') {
        return Err(if nested.trim_start().starts_with("$expand") {
            GraphError::refused("'$expand' takes one level.")
        } else {
            GraphError::not_emulated_form("an option inside '$expand'")
        });
    }
    if text.contains(',') {
        return Err(GraphError::refused("'$expand' takes one relationship."));
    }
    let name = text.trim();
    if name.is_empty() {
        return Err(GraphError::refused("'$expand' has an empty name."));
    }
    if name == "*" || name.contains('/') {
        return Err(GraphError::not_emulated_form(
            "'$expand' with an asterisk or a path",
        ));
    }
    match resource.relationship(name) {
        Some(Relationship::Modelled) => Ok(name.to_owned()),
        Some(Relationship::NotModelled) => Err(GraphError::not_emulated("relationship", name)),
        None if resource.property(name).is_some() => {
            Err(GraphError::refused("'$expand' takes a relationship."))
        }
        None => Err(GraphError::unknown_property(name, resource.name())),
    }
}
