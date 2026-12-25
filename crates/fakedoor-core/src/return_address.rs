//! The response of the authorize endpoint to a client, which the browser
//! carries to a redirect URI.

use crate::form::encode;
use crate::page::FormPost;
use crate::redirect_uri::with_path;
use crate::reply::Body;

/// How the parameters of a response travel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ResponseMode {
    #[default]
    Query,
    Fragment,
    FormPost,
}

impl ResponseMode {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "query" => Self::Query,
            "fragment" => Self::Fragment,
            "form_post" => Self::FormPost,
            _ => return None,
        })
    }
}

/// A redirect URI that the client has registered, and what the response to it
/// repeats.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReturnAddress {
    pub(crate) uri: String,
    pub(crate) mode: ResponseMode,
    pub(crate) state: Option<String>,
}

/// Encodes `parameters` as a query string.
fn encoded(parameters: &[(&str, &str)]) -> String {
    let pairs: Vec<_> = parameters
        .iter()
        .map(|(name, value)| format!("{name}={}", encode(value)))
        .collect();
    pairs.join("&")
}

/// Adds `parameters` to the query of a registered redirect URI.
pub(crate) fn with_query(uri: &str, parameters: &[(&str, &str)]) -> String {
    let address = with_path(uri);
    let separator = if address.contains('?') { '&' } else { '?' };
    format!("{address}{separator}{}", encoded(parameters))
}

impl ReturnAddress {
    pub(crate) const fn status(&self) -> u16 {
        match self.mode {
            ResponseMode::Query | ResponseMode::Fragment => 302,
            ResponseMode::FormPost => 200,
        }
    }

    /// Sends `first`, then `state`, then `last` to the client.
    pub(crate) fn respond(&self, first: &[(&str, &str)], last: &[(&str, &str)]) -> Body {
        let state = self.state.as_deref().map(|state| ("state", state));
        let parameters: Vec<_> = first
            .iter()
            .copied()
            .chain(state)
            .chain(last.iter().copied())
            .collect();
        match self.mode {
            ResponseMode::Query => {
                Body::Redirect(format!("{}#", with_query(&self.uri, &parameters)))
            }
            ResponseMode::Fragment => {
                Body::Redirect(format!("{}#{}", with_path(&self.uri), encoded(&parameters)))
            }
            ResponseMode::FormPost => Body::FormPost(FormPost {
                address: self.uri.clone(),
                fields: parameters
                    .iter()
                    .map(|&(name, value)| (name.to_owned(), value.to_owned()))
                    .collect(),
            }),
        }
    }
}
