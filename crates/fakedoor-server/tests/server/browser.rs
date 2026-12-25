//! A browser without scripts, which keeps cookies and submits forms.

use hyper::{Method, StatusCode};
use percent_encoding::percent_decode_str;

use crate::support::{Answer, CLIENT, Client, FORM, REDIRECT, TENANT, TestServer, encode_form};

/// Parameters that replace those of a usual request.
pub(crate) type Changes<'a> = &'a [(&'a str, &'a str)];

/// The parameters of a usual authorize request, changed by `changes`. An empty
/// value removes the parameter.
pub(crate) fn request<'a>(changes: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut parameters = vec![
        ("client_id", CLIENT),
        ("redirect_uri", REDIRECT),
        ("response_type", "code"),
        ("scope", "openid profile api://orders/read"),
        ("state", "a state"),
    ];
    for &(name, value) in changes {
        parameters.retain(|(known, _)| *known != name);
        if !value.is_empty() {
            parameters.push((name, value));
        }
    }
    parameters
}

/// The headers of a form that a page of the emulator sends.
pub(crate) const FORM_HEADERS: [(&str, &str); 2] =
    [("content-type", FORM), ("sec-fetch-site", "same-origin")];

#[derive(Clone)]
pub(crate) struct Browser {
    client: Client,
    pub(crate) cookie: Option<String>,
}

impl Browser {
    pub(crate) fn new(server: &TestServer) -> Self {
        Self {
            client: server.client.clone(),
            cookie: None,
        }
    }

    pub(crate) async fn send(
        &mut self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Answer {
        let mut headers = headers.to_vec();
        let cookie = self.cookie.clone();
        if let Some(cookie) = &cookie {
            headers.push(("cookie", cookie));
        }
        let answer = self.client.send(method, path, &headers, body).await;
        if let Some(pair) = new_cookie(&answer) {
            self.cookie = Some(format!("other=1; {pair}"));
        }
        answer
    }

    /// Opens the authorize endpoint with [`request`].
    pub(crate) async fn open(&mut self, changes: &[(&str, &str)]) -> Answer {
        let query = encode_form(&request(changes));
        let path = format!("/{TENANT}/oauth2/v2.0/authorize?{query}");
        self.send(Method::GET, &path, &[], "").await
    }

    /// Submits the form of `page` with a button, after choosing the account
    /// whose label holds `account`.
    pub(crate) async fn submit(
        &mut self,
        page: &Answer,
        account: Option<&str>,
        button: &str,
    ) -> Answer {
        let (path, body) = filled(page, account, button);
        self.send(Method::POST, &path, &FORM_HEADERS, &body).await
    }

    /// Signs in as `account` and accepts every permission.
    pub(crate) async fn sign_in(&mut self, changes: &[(&str, &str)], account: &str) -> Answer {
        let page = self.open(changes).await;
        let next = self.submit(&page, Some(account), "sign-in").await;
        if next.text.contains("id=\"accept\"") {
            self.submit(&next, None, "accept").await
        } else {
            next
        }
    }
}

/// The name and the value of the cookie that `answer` sets, as a browser sends
/// them back.
pub(crate) fn new_cookie(answer: &Answer) -> Option<&str> {
    let set = answer.header("set-cookie")?;
    let (pair, _) = set.split_once(';').expect("the cookie has attributes");
    Some(pair)
}

/// The action and the body of the form on `page`.
pub(crate) fn filled(page: &Answer, account: Option<&str>, button: &str) -> (String, String) {
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    let button = format!("name=\"action\" value=\"{button}\"");
    assert!(page.text.contains(&button), "{}", page.text);
    let action = between(&page.text, "action=\"", "\"").expect("the page has a form");
    let mut fields = hidden_fields(&page.text);
    if let Some(account) = account {
        let line = page
            .text
            .lines()
            .find(|line| line.contains("type=\"radio\"") && line.contains(account))
            .expect("the page lists the account");
        let value = between(line, "value=\"", "\"").expect("the choice has a value");
        fields.push(("user".to_owned(), value));
    }
    let value = between(&button, "value=\"", "\"").expect("the button has a value");
    fields.push(("action".to_owned(), value));
    let fields: Vec<_> = fields
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    (action, encode_form(&fields))
}

fn between(text: &str, start: &str, end: &str) -> Option<String> {
    let (_, rest) = text.split_once(start)?;
    let (value, _) = rest.split_once(end)?;
    Some(unescaped(value))
}

fn unescaped(html: &str) -> String {
    html.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

fn hidden_fields(html: &str) -> Vec<(String, String)> {
    html.lines()
        .filter(|line| line.contains("type=\"hidden\""))
        .map(|line| {
            let name = between(line, "name=\"", "\"").expect("the field has a name");
            let value = between(line, "value=\"", "\"").expect("the field has a value");
            (name, value)
        })
        .collect()
}

/// The parameters of a response to the client, in their order, from the
/// address or the form.
pub(crate) fn response(answer: &Answer) -> Vec<(String, String)> {
    let Some(location) = answer.header("location") else {
        assert!(
            answer.text.contains("name=\"hiddenform\""),
            "{}",
            answer.text
        );
        return hidden_fields(&answer.text);
    };
    assert_eq!(answer.status, StatusCode::FOUND);
    let (address, fragment) = location.split_once('#').expect("there is a fragment");
    let encoded = if fragment.is_empty() {
        address.split_once('?').expect("there is a query").1
    } else {
        fragment
    };
    let decode = |text: &str| {
        percent_decode_str(text)
            .decode_utf8()
            .expect("the text is UTF-8")
            .into_owned()
    };
    encoded
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(name, value)| (decode(name), decode(value)))
        .collect()
}

/// One parameter of a response to the client.
pub(crate) fn parameter(answer: &Answer, name: &str) -> Option<String> {
    response(answer)
        .into_iter()
        .find(|(known, _)| known == name)
        .map(|(_, value)| value)
}

/// The code in a response to the client.
pub(crate) fn code(answer: &Answer) -> String {
    parameter(answer, "code").unwrap_or_else(|| panic!("no code: {:?}", response(answer)))
}
