//! The start page, the pages of the sign-in, which work without a script, the
//! page that ends a logout, and the error page.

use fakedoor_core::{
    Account, Action, ConsentPage, ErrorPage, FormPost, Guid, LoginPage, Permission, SignedOutPage,
    StartPage,
};

fn escape_html(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// The document around `main`, which is HTML.
fn document(title: &str, main: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>fakedoor: {title}</title>\n</head>\n<body>\n<main>\n<h1>{title}</h1>\n{main}</main>\n</body>\n</html>\n"
    )
}

/// A page with a form that sends its answer to the login endpoint. `content`
/// is HTML, and `hidden` holds the names and values of hidden fields.
fn form_page(title: &str, tenant: Guid, hidden: &[(&str, &str)], content: &str) -> String {
    let mut fields = String::new();
    push_hidden_fields(&mut fields, hidden.iter().copied());
    let form =
        format!("<form method=\"post\" action=\"/{tenant}/login\">\n{fields}{content}</form>\n");
    document(title, &form)
}

fn push_hidden_fields<'a>(html: &mut String, fields: impl Iterator<Item = (&'a str, &'a str)>) {
    for (name, value) in fields {
        html.push_str("<input type=\"hidden\" name=\"");
        html.push_str(&escape_html(name));
        html.push_str("\" value=\"");
        html.push_str(&escape_html(value));
        html.push_str("\">\n");
    }
}

fn button(action: Action, label: &str) -> String {
    let value = action.as_str();
    let options = if action == Action::Cancel {
        " formnovalidate"
    } else {
        ""
    };
    format!(
        "<button type=\"submit\" id=\"{value}\" name=\"action\" value=\"{value}\"{options}>{label}</button>\n"
    )
}

/// The name of an account as a person reads it.
fn label(account: &Account) -> String {
    let principal_name = escape_html(&account.principal_name);
    match &account.display_name {
        Some(name) => format!("{} ({principal_name})", escape_html(name)),
        None => principal_name,
    }
}

pub(crate) fn login(page: &LoginPage) -> String {
    let mut content = Vec::new();
    if let Some(name) = &page.client_name {
        content.push(format!("<p>To continue to {}</p>\n", escape_html(name)));
    }
    if page.has_no_choice {
        content.push("<p>Choose an account to sign in.</p>\n".to_owned());
    }
    if page.accounts.is_empty() {
        content.push("<p>The tenant has no enabled user.</p>\n".to_owned());
    } else {
        content.push("<fieldset>\n<legend>Choose an account</legend>\n".to_owned());
        for account in &page.accounts {
            let is_hinted = page.hinted == Some(account.id);
            let checked = if is_hinted { " checked" } else { "" };
            let id = account.id;
            content.push(format!(
                    "<p><input type=\"radio\" id=\"user-{id}\" name=\"user\" value=\"{id}\" required{checked}> <label for=\"user-{id}\">{}</label></p>\n",
                    label(account)
                ));
        }
        content.push("</fieldset>\n".to_owned());
        if page.is_cut {
            content.push("<p>The tenant has more accounts than this page shows. The parameter <code>login_hint</code> of the request selects any of them.</p>\n".to_owned());
        }
        content.push(button(Action::SignIn, "Sign in"));
    }
    content.push(button(Action::Cancel, "Cancel"));
    form_page(
        "Sign in",
        page.tenant,
        &[("request", &page.request)],
        &content.concat(),
    )
}

pub(crate) fn consent(page: &ConsentPage) -> String {
    let mut content = vec![format!(
        "<p>Signed in as {}</p>\n<p>{} asks for these permissions:</p>\n<ul id=\"permissions\">\n",
        label(&page.account),
        escape_html(&page.client_name),
    )];
    for permission in &page.permissions {
        let Permission {
            resource_name,
            value,
            display_name,
            description,
            ..
        } = permission;
        content.push(format!(
            "<li>{}: <code>{}</code>",
            escape_html(resource_name),
            escape_html(value)
        ));
        for text in [display_name, description].into_iter().flatten() {
            content.push(format!(". {}", escape_html(text)));
        }
        content.push("</li>\n".to_owned());
    }
    content.push("</ul>\n".to_owned());
    content.push(button(Action::Accept, "Accept"));
    content.push(button(Action::Decline, "Decline"));
    form_page(
        "Permissions requested",
        page.tenant,
        &[
            ("request", &page.request),
            ("session", &page.session.to_string()),
        ],
        &content.concat(),
    )
}

/// A page that sends the fields to their address by itself, or after a click where
/// scripts are off.
pub(crate) fn form_post(page: &FormPost) -> String {
    let mut html = format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>fakedoor: continue</title>\n</head>\n<body>\n<form method=\"POST\" name=\"hiddenform\" action=\"{}\">\n",
        escape_html(&page.address)
    );
    let fields = page.fields.iter();
    push_hidden_fields(
        &mut html,
        fields.map(|(name, value)| (name.as_str(), value.as_str())),
    );
    html.push_str("<noscript>\n<p>Scripts are off, so continue with the button.</p>\n<button type=\"submit\">Continue</button>\n</noscript>\n</form>\n<script>document.forms[0].submit();</script>\n</body>\n</html>\n");
    html
}

/// The page at the base URL. Its links are relative, so they also work for a
/// person who reaches the emulator under another name.
pub(crate) fn start(page: &StartPage) -> String {
    let base_url = escape_html(&page.base_url);
    let version = env!("CARGO_PKG_VERSION");
    let warning = "<p><strong>This is not Microsoft Entra ID.</strong> It is fakedoor, an unofficial emulator of Microsoft Entra ID for tests. The project is not affiliated with Microsoft.</p>\n<p><strong>Never use it to protect anything real.</strong> Its signing keys are public, so anyone can make a token that looks valid.</p>\n";
    let facts = format!(
        "<dl>\n<dt>Version</dt>\n<dd>{version}</dd>\n<dt>Base URL</dt>\n<dd><code>{base_url}</code></dd>\n<dt>Discovery document of a tenant</dt>\n<dd><code>{base_url}/{{tenant}}/v2.0/.well-known/openid-configuration</code>, where <code>{{tenant}}</code> is the ID or a domain of the tenant</dd>\n</dl>\n"
    );
    let links = "<ul>\n<li><a href=\"/_fakedoor/v1/health\">Health</a></li>\n<li><a href=\"/_fakedoor/v1/tenants\">Tenants</a></li>\n</ul>\n";
    let pitch = "<blockquote><p>&quot;Hey, are you tired of real doors, cluttering up your house, where you open &#39;em, and they actually go somewhere?&quot;</p></blockquote>\n";
    document(
        "Emulator for tests",
        &[warning, &facts, links, pitch].concat(),
    )
}

pub(crate) fn signed_out(page: &SignedOutPage) -> String {
    let (title, text) = if page.keeps_session {
        (
            "Still signed in",
            "The session stays, because the parameter <code>logout_hint</code> is not the claim <code>login_hint</code> of the user who is signed in.",
        )
    } else {
        ("Signed out", "You can close this page.")
    };
    document(title, &format!("<p>{text}</p>\n"))
}

pub(crate) fn error(page: &ErrorPage) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head><title>fakedoor: request error</title></head>\n<body>\n<p>{}</p>\n<p>Trace ID: {}</p>\n<p>Correlation ID: {}</p>\n<p>Timestamp: {}</p>\n</body>\n</html>\n",
        escape_html(&page.text),
        page.trace_id,
        page.correlation_id,
        page.timestamp,
    )
}

#[cfg(test)]
mod tests {
    use super::{escape_html, push_hidden_fields};

    #[test]
    fn hidden_field_escapes_its_name_and_its_value() {
        let hostile = "\"><script>alert('x')</script>&";
        let escaped = "&quot;&gt;&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;&amp;";
        assert_eq!(escape_html(hostile), escaped);
        let mut html = String::new();
        push_hidden_fields(&mut html, [(hostile, hostile)].into_iter());
        assert_eq!(html.matches(escaped).count(), 2, "{html}");
        assert!(!html.contains("<script>"), "{html}");
    }
}
