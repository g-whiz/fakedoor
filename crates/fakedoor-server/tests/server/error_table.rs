//! What the response to each error holds besides its message. A code in this
//! file does not count as tested.

pub(crate) fn status(error: &str, code: u32) -> u16 {
    match code {
        500_112 | 501_051 => 400,
        _ if error == "invalid_client" => 401,
        _ => 400,
    }
}

pub(crate) fn suberror(code: u32) -> Option<&'static str> {
    match code {
        50057 => Some("bad_token"),
        50076 | 50079 | 50158 => Some("basic_action"),
        53000 => Some("additional_action"),
        53003 => Some("message_only"),
        65001 => Some("consent_required"),
        _ => None,
    }
}

/// The page of Microsoft that the errors with this code name, if any.
pub(crate) fn error_uri(code: u32) -> Option<String> {
    let has_page = matches!(
        code,
        50049 | 65004 | 90002 | 90014 | 700_016 | 900_144 | 7_000_216 | 9_002_313
    );
    has_page.then(|| format!("https://login.microsoftonline.com/error?code={code}"))
}
