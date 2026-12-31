//! The errors of Entra ID that the emulator knows, with the text of each.

/// An error with a JSON response.
///
/// A name in braces in the message stands for a value of the request.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Entry {
    pub(crate) code: u32,
    pub(crate) error: &'static str,
    pub(crate) suberror: Option<&'static str>,
    pub(crate) status: u16,
    /// Whether the response has `error_uri`.
    pub(crate) has_uri: bool,
    pub(crate) message: &'static str,
}

impl Entry {
    const fn new(code: u32, error: &'static str, status: u16, message: &'static str) -> Self {
        Self {
            code,
            error,
            suberror: None,
            status,
            has_uri: false,
            message,
        }
    }

    /// Takes `error` and then `suberror`.
    const fn with_suberror(
        code: u32,
        [error, suberror]: [&'static str; 2],
        status: u16,
        message: &'static str,
    ) -> Self {
        Self {
            suberror: Some(suberror),
            ..Self::new(code, error, status, message)
        }
    }

    const fn with_uri(code: u32, error: &'static str, status: u16, message: &'static str) -> Self {
        Self {
            has_uri: true,
            ..Self::new(code, error, status, message)
        }
    }
}

/// What is known about a code, also if its error never appears as JSON.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Known {
    pub(crate) code: u32,
    pub(crate) error: Option<&'static str>,
    pub(crate) suberror: Option<&'static str>,
    pub(crate) status: Option<u16>,
    pub(crate) has_uri: bool,
    pub(crate) message: &'static str,
}

impl Known {
    /// An error that is recorded without an HTTP status for JSON.
    const fn elsewhere(
        code: u32,
        error: Option<&'static str>,
        has_uri: bool,
        message: &'static str,
    ) -> Self {
        Self {
            code,
            error,
            suberror: None,
            status: None,
            has_uri,
            message,
        }
    }
}

impl From<Entry> for Known {
    fn from(entry: Entry) -> Self {
        Self {
            code: entry.code,
            error: Some(entry.error),
            suberror: entry.suberror,
            status: Some(entry.status),
            has_uri: entry.has_uri,
            message: entry.message,
        }
    }
}

pub(crate) fn find(code: u32) -> Option<Known> {
    JSON_ERRORS
        .into_iter()
        .map(Known::from)
        .chain(ELSEWHERE)
        .find(|known| known.code == code)
}

/// Replaces each name in braces in `template` with its value. A name without a
/// value becomes `unknown`.
///
/// A value is never searched for names, because it can come from the request.
pub(crate) fn fill(template: &str, values: &[(&str, String)]) -> String {
    let mut parts = template.split('{');
    let mut filled = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let (name, rest) = part.split_once('}').unwrap_or((part, ""));
        let value = values.iter().find(|(candidate, _)| *candidate == name);
        filled.push_str(value.map_or("unknown", |(_, value)| value));
        filled.push_str(rest);
    }
    filled
}

pub(crate) const MALFORMED_ASSERTION: Entry = Entry::new(
    50027,
    "invalid_request",
    400,
    "JWT token is invalid or malformed.",
);

pub(crate) const UNKNOWN_INSTANCE: Entry = Entry::with_uri(
    50049,
    "invalid_instance",
    400,
    "Unknown or invalid instance.",
);

pub(crate) const CLIENT_DISABLED: Entry = Entry::new(
    7_000_112,
    "unauthorized_client",
    400,
    "The application is disabled.",
);

pub(crate) const RESOURCE_DISABLED: Entry = Entry::new(
    500_014,
    "invalid_resource",
    400,
    "The service principal for resource '{requested}' is disabled.",
);

pub(crate) const RESOURCE_NOT_FOUND: Entry = Entry::new(
    500_011,
    "invalid_resource",
    400,
    "The resource principal named {requested} was not found in the tenant named {tenant}. This can happen if the application has not been installed by the administrator of the tenant or consented to by any user in the tenant. You might have sent your authentication request to the wrong tenant.",
);

pub(crate) const CLIENT_NOT_ASSIGNED: Entry = Entry::new(
    501_051,
    "invalid_client",
    400,
    "Application '{client}'({client_name}) is not assigned to a role for the application '{resource}'({resource_name}).",
);

pub(crate) const UNSUPPORTED_GRANT_TYPE: Entry = Entry::new(
    70003,
    "unsupported_grant_type",
    400,
    "The app requested an unsupported grant type '{grant_type}'.",
);

pub(crate) const INVALID_SCOPE: Entry = Entry::new(
    70011,
    "invalid_scope",
    400,
    "The provided request must include a 'scope' input parameter. The provided value for the input parameter 'scope' is not valid. The scope {scope} is not valid.",
);

pub(crate) const APPLICATION_NOT_FOUND: Entry = Entry::with_uri(
    700_016,
    "unauthorized_client",
    400,
    "Application with identifier '{client}' was not found in the directory '{tenant}'. This can happen if the application has not been installed by the administrator of the tenant or consented to by any user in the tenant. You may have sent your authentication request to the wrong tenant.",
);

pub(crate) const ASSERTION_OF_OTHER_CLIENT: Entry = Entry::new(
    700_021,
    "invalid_client",
    401,
    "Client assertion application identifier doesn't match 'client_id' parameter. Review the documentation at https://learn.microsoft.com/entra/identity-platform/certificate-credentials .",
);

pub(crate) const WRONG_ASSERTION_AUDIENCE: Entry = Entry::new(
    700_023,
    "invalid_client",
    401,
    "Client assertion audience claim does not match Realm issuer. Review the documentation at https://learn.microsoft.com/entra/identity-platform/certificate-credentials .",
);

pub(crate) const ASSERTION_OUTSIDE_ITS_TIME: Entry = Entry::new(
    700_024,
    "invalid_client",
    401,
    "Client assertion is not within its valid time range. Current time: {now}, assertion valid from {valid_time}, expiry time of assertion {exp_time}. Review the documentation at https://learn.microsoft.com/entra/identity-platform/certificate-credentials .",
);

pub(crate) const NO_CONFIGURED_KEYS: Entry = Entry::new(
    700_026,
    "invalid_client",
    401,
    "Client application has no configured keys.",
);

pub(crate) const INVALID_ASSERTION_SIGNATURE: Entry = Entry::new(
    700_027,
    "invalid_client",
    401,
    "Client assertion failed signature validation.",
);

pub(crate) const TENANT_NOT_FOUND: Entry = Entry::with_uri(
    90002,
    "invalid_tenant",
    400,
    "Tenant '{tenant}' not found. Check to make sure you have the correct tenant ID and are signing into the correct cloud. Check with your subscription administrator, this may happen if there are no active subscriptions for the tenant.",
);

pub(crate) const FIELD_MISSING: Entry = Entry::with_uri(
    90014,
    "invalid_request",
    400,
    "The required field '{name}' is missing from the credential. Ensure that you have all the necessary parameters for the login request.",
);

pub(crate) const UNSUPPORTED_VALUE: Entry = Entry::new(
    90023,
    "invalid_request",
    400,
    "Unsupported '{parameter}' value.",
);

pub(crate) const PARAMETER_MISSING: Entry = Entry::with_uri(
    900_144,
    "invalid_request",
    400,
    "The request body must contain the following parameter: '{parameter}'.",
);

pub(crate) const UNSUPPORTED_PARAMETER: Entry = Entry::new(
    901_002,
    "invalid_request",
    400,
    "The '{name}' request parameter is not supported.",
);

pub(crate) const SCOPE_WITHOUT_DEFAULT: Entry = Entry::new(
    1_002_012,
    "invalid_scope",
    400,
    "The provided value for scope {scope} is not valid. Client credential flows must have a scope value with /.default suffixed to the resource identifier (application ID URI).",
);

pub(crate) const THUMBPRINT_MISSING: Entry = Entry::new(
    5_002_723,
    "invalid_client",
    401,
    "Invalid JWT token. No certificate SHA-1 thumbprint, certificate SHA-256 thumbprint, nor keyId specified in token header.",
);

pub(crate) const UNSUPPORTED_ALGORITHM: Entry = Entry::new(
    5_002_738,
    "invalid_client",
    401,
    "Invalid JWT token. '{algorithm}' is not a supported signature algorithm. Supported signing algorithms are: 'RS256,RS384,RS512,PS256,PS384,PS512'",
);

pub(crate) const WRONG_SECRET: Entry = Entry::new(
    7_000_215,
    "invalid_client",
    401,
    "Invalid client secret provided. Ensure the secret being sent in the request is the client secret value, not the client secret ID, for a secret added to app '{client}'.",
);

pub(crate) const CREDENTIAL_MISSING: Entry = Entry::with_uri(
    7_000_216,
    "invalid_client",
    401,
    "'client_assertion', 'client_secret' or 'request' is required for the 'client_credentials' grant type.",
);

pub(crate) const SECRET_EXPIRED: Entry = Entry::new(
    7_000_222,
    "invalid_client",
    401,
    "The provided client secret keys for app '{client}' are expired. Visit the Azure portal to create new keys for your app: https://aka.ms/NewClientSecret, or consider using certificate credentials for added security: https://aka.ms/certCreds.",
);

pub(crate) const SERVICE_PRINCIPAL_MISSING: Entry = Entry::new(
    7_000_229,
    "unauthorized_client",
    400,
    "The client application {client} is missing service principal in the tenant {tenant}. See instructions here: https://go.microsoft.com/fwlink/?linkid=2225119",
);

pub(crate) const MALFORMED_REQUEST: Entry = Entry::with_uri(
    9_002_313,
    "invalid_grant",
    400,
    "Invalid request. Request is malformed or invalid.",
);

pub(crate) const SEVERAL_RESOURCES: Entry = Entry::new(
    28000,
    "invalid_request",
    400,
    "Provided value for the input parameter scope is not valid because it contains more than one resource. Scope {scope} is not valid.",
);

pub(crate) const EMPTY_SCOPE: Entry = Entry::new(
    28003,
    "invalid_request",
    400,
    "Provided value for the input parameter scope cannot be empty when requesting an access token using the provided authorization code. Please specify a valid scope.",
);

pub(crate) const USER_DISABLED: Entry = Entry::with_suberror(
    50057,
    ["invalid_grant", "bad_token"],
    400,
    "The user account is disabled.",
);

pub(crate) const WRONG_REPLY_ADDRESS: Entry = Entry::new(
    500_112,
    "invalid_client",
    400,
    "The reply address '{actual}' does not match the reply address '{provided}' provided when requesting Authorization code.",
);

pub(crate) const WRONG_CODE_VERIFIER: Entry = Entry::new(
    501_481,
    "invalid_grant",
    400,
    "The Code_Verifier does not match the code_challenge supplied in the authorization request.",
);

pub(crate) const CODE_ALREADY_REDEEMED: Entry = Entry::new(
    54005,
    "invalid_grant",
    400,
    "OAuth2 Authorization code was already redeemed, please retry with a new valid code or use an existing refresh token.",
);

pub(crate) const CONSENT_MISSING: Entry = Entry::with_suberror(
    65001,
    ["invalid_grant", "consent_required"],
    400,
    "The user or administrator has not consented to use the application with ID '{client}' named '{client_name}'. Send an interactive authorization request for this user and resource.",
);

pub(crate) const INVALID_GRANT: Entry = Entry::new(
    70000,
    "invalid_grant",
    400,
    "Provided grant is invalid or malformed.",
);

pub(crate) const GRANT_REVOKED: Entry = Entry::new(
    50173,
    "invalid_grant",
    400,
    "The provided grant has expired due to it being revoked, a fresh auth token is needed. The user might have changed or reset their password. The grant was issued on '{auth_time}' and the TokensValidFrom date (before which tokens are not valid) for this user is '{valid_date}'.",
);

pub(crate) const REFRESH_TOKEN_EXPIRED: Entry = Entry::new(
    700_082,
    "invalid_grant",
    400,
    "The refresh token has expired due to inactivity. The token was issued on {issue_date} and was inactive for 90.00:00:00.",
);

pub(crate) const GRANT_EXPIRED: Entry = Entry::new(
    70008,
    "invalid_grant",
    400,
    "The provided authorization code or refresh token has expired due to inactivity. Send a new interactive authorization request for this user and resource.",
);

pub(crate) const CREDENTIAL_OF_PUBLIC_CLIENT: Entry = Entry::new(
    700_025,
    "invalid_client",
    401,
    "Client is public so neither 'client_assertion' nor 'client_secret' should be presented.",
);

pub(crate) const TOKEN_FOR_ITSELF: Entry = Entry::new(
    90009,
    "invalid_request",
    400,
    "Application '{client}'({client_name}) is requesting a token for itself. This scenario is supported only if resource is specified using the GUID based App Identifier.",
);

pub(crate) const CREDENTIAL_PARAMETER_MISSING: Entry = Entry::new(
    7_000_218,
    "invalid_client",
    401,
    "The request body must contain the following parameter: 'client_assertion' or 'client_secret'.",
);

pub(crate) const CROSS_ORIGIN_REDEMPTION: Entry = Entry::new(
    9_002_326,
    "invalid_request",
    400,
    "Cross-origin token redemption is permitted only for the 'Single-Page Application' client-type. Request origin: '{origin}'.",
);

pub(crate) const UNREGISTERED_REPLY_ADDRESS: Known = Known::elsewhere(
    50011,
    None,
    false,
    "The redirect URI '{reply_address}' specified in the request does not match the redirect URIs configured for the application '{client}'. Make sure the redirect URI sent in the request matches one added to your application in the Azure portal. Navigate to https://learn.microsoft.com/en-us/entra/identity-platform/reply-url to learn more about how to fix this.",
);

pub(crate) const NOT_SIGNED_IN: Known = Known::elsewhere(
    50058,
    Some("login_required"),
    false,
    "A silent sign-in request was sent but no user is signed in. The cookies used to represent the user's session were not sent in the request to Azure AD. This can happen if the user is using Internet Explorer or Edge, and the web app sending the silent sign-in request is in different IE security zone than the Azure AD endpoint (login.microsoftonline.com).",
);

pub(crate) const USER_NOT_ASSIGNED: Entry = Entry::new(
    50105,
    "interaction_required",
    400,
    "Your administrator has configured the application {client_name} ('{client}') to block users unless they are specifically granted ('assigned') access to the application. The signed in user '{user}' is blocked because they are not a direct member of a group with access, nor had access directly assigned by an administrator. Please contact your administrator to assign access to this application.",
);

pub(crate) const INVALID_CHALLENGE_METHOD: Known = Known::elsewhere(
    50149,
    Some("invalid_request"),
    false,
    "Invalid Code_Challenge_method parameter.",
);

pub(crate) const INVALID_CHALLENGE_SIZE: Known = Known::elsewhere(
    501_491,
    Some("invalid_request"),
    false,
    "Invalid size of Code_Challenge parameter.",
);

pub(crate) const CONSENT_DECLINED: Known = Known::elsewhere(
    65004,
    Some("consent_required"),
    true,
    "User declined to consent to access the app.",
);

pub(crate) const RESPONSE_TYPE_NOT_ENABLED: Known = Known::elsewhere(
    700_051,
    Some("unsupported_response_type"),
    false,
    "response_type '{response_type}' is not enabled for the application.",
);

pub(crate) const UNTRUSTED_USER_TOKEN: Entry = Entry::new(
    50013,
    "invalid_grant",
    400,
    "Assertion failed signature validation. Possibly because the token issuer doesn't match the API version within its valid time range, it's expired or malformed, or the refresh token in the assertion is not a primary refresh token.",
);

pub(crate) const TOKEN_FOR_OTHER_API: Entry = Entry::new(
    500_131,
    "invalid_grant",
    400,
    "Assertion audience does not match the Client app presenting the assertion. The audience in the assertion was '{token_audience}' and the expected audience is '{expected_audience}' or one of the Application Uris of this application with App ID '{client}'({client_name}). The downstream client must request a token for the expected audience (the application that made the OBO request) and this application should use that token as the assertion.",
);

pub(crate) const USER_TOKEN_OUTSIDE_ITS_TIME: Entry = Entry::new(
    500_133,
    "invalid_grant",
    400,
    "Assertion is not within its valid time range. Ensure that the access token is not expired before using it for user assertion, or request a new token. Current time: {now}, expiry time of assertion {exp_time}.",
);

pub(crate) const ID_TOKEN_AS_ASSERTION: Entry = Entry::new(
    240_002,
    "invalid_request",
    400,
    "Input id_token cannot be used as 'urn:ietf:params:oauth:grant-type:jwt-bearer' grant.",
);

pub(crate) const TOKEN_WITHOUT_USER: Entry = Entry::new(
    7_000_114,
    "unauthorized_client",
    400,
    "Application '{client}' is not allowed to make application on-behalf-of calls.",
);

pub(crate) const OWN_SIGNING_KEY_MISSING: Entry = Entry::new(
    50146,
    "invalid_request",
    400,
    "This app is required to be configured with an app-specific signing key. It's either not configured with one, or the key has expired or isn't yet valid. Please contact the owner of the application.",
);

pub(crate) const MAPPED_CLAIMS_FOR_OTHER_AUDIENCE: Entry = Entry::new(
    501_461,
    "invalid_request",
    400,
    "AcceptMappedClaims is only supported for a token audience matching the application GUID or an audience within the tenant's verified domains. Either change the resource identifier, or use an application-specific signing key.",
);

/// The errors with a JSON response.
const JSON_ERRORS: [Entry; 56] = [
    CLIENT_DISABLED,
    RESOURCE_DISABLED,
    USER_NOT_ASSIGNED,
    MALFORMED_ASSERTION,
    UNKNOWN_INSTANCE,
    RESOURCE_NOT_FOUND,
    CLIENT_NOT_ASSIGNED,
    UNSUPPORTED_GRANT_TYPE,
    INVALID_SCOPE,
    APPLICATION_NOT_FOUND,
    ASSERTION_OF_OTHER_CLIENT,
    WRONG_ASSERTION_AUDIENCE,
    ASSERTION_OUTSIDE_ITS_TIME,
    NO_CONFIGURED_KEYS,
    INVALID_ASSERTION_SIGNATURE,
    TENANT_NOT_FOUND,
    FIELD_MISSING,
    UNSUPPORTED_VALUE,
    PARAMETER_MISSING,
    UNSUPPORTED_PARAMETER,
    SCOPE_WITHOUT_DEFAULT,
    THUMBPRINT_MISSING,
    UNSUPPORTED_ALGORITHM,
    WRONG_SECRET,
    CREDENTIAL_MISSING,
    SECRET_EXPIRED,
    SERVICE_PRINCIPAL_MISSING,
    MALFORMED_REQUEST,
    SEVERAL_RESOURCES,
    EMPTY_SCOPE,
    UNTRUSTED_USER_TOKEN,
    USER_DISABLED,
    GRANT_REVOKED,
    WRONG_REPLY_ADDRESS,
    TOKEN_FOR_OTHER_API,
    USER_TOKEN_OUTSIDE_ITS_TIME,
    WRONG_CODE_VERIFIER,
    CODE_ALREADY_REDEEMED,
    CONSENT_MISSING,
    INVALID_GRANT,
    GRANT_EXPIRED,
    CREDENTIAL_OF_PUBLIC_CLIENT,
    REFRESH_TOKEN_EXPIRED,
    TOKEN_FOR_ITSELF,
    ID_TOKEN_AS_ASSERTION,
    TOKEN_WITHOUT_USER,
    CREDENTIAL_PARAMETER_MISSING,
    CROSS_ORIGIN_REDEMPTION,
    OWN_SIGNING_KEY_MISSING,
    MAPPED_CLAIMS_FOR_OTHER_AUDIENCE,
    Entry::with_suberror(
        50076,
        ["invalid_grant", "basic_action"],
        400,
        "Due to a configuration change made by your administrator, or because you moved to a new location, you must use multi-factor authentication to access '{resource}'.",
    ),
    Entry::with_suberror(
        50079,
        ["invalid_grant", "basic_action"],
        400,
        "Due to a configuration change made by your administrator, or because you moved to a new location, you must enroll in multi-factor authentication to access '{resource}'.",
    ),
    Entry::with_suberror(
        50158,
        ["interaction_required", "basic_action"],
        400,
        "External security challenge not satisfied. User will be redirected to another page or authentication provider to satisfy additional authentication challenges.",
    ),
    Entry::new(
        50196,
        "invalid_grant",
        400,
        "The server terminated an operation because it encountered a client request loop. Please contact your app vendor.",
    ),
    Entry::with_suberror(
        53000,
        ["interaction_required", "additional_action"],
        400,
        "Device is not in required device state: noncompliant. Conditional Access policy requires a compliant device, and the device is not compliant. The user must enroll their device with an approved MDM provider like Intune.",
    ),
    Entry::with_suberror(
        53003,
        ["invalid_grant", "message_only"],
        400,
        "Access has been blocked by Conditional Access policies. The access policy does not allow token issuance.",
    ),
];

pub(crate) const TOKEN_METHOD: Known = Known::elsewhere(
    900_561,
    None,
    false,
    "The endpoint only accepts POST, OPTIONS requests. Received a {method} request.",
);

/// The errors that are recorded only as a page or a redirect, so that no HTTP
/// status for JSON is known.
const ELSEWHERE: [Known; 7] = [
    UNREGISTERED_REPLY_ADDRESS,
    NOT_SIGNED_IN,
    INVALID_CHALLENGE_METHOD,
    INVALID_CHALLENGE_SIZE,
    CONSENT_DECLINED,
    RESPONSE_TYPE_NOT_ENABLED,
    TOKEN_METHOD,
];

#[cfg(test)]
mod tests {
    use super::fill;

    #[test]
    fn value_with_braces_is_not_filled_again() {
        let values = [("a", "{b}".to_owned()), ("b", "x".to_owned())];
        assert_eq!(fill("{a}, {b}, {c}.", &values), "{b}, x, unknown.");
    }
}
