# Protocol

| Field | Value |
| --- | --- |
| Status | Approved |
| Date | 2026-12-31 |
| Applies to | The emulated endpoints of phase one, every token and error that they return, and the custom claims of phase two |

## Abstract

This document specifies what the emulator accepts and returns in phase one: discovery, the key set, instance discovery, the authorize and token endpoints, UserInfo, logout, client authentication, tokens, claims, groups, and errors. It also specifies the custom claims of phase two. Each behaviour has an evidence mark that says whether Microsoft documents it, whether someone observed it, or whether it is assumed.

## 1. Introduction

An implementer writes the core and the routes from this document. Hosts, the control API, the login page, fault injection, and limits are in `docs/design/architecture.md`, whose Section 3 lists the owner decisions. Everything else here is a proposal until the owner accepts this document.

`docs/design/graph.md` is the approved design for Microsoft Graph. It replaces parts of Sections 4.1, 5.3, 5.4, 6.2, 6.5, 7, 11, and 12 of this document, as its Section 15 lists. The change that builds each part updates the section here, which applies as written until then.

Each behaviour carries one of these marks, with a source key from Section 16. Section 8 of `docs/rust-coding-standards.md` defines the three kinds. Where sources conflict, the order in Section 14 of `docs/design/architecture.md` applies, and Section 13 records the result. Conflicts that concern only phase two are left to its design.

- D: Documented, with the key of a Microsoft page, such as `AC`.
- O: Observed, with `LV` for a capture by this project, or `C` for a response that someone else published. The `C` captures were read through a page reader, so check a string against its source before a test asserts it exactly.
- A: Assumed, with the basis where it is more than the author's judgement.

## 2. Terminology

`docs/rust-coding-standards.md` defines core, emulated clock, modelled, request log, and secret. `docs/design/architecture.md` defines base URL (`{base}`), control API, instance discovery, and OBO.

- `{tid}`: The GUID of the tenant.
- resource: The application that a token is for, named by its client ID or one of its Application ID URIs.
- OpenID Connect (OIDC) scopes: `openid`, `profile`, `email`, and `offline_access`.
- app-only token: An access token with no user. A delegated token has one.
- pairwise: A property of `sub`, whose value for one user differs between applications.
- assertion: In client authentication, the JSON Web Token (JWT) that a client signs. In OBO, the user's access token.
- error page and unmodelled response: The two forms of error that Section 3.3 defines beside the JSON error.

## 3. Common Rules

### 3.1. Requests

- `{tenant}` in a path is the GUID or a domain name of the tenant (D OIDC). Any other value gives AADSTS90002 (O LV3 for a GUID, A for other forms), except the three segments in Section 12.
- The token endpoint reads only `application/x-www-form-urlencoded`. A JSON body counts as empty and gives 900144 for `grant_type` (O LV10).
- Spaces and double quotes in values are kept (D BRK). An empty value counts as absent (A: RFC 6749, Section 3.2). Section 6.5 has the one exception.
- A known parameter that appears twice, and a body that is not valid form encoding, give 9002313 (O C23 for a malformed request, A for these two causes).
- Parameter names and scopes are case-sensitive (A: RFC 6749, Section 3.3).
- An unrecognized parameter does not change the response, as EMU-6 of the coding standard requires.

### 3.2. Response Headers

| Response | Headers | Evidence |
| --- | --- | --- |
| All of Sections 4 to 9 | `Strict-Transport-Security: max-age=31536000; includeSubDomains`, `X-Content-Type-Options: nosniff`, `P3P: CP="DSP CUR OTPi IND OTRi ONL FIN"`, `x-ms-srs: 1.P`, `X-XSS-Protection: 0` | O LV1 to LV13. A for Sections 5, 8, and 9 beyond the captured pages. |
| The same | `x-ms-request-id`, a new GUID that equals `trace_id` in an error, and `x-ms-ests-server: {version} - fakedoor` | O LV1 to LV13 for the names |
| Section 4, any status | `Access-Control-Allow-Origin: *`, `Access-Control-Allow-Methods: GET, OPTIONS`, JSON type | O LV1 to LV6 |
| Section 4, by status | 200: `Cache-Control: max-age=86400, private`. 400: `Cache-Control: private`. | O LV1 to LV6 |
| Sections 5 to 9, and error pages | `Cache-Control: no-store, no-cache`, `Pragma: no-cache`, `Expires: -1` | O LV7 to LV13. A for Sections 8 and 9. |
| Token, JSON error, and authorize, error page | `x-ms-clientdata: e\|{code}\|\|microsoftonline.com\|none` | O LV7 to LV10, LV14 to LV17, LV19 |
| Authorize, HTML | `X-DNS-Prefetch-Control: on`, and on the login page also `X-Frame-Options: DENY` | O LV12, LV18, LV19 |
| Token, when the request has `Origin` | `Access-Control-Allow-Origin: *` | A: a browser cannot read the response without it |

- The JSON type is `application/json; charset=utf-8`, and the HTML type is `text/html; charset=utf-8` (O LV1 to LV12).
- A `client-request-id` that is a GUID, sent as a header or a parameter, becomes the `correlation_id` and is returned as a header (A: a v1.0 capture echoed the header, C37). Otherwise `correlation_id` is a new GUID.
- Known deviation: `Strict-Transport-Security` is absent if the host of the base URL or of the Graph address is `localhost` or ends in `.localhost`, because the emulator answers every path under both names. A browser applies the header to every port of a host. On 2026-12-25, WebKit rewrote the redirect of a sign-in to an application at `http://localhost:{port}` to HTTPS after one page of the emulator, so the sign-in failed. The real login host shares its name with no application.
- The real `x-ms-ests-server` names a build and a data centre, such as `2.1.25901.4 - EUS ProdSlices`. The emulator names itself there, so that a reader of a trace can tell the two apart. This is a known deviation.
- Known deviation: the emulator omits the captured cookies and the headers `Link`, `Content-Security-Policy`, `Reporting-Endpoints`, and `Cross-Origin-Opener-Policy-Report-Only`. They hold Microsoft's own routing state, asset hosts, and reporting addresses.

### 3.3. Errors

A JSON error has these fields in this order (O LV3 up to `error_uri`, O C4 for `suberror`). The position of `claims` is A.

| Field | Type | Value |
| --- | --- | --- |
| `error` | string | Section 11 |
| `error_description` | string | `AADSTS{code}: {message} Trace ID: {trace_id} Correlation ID: {correlation_id} Timestamp: {timestamp}`, with single spaces |
| `error_codes` | array of numbers | One AADSTS code |
| `timestamp` | string | Emulated time in UTC, such as `2026-12-24 20:22:05Z` |
| `trace_id`, `correlation_id` | string | GUIDs, as in Section 3.2 |
| `error_uri` | string, optional | `https://login.microsoftonline.com/error?code={code}`, only for the codes that Section 11 marks. It keeps the real host, because Microsoft's page explains the code. |
| `suberror`, `claims` | string, optional | Section 11. `claims` is JSON text and comes only from an injected fault. |

An error page is HTML with status 200 and shows the `AADSTS{code}: {message}` text, both identifiers, and the timestamp. A GET on the token endpoint and a silent sign-in returned such pages, which recorded status 400 only inside their scripts (O LV11, LV19). Status 200 for the other pages is A, by analogy.

The unmodelled response has HTTP status 400. It answers a request for a feature that Entra ID acts on and that phase one does not model, and its text cannot be mistaken for an answer from Entra ID. Section 3 of `docs/design/architecture.md` gives the reason for the status. This is a design choice, so it has no evidence mark.

- `error` is `unsupported_grant_type`, `unsupported_response_type`, or `invalid_request`. `error_codes` is `[]`. The identifiers and the timestamp are as above, and there is no `error_uri`.
- `error_description` starts with `fakedoor does not emulate {parameter} '{value}'.` in place of the AADSTS text. The value is printed only for `grant_type`, `response_type`, `prompt`, `requested_token_type`, and the path. Any other value could be a secret, so only its parameter is named. For a `spa` redirect URI, the text is `fakedoor does not emulate the 'spa' platform of redirect_uri.`
- The authorize and logout endpoints show the same text on a page with status 400 and do not redirect.

## 4. Metadata Endpoints

### 4.1. Discovery

`GET /{tenant}/v2.0/.well-known/openid-configuration` returns the document below, with these fields in this order (O LV1, LV2). A domain name in the path becomes the GUID in every URL (O LV2).

```json
{"token_endpoint": "{base}/{tid}/oauth2/v2.0/token",
 "token_endpoint_auth_methods_supported": ["client_secret_post", "private_key_jwt", "client_secret_basic", "self_signed_tls_client_auth"],
 "jwks_uri": "{base}/{tid}/discovery/v2.0/keys", "response_modes_supported": ["query", "fragment", "form_post"], "subject_types_supported": ["pairwise"],
 "id_token_signing_alg_values_supported": ["RS256"], "response_types_supported": ["code", "id_token", "code id_token", "id_token token"],
 "scopes_supported": ["openid", "profile", "email", "offline_access"], "issuer": "{base}/{tid}/v2.0", "request_uri_parameter_supported": false, "userinfo_endpoint": "{graph}/oidc/userinfo",
 "authorization_endpoint": "{base}/{tid}/oauth2/v2.0/authorize", "device_authorization_endpoint": "{base}/{tid}/oauth2/v2.0/devicecode",
 "http_logout_supported": true, "frontchannel_logout_supported": true, "end_session_endpoint": "{base}/{tid}/oauth2/v2.0/logout",
 "claims_supported": ["sub", "iss", "cloud_instance_name", "cloud_instance_host_name", "cloud_graph_host_name", "msgraph_host", "aud", "exp", "iat", "auth_time", "acr", "nonce", "preferred_username", "name", "tid", "ver", "at_hash", "c_hash", "email"],
 "kerberos_endpoint": "{base}/{tid}/kerberos", "mtls_endpoint_aliases": {"token_endpoint": "{base}/{tid}/oauth2/v2.0/token"},
 "tls_client_certificate_bound_access_tokens": true, "tenant_region_scope": "NA",
 "cloud_instance_name": "microsoftonline.com", "cloud_graph_host_name": "graph.windows.net", "msgraph_host": "{host and port of graph}", "rbac_url": "https://pas.windows.net"}
```

- Known deviation: `userinfo_endpoint`, `msgraph_host`, and `mtls_endpoint_aliases` name the emulator. `{graph}` is the address of Microsoft Graph, which is `{base}` unless `--graph-base-url` sets another. The real hosts are `graph.microsoft.com` and `mtlsauth.microsoft.com` (O LV1), and no client under test may be sent there. `tenant_region_scope` is always `NA` (A: one tenant showed another region code, O LV2).
- The document advertises features that phase one does not model, because the real one does. Section 12 gives the responses of their endpoints and parameters, and Section 6.3 covers mutual TLS.
- `code_challenge_methods_supported` is absent, as in the real document (O LV1), although Proof Key for Code Exchange (PKCE) works.
- With the optional query `appid`, the returned `jwks_uri` carries the same query (D AT).

### 4.2. Key Set

`GET /{tenant}/discovery/v2.0/keys` returns `{"keys":[...]}`. Each key has these fields in this order, and no `alg` (O LV4):

- `kty` is `RSA`, and `use` is `sig`. `kid` and `x5t` are the same string, the base64url SHA-1 thumbprint of the certificate.
- `n` is a 2048-bit modulus, `e` is `AQAB`, and `x5c` is an array with one certificate in standard base64.
- `cloud_instance_name` is `microsoftonline.com`, and `issuer` is `{base}/{tid}/v2.0`.
- At least two keys are always published, and their order has no meaning (D KEY). `appid` is accepted and changes nothing, because no application has its own signing key in phase one (D MAPJ for the parameter).

### 4.3. Instance Discovery

`GET /common/discovery/instance` tells a client library which hosts belong together.

- `authorization_endpoint` is required. Its host is that of `{base}` or an alias below. An unknown host gives 50049 (O LV5), and an absent parameter gives 900144 (A).
- `api-version` is `1.1` (O LV6) or `1.0` (A: MSAL Python sends both). Any other value, or none, gives the unmodelled response.

The body has the fields `tenant_discovery_endpoint`, `api-version`, and `metadata`, in this order (O LV6). The first is `{base}/{segment}/v2.0/.well-known/openid-configuration`, with the first path segment of `authorization_endpoint` (A for segments other than `common`). The second is the requested version. The third holds the entries below. If the host of `{base}` is in none of them, an entry with that host in all three fields comes first (A: a library looks up its own host).

```json
[{"preferred_network":"login.microsoftonline.com","preferred_cache":"login.windows.net","aliases":["login.microsoftonline.com","login.windows.net","login.microsoft.com","sts.windows.net"]},
 {"preferred_network":"login.partner.microsoftonline.cn","preferred_cache":"login.partner.microsoftonline.cn","aliases":["login.partner.microsoftonline.cn","login.chinacloudapi.cn"]}, {"preferred_network":"login.microsoftonline.de","preferred_cache":"login.microsoftonline.de","aliases":["login.microsoftonline.de"]},
 {"preferred_network":"login.microsoftonline.us","preferred_cache":"login.microsoftonline.us","aliases":["login.microsoftonline.us","login.usgovcloudapi.net"]}, {"preferred_network":"login-us.microsoftonline.com","preferred_cache":"login-us.microsoftonline.com","aliases":["login-us.microsoftonline.com"]}]
```

## 5. Authorize Endpoint

### 5.1. Request Parameters

`/{tenant}/oauth2/v2.0/authorize` accepts GET, and POST with a form body (A: OpenID Connect Core requires both). Any other method gives 405 with an empty body and the header `Allow` (A: RFC 9110, Section 15.5.6).

| Parameter | Rule | When wrong | Evidence |
| --- | --- | --- | --- |
| `client_id` | Required | Absent: 900144. Not found: 700016, after the sign-in. Both on an error page. | D AC, O LV18 for no report before the sign-in. The rest is A. |
| `redirect_uri` | Section 5.2. When absent, the first registered URI is used. | No match: 50011 on an error page, after the sign-in. Absent, and none is registered: 900144 in the same way. Platform `spa`: unmodelled response. | D URI. "After" is A. "First" is A: the documentation says one is picked at random (D OIDC). |
| `response_type` | Required. Only `code` is modelled. | Absent: 900144. With `id_token` or `token`: unmodelled response. Other: 700051. | D AC. The codes are A. |
| `response_mode` | `query` (default for `code`), `fragment`, or `form_post` | 90023 | D AC. The error is A. |
| `scope` | Required. May name several resources. | Absent: 900144. Bad: 70011. Unknown resource: 500011. | D AC. The errors are A. |
| `state` | Optional. Returned unchanged. | Contains `<` or `>`: unmodelled response | D AC. Entra ID strips HTML from it (D URI), and no source gives the algorithm. |
| `nonce` | Optional with `code`. Copied into the ID token. Longer than 2 KiB: refused by a limit of the emulator. | - | D OIDC |
| `prompt` | `login`, `none`, `consent`, or `select_account` | `create`: unmodelled response. Other: 90023. | D AC, O C53 |
| `login_hint` | Optional. Selects the user. | With `select_account`: unmodelled response | D AC, OIDC. The documentation forbids the pair and names no error. |
| `max_age` | Seconds. An older sign-in is repeated. | Not a whole number: 90023 | D PYREF. The error is A. |
| `code_challenge` | Required when a method is given. 43 to 128 characters. | 501491 | D AC, ERR. The length is A: RFC 7636. |
| `code_challenge_method` | `S256` or `plain`. When absent, `plain`. | 50149 | D AC, ERR |
| `claims` | JSON, as below | Not JSON: 9002313. Other content: unmodelled response. | D CLM. The error is A. |
| `client_info` | `1` adds `client_info` to the response | Other values are ignored | A: MSAL sends it |

The authorize and token endpoints accept two forms of `claims`. The first is `{"access_token":{"xms_cc":{"values":["cp1"]}}}`, compared without case, which adds `xms_cc` if the resource configures that claim (D CLM). The second is a value that an injected fault returned in this tenant, which has no further effect (A: the retry after a claims challenge has to succeed). It is compared as JSON and not as text, and it can hold the first form in addition, because MSAL Python 1.38.0 adds its capabilities to the value and serializes it again.

Some parameters are accepted and deliberately ignored. `domain_hint` skips a search for the user's home, which the login page does not have (D AC). `ui_locales` and `mkt` set the language of the page (D LOC). `x-client-SKU`, `x-client-VER`, `x-client-OS`, `x-client-CPU`, `sid`, and `instance_aware` come from MSAL.js, and no source says that they change the response (A).

### 5.2. Redirect URI Matching

- The whole string is compared, including case and query (D URI for the path, D BRK for the query, A for scheme and host).
- The port is ignored when the host is `localhost`, and only then (D URI). `127.0.0.1` needs the exact port (O C36). If registrations differ only by port, the first one matches (A: the documentation calls the choice arbitrary, D URI). A port of more than five digits in a request, such as `000080`, matches only a URI that is registered in the same form (a design choice, because a code keeps the URI as it was sent).
- An `http` URI is accepted only for the hosts `localhost` and `127.0.0.1` (D URI). The browser therefore has to reach an identity broker under one of those, or over HTTPS. The control API rejects any other `http` registration, and also `[::1]`, a wildcard, more than 256 URIs, a URI over 256 characters, and any of `! $ ' ( ) , ;` (D URI). It also rejects a fragment (RFC 6749, Section 3.1.2), and a character that is not printable ASCII, so that the address fits into the header `Location` (a design choice). The same holds for a user name before the host, as in `https://user@app.example/`, because no source says what Entra ID does with it. Wildcards exist in Entra ID and are not modelled.
- An application registers each URI for one platform, in `web.redirectUris`, `publicClient.redirectUris`, or `spa.redirectUris`. The platform decides whether a code needs a client credential (Section 6.3). A `spa` URI can be registered, but a request that uses it gets the unmodelled response until phase two.

### 5.3. Order of Checks

Without a session, the service does not report an unknown application. It shows the sign-in page (O LV18), or with `prompt=none` an error page with 50058 (O LV19). For an application without keys, it also showed the sign-in page and reported nothing about the redirect URI (O LV12). The rest of this order is A.

1. `{tenant}` and the presence of `client_id`. A failure shows an error page, and so does the `client_id` of an agent identity, as Section 12 says.
2. The application, then the redirect URI. A failure is held until step 5, and step 3 is skipped, because no address is known to be safe for a redirect.
3. The platform of the redirect URI, `response_type`, `response_mode`, `prompt`, PKCE, `claims`, and `scope`. A failure redirects, except for a disabled API (500014), an unmodelled response, or a limit of the emulator, such as the one on `nonce`, which show a page. One report describes this for a `response_type` that is not enabled (TEN), and Microsoft describes it for `prompt=none` with an invalid scope (D MSB).
4. The session. Without a usable one, `prompt=none` fails with 50058, auto-approve signs in the user in `autoApproveUser`, or the login page appears.
5. A failure held from step 2 (700016, 50011, 900144 for `redirect_uri`, 7000229 for an application without a service principal, or 7000112 for one whose service principal is disabled). It shows an error page and never redirects (D URI for the redirect URI).
6. User enabled (50057) and user assigned to the application (50105). A failure shows an error page (D BRK for 50105). Only the assignment requirement of the client counts, and not that of the API (A).
7. Consent. Then the code is issued.

### 5.4. Outcomes

| Case | Result | Evidence |
| --- | --- | --- |
| Success | `code`, `client_info` if requested, `state`, `session_state`, in this order | O C29, C30 for the names. Order and `client_info` are A. |
| `query` | 302, and the `Location` ends with an empty fragment, `#` | D BRK. The status is A: RFC 6749. |
| `fragment` | 302, with the parameters after `#` | D AC |
| `form_post` | 200, with an auto-submitted `<form method="POST" name="hiddenform" action="{redirect_uri}">` and one hidden field for each parameter | O C29 |
| Redirect URI without a path | A trailing `/` is added, in `query` and `fragment` modes only | D URI |
| Error redirect | `error`, `error_description`, `error_uri` if any, `state`, in the requested mode | O C28 |
| User cancels | `error=access_denied`, `error_subcode=cancel`, `state` | O C28 |
| User declines consent | `error=consent_required` with 65004, `error_uri`, `state` | O C28 |
| `prompt=none` without a session | `error=login_required` with 50058. If the application or redirect URI is not valid: an error page with 50058. | D AC for the redirect, whose code is A. O LV19 for the page with an unknown application. |
| `prompt=none`, other failure in steps 3, 6, and 7 | `error=interaction_required`, with the code of the failure | D MSB, BRK, AC |
| Consent missing | The login page shows a consent step, and accepting creates the grant. With auto-approve: `interaction_required` with 65001, and no grant is created. | D SC. Auto-approve is a design choice: no person can answer. |

- An authorization code works once and lasts 60 s (D AC, which says about 1 minute).
- A session ends after 24 hours without use on the emulated clock (D CTL for a session that is not persistent). Its cookie has no expiry, so it also ends with the browser. A new sign-in replaces it. A sign-in as a disabled user is refused, starts no session, and leaves the one of the browser alone (A).
- A session is usable if its user is not deleted, `prompt` is not `login` or `select_account`, `login_hint` names its user, and it is not older than `max_age`. The value `0` always needs a new sign-in (A: OpenID Connect Core, Section 3.1.2.1). A form that a person sends from the login page or the consent page counts as that sign-in.
- Consent covers the OIDC scopes too, because they are permissions of Microsoft Graph (D PERM). A person can decline only all permissions together (A).
- The consent page leaves out a permission that only an administrator can give. Without a grant for such a permission, the response is unmodelled and says that the test has to create the grant. Section 8.3 of `docs/design/graph.md` gives the reason.
- With auto-approve, `prompt=consent` issues a code if the grants exist, because no person can answer (a design choice).
- `session_state` is an opaque GUID (D V1), constant for one session and client (A). `client_info` is base64url JSON, `{"uid":"{oid}","utid":"{tid}"}` (A: MSAL.js and MSAL Go parse it).
- `prompt=login` ignores the session, `select_account` shows the user list, and `consent` asks again (D AC).
- `.default` asks for every permission in `requiredResourceAccess` when no grant exists, and otherwise uses the existing grants (D SC). Known deviation: when the client registers no permission of that resource, the response is unmodelled, because no source shows it. The same holds when any entry names a permission that the resource does not have.

## 6. Token Endpoint

### 6.1. Methods

- POST `/{tenant}/oauth2/v2.0/token`: Sections 6.2 to 7.
- OPTIONS: 200 with no body, `Access-Control-Allow-Origin: *`, `Access-Control-Expose-Headers: Content-Length,Content-Encoding,x-ms-request-id`, and `Access-Control-Allow-Methods: POST, OPTIONS` (O LV13).
- GET: The error page with 900561 and status 200 (O LV11). Any other method gives the same page with its own name (A).

### 6.2. Order of Checks

The steps marked O are observed, and the rest is A.

1. The tenant (90002), then the form of the body (9002313).
2. `grant_type` present (900144). It comes before `client_id`, because an empty body names only `grant_type` (O LV7).
3. `grant_type` known (70003), then modelled (Section 12).
4. `client_id` present (900144). For client credentials, a credential present (7000216) and `scope` present (90014). For a code, its form (9002313). An unregistered client got each of the last three errors, so they come before step 5 (O LV15 to LV17). Their order among themselves is A.
5. The application found (700016, O LV14), then its service principal (7000229, A), which has to be enabled (7000112, A), then no parameter `resource` (901002). A request with an unknown application and `resource` got 700016, so the check of `resource` comes later. Its exact place is A.
6. No `Origin` header with a code or a refresh token (9002326). Only the `spa` platform allows cross-origin redemption (O C24), and phase one issues no code for it.
7. Client authentication.
8. The other required parameters (900144), then the code, refresh token, or assertion. For a refresh token, the assignment of its user follows (50105).
9. `claims` (A), then scope, resource, which has to be enabled (500014, A), and consent. With client credentials, the assignment of the client to the resource follows (501051). The conditions for a claims mapping policy come last (50146, then 501461), as Section 10.8.8 says.

### 6.3. Client Authentication

The client sends `client_id` with `client_secret` in the body, the same pair in HTTP Basic, or `client_id` with a signed assertion (D AC, CC, CERT). Both halves of the Basic value are form-decoded after base64 (A: MSAL Python encodes them).

Known deviation: discovery advertises mutual TLS, as the real service does (O LV1), but the server never requests a client certificate, because that can make a browser prompt the user. A mutual TLS request therefore looks like one without a credential and gets 7000216 or 7000218, not the unmodelled response.

| Case | Result | Evidence |
| --- | --- | --- |
| Code or refresh token from a `publicClient` redirect URI, with a credential | 700025 | O C16. Deciding by platform is A. |
| Client credentials, without a credential | 7000216 | O LV15 |
| Code or refresh token from a `web` redirect URI, or OBO, without a credential | 7000218 | O C21 for a confidential client |
| A secret, and the application has neither a secret nor a certificate | 700026 | O LV9 |
| A secret that matches none, or an application with only certificates | 7000215 | D AZID. The second case is A. |
| An assertion, and the application has no certificate | 700027, in the table below | A: 700026 is observed only for a secret |
| A secret that matches and has expired | 7000222 | O C22 |
| HTTP Basic that is not base64, or that holds no colon, a broken escape, or text that is not UTF-8 | 9002313, in step 1 of Section 6.2 | A: by analogy with a malformed body |
| HTTP Basic and the body with different client IDs | Unmodelled response | None: no source describes it. That Entra ID acts on it is A. |
| Two methods in one request | Unmodelled response | None: no source describes it |

A signed assertion is checked in this order (A). Its times are compared with real time and not with the emulated clock, for the reason in Section 6.1 of `docs/design/architecture.md`.

| Check | Rule | When wrong | Evidence |
| --- | --- | --- | --- |
| `client_assertion_type` | Exactly `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` | 90023 | O C27 for another value. For an absent parameter, the error is A. |
| Form | `client_assertion` is a signed JWT | 50027 | D ERR for the code. Its use here is A. |
| `crit` | Absent, because the emulator supports no extension of the header | Unmodelled response | A: RFC 7515, Section 4.1.11, requires a refusal, and no source shows the error of Entra ID. |
| `alg` | RS256, RS384, RS512, PS256, PS384, or PS512, with either thumbprint type | 5002738 | O C42, for federated credentials. Its use here is A. |
| `x5t`, `x5t#S256`, or `kid` | At least one, in base64url or standard base64. `kid` is read as a thumbprint, and only without the other two. | 5002723 | D LOOKUP. The encodings are A: MSAL Go sends `x5t#S256` in standard base64. |
| Certificate | A registered certificate has every thumbprint in the header, it and its `endDateTime` are in date, and the signature is valid | 700027 | O C17. The date rule and the rule for two thumbprints are A. |
| `iss`, `sub` | Both equal `client_id` | 700021 | D LOOKUP |
| `aud` | A string equal to `{base}/{tenant}/oauth2/v2.0/token`, with the GUID or a domain of this tenant | 700023 | D CERT, O C26, C43 |
| `exp`, `nbf` | By real time, `exp` is in the future, with no maximum. `nbf` is optional and at most 300 s in the future. | 700024 | D CERT for no maximum, O C25 for the error. The tolerances are A. |

`iat` and `jti` are optional, and a `jti` can be used again (A: libraries omit `iat`, and no source names an error for reuse). `x5c` is accepted and ignored (A: Microsoft calls authentication by certificate chain internal, D HA).

### 6.4. Success Body

The fields have this order. It was captured for the password, device code, and client credentials grants, and it is A for the others.

| Field | Type | Present | Evidence |
| --- | --- | --- | --- |
| `token_type` | string | Always `Bearer` | O C31, C32 |
| `scope` | string | User grants only | O C31, C32 |
| `expires_in`, `ext_expires_in` | number | Always, and equal to each other | O C31, C32. Equality is A. |
| `access_token` | string | Always | O C31, C32 |
| `refresh_token` | string | User grants, if `offline_access` was requested and granted. A refresh always returns one. | D AC, CC. The need for both is A. |
| `id_token` | string | User grants, if `openid` was requested and granted | D AC. The need for both is A. |
| `client_info` | string | User grants, if the request sent `client_info=1` | O C31. The condition is A. |

`refresh_in`, `refresh_token_expires_in`, and `foci` are never sent. No capture shows the first two, and `foci` was seen only for a client of Microsoft (O C35). The returned `scope` depends on the resource:

- Microsoft Graph: short names such as `User.Read`, then the granted `openid`, `profile`, and `email`. `offline_access` is left out (O C33, C34). The order is A, because it varied. A scope requested in the full form, such as `https://graph.microsoft.com/User.Read`, also returns as the short name (A, Section 14). The same holds for an OIDC scope, such as `https://graph.microsoft.com/openid` (A, Section 14). MSAL Go cannot redeem a code after a request for an OIDC scope in its full form, because it compares the full string. `.default` is returned if it was requested (A).
- Another resource: full names such as `api://orders/read`, plus `.default` if it was requested, and no OIDC scopes (O C31). Every requested scope except an OIDC scope is echoed exactly as requested, as in `api://orders/.default`, `{guid}/.default`, or `api://{guid}/.default`. For the forms with a GUID this is A: MSAL Go v1.10.1 fails a call when a requested scope is not echoed (`findDeclinedScopes`).
- A resource whose identifier ends with a slash keeps the double slash, as in `https://api.example//.default` (O C35).

### 6.5. Scopes

- A scope is `{resource}/{name}`. A name without a resource belongs to Microsoft Graph, and so does a request with only OIDC scopes (D SC). An OIDC scope in its full form, such as `https://graph.microsoft.com/openid`, means the same as its short name (A).
- Only a space separates two scopes (A: RFC 6749, Section 3.3). Any other white space is a part of the scope, which then has an unknown resource or name.
- The emulator knows the delegated permissions of Microsoft Graph that Section 6 of `docs/design/graph.md` derives. Known deviation: one whose GUID is not known gets the unmodelled response, which names it, because nothing can grant it.
- An unknown resource gives 500011 (O C13). An unknown scope name, `address`, and `phone` give 70011 (D SC says that the last two are not supported. The code is A).
- A request can name one scope in several spellings of its resource. The consent and the token hold it once, and the returned `scope` repeats every spelling, as Section 6.4 says (A). A code or a refresh token keeps only the first spelling, which a later request without `scope` returns (a design choice, because each spelling takes memory).
- A code or a refresh token stays with the API that the sign-in named, also if its Application ID URI later changes or moves to another API, if the request has no `scope` (A). A `scope` in the request is resolved with the URIs of that moment. Without one, tokens and the returned `scope` still name the URI of the sign-in.
- An ID token needs `openid` in the authorize request or in the token request. A refresh therefore returns one also when its own `scope` leaves out `openid` (A: D AC says that `openid` has to be requested, and not in which request).
- `.default` with a named scope gives 70011 (D OBO). OIDC scopes may accompany it (A: MSAL.NET sends them together).
- `offline_access` as the only scope gives the unmodelled response, because no source says what Entra ID grants for it (A).
- A slash can be part of the resource and of the name. The longest identifier of an API that leaves the name of one of its scopes wins (A).
- A requested resource scope without a grant gives 65001 (O C10). At the token endpoint, an OIDC scope without a grant is dropped instead (A: MSAL adds these scopes to every user grant). A pre-authorized client needs no grant (D OBO). A consent beyond the limit of directory objects gives an error page of the emulator and grants nothing.
- The token carries every scope granted to the client for this user and resource, and the returned `scope` says the same (D BRK says that it can. "Every" is A).
- In a user grant, `{own Application ID URI}/.default` gives 90009 (D ERR, A for OBO).
- `{own client ID}/.default` gives an access token for the client itself (A). This departs from the only source that names the kind of token: D SC says that such a request returns an ID token rather than an access token, also in the code flow. The text of 90009 says that the form with a GUID is supported, and names no kind of token. Section 13 gives the reason for the choice.
- The request follows the rules for `.default` of any other API at the authorize endpoint and in the code, refresh, and On-Behalf-Of grants (A). The consent page at the authorize endpoint is documented for this case (D SC). At the token endpoint, a client without a grant or a pre-authorization for itself gets 65001 (A). `aud` names the client, `scp` holds the granted scopes, and `scope` echoes `{own client ID}/.default` (A).
- The documentation lists another code for a token for itself, 90008 (`TokenForItselfRequiresGraphPermission`): "The user or administrator hasn't consented to use the application. At the minimum, the application requires access to Microsoft Entra ID by specifying the sign-in and read user profile permission." (D ERR). The emulator never gives it, and keeps 65001 as an assumption against it, because no source shows a response with 90008. One possible reading is that such a token needs the sign-in permission of Microsoft Graph, and not a grant of the client for itself. No source confirms that reading.
- 90008, 90009, and this rule concern `.default` only. A named scope of the client itself follows the rules for any API (A).
- A `scope` that is present but empty, or has only spaces, gives 28003 at code redemption (O C2). In other grants it counts as absent.

### 6.6. Grants

| Grant and parameter | Rule | When wrong | Evidence |
| --- | --- | --- | --- |
| `authorization_code`: `code` | Required. Issued to this client. | Absent: 900144. Malformed: 9002313. Unknown, or of another client: 70000. Used: 54005. Expired: 70008. | D AC, O LV17, C9, C11, C12. "Another client" is A. |
| `redirect_uri` | Required. Equal to the one in the authorize request. | 500112 | D AC, O C14 |
| `code_verifier` | Required if a challenge was sent | Wrong, absent, or unexpected: 501481 | O C6. The last two are A. |
| `scope` | Optional. One resource, plus OIDC scopes. When absent, the first resource of the authorize request. | Several resources: 28000 | D AC, O C1. The default is A. |
| `refresh_token`: `refresh_token` | Required. Issued to this client in this tenant. | Absent: 900144. Unknown, or of another client or tenant: 70000. | D AC, O C11. The last two are A. |
| | At most 90 days old, not revoked, its user enabled, and the user assigned if the client requires assignment | 700082, 50173, 50057, 50105 | D RT, O C18, D ERR, O C3. The check of the assignment is A. |
| `scope` | Optional. Any resource with a grant. The first one counts if there are several. When absent, the original scopes. | 65001, 500011, 70011 | D AC, RT |
| `client_credentials`: `scope` | Required. Exactly one `{resource}/.default`, plus OIDC scopes, which have no effect. | Absent: 90014. Without `/.default`: 1002012. Several: 70011. Unknown resource: 500011. | D CC, O LV16, C19, C13. 70011 is A, and so are the OIDC scopes: MSAL Go v1.10.1 adds them to every such request (`addScopeQueryParam`). |

- A code is malformed when it lacks the length or the characters of a code that the emulator issues (A: LV17 shows the error and not the rule).
- The emulator keeps a limited number of codes and of refresh tokens. The one that was issued first is forgotten at the limit and is then unknown, so it gives 70000 (Section 13 of `docs/design/architecture.md`).
- A deleted application counts as unknown at every endpoint. Its codes and refresh tokens work again after a restore, unless they have expired, and the permanent delete forgets them (A).
- Only a successful redemption uses up a code, and reuse revokes no issued token (A: no source).
- Known deviation: Entra ID answers 700005 to a code of another tenant (D ERR). Tenants share no state here, so the emulator does not know such a code and answers 70000.
- Every use returns a new refresh token, and the old one keeps working (D RT). The new one has its own 90 days (A: only single-page applications carry the old expiry over, D RT). Revoking the sessions of a user ends every refresh token issued before that moment (D RT). It also ends the browser sessions of the user, and a code that is not yet redeemed gives 50173 too (A).
- The checks of a refresh token run in the order of the table, so an expired token gives 700082 also after a revocation (A). A deleted user gives 50057 until the permanent delete, after which the token is unknown (A).
- A code that is not yet redeemed still works after its user loses the assignment that the client requires (A).
- A refresh adds the claim `xms_cc` only if it declares the client capability `cp1` itself. A code also carries the declaration of its authorize request (A).
- An ID token from a refresh has no `nonce`, and `auth_time` still names the sign-in (A: OpenID Connect Core, Section 12.2).
- New tokens keep the `sid` of the session (D SID). A refresh token is an opaque string of at least 100 characters (A).
- With client credentials, a client without an app role gets a token without `roles` (D CC). If the resource requires assignment, a client without any assignment gets 501051 instead (D EXPOSE), and the default app role counts as one and gives no `roles` (A). 65001 does not occur, because the app role assignment is the consent (A).

## 7. On-Behalf-Of

This grant has the `grant_type` `urn:ietf:params:oauth:grant-type:jwt-bearer` at the token endpoint (D OBO).

| Parameter | Rule | When wrong | Evidence |
| --- | --- | --- | --- |
| `requested_token_use` | `on_behalf_of` | Absent: 900144. Other: 90023. | D OBO. The errors are A. |
| `assertion` | A user's access token for the calling application, version 1.0 or 2.0 | Absent: 900144. Otherwise as below. | D OBO. Accepting both versions is A: published examples use each. |
| `scope` | Required. One resource, plus OIDC scopes. | Absent: 90014. Several resources: 70011. | D OBO. The errors are A: 90014 follows client credentials. |
| `requested_token_type` | Absent, or `urn:ietf:params:oauth:token-type:access_token` | For `saml2`: unmodelled response. Other: 90023. | D OBO for `saml2`. The rest is A. |

The three required parameters have to be present, in the order of this table, before any value counts (A). The client needs a credential, and the header `Origin` has no effect (A: Section 6.2 names codes and refresh tokens only).

The assertion is checked in this order (A):

| Check | When it fails | Evidence |
| --- | --- | --- |
| It is a well-formed JWT | 50027 | D ERR |
| It is no ID token, which has neither `appid` nor `azp` | 240002 | D LOOKUP, O C40. The test on claims is A. |
| Its key is published, its signature is valid, and `iss` and `tid` are of this tenant | 50013 | D LOOKUP. The issuer rule is A. |
| It has a user, so it contains `scp` | 7000114 | O C41. The test on `scp` is A. |
| `aud` is the client ID or an Application ID URI of the caller, with or without a trailing slash | 500131 | O C38, D ATREF |
| `exp` is in the future by the emulated clock, with no tolerance | 500133 | O C39: refused 0.18 s late |
| `nbf` is absent or in the past | 500133 | A: the message speaks of the valid time range |
| The user exists and is enabled | 50057 | A: as for a refresh token |
| If the caller requires an assignment, the user has one | 50105 | A: as for a refresh token |
| The resource exists and is enabled, and each resource scope has a grant (Section 6.5) | 500011, 500014, 65001 | O C13, C10. Neither capture is confirmed as OBO. |

- The user is the one in `oid`. A version 2.0 token without the scope `profile` has no `oid`, so its user is the one whose pairwise `sub` for the caller the token has (A).
- Revoking the sessions of the user leaves an assertion valid until it expires, as at UserInfo (A). A refresh token from the exchange counts as issued after that revocation (A).
- An access token that an agent identity has for a user is an assertion like any other (A).
- Known deviation: `{token_audience}` in the message of 500131 repeats `aud` only if it names an API of the tenant, and is `unknown` otherwise. The value comes from the token that the caller sent, and no other part of a token reaches an error.

The new token has these values:

- `aud`, `scp`, and `roles` are the next API, the user's grants to the caller for it, and the user's app roles on it (D OBO).
- `appid` or `azp`, and `appidacr` or `azpacr`, are the caller and its credential type (A: the definition of the claims, D ATREF).
- `oid`, `tid`, `amr`, and `acr` are copied (A: the user stays the principal, D OBO). `oid` is always present, even without the scope `profile` or when the assertion lacks it (A). `sub`, `uti`, `iat`, and `nbf` are new, under Section 10 (A).
- `sid` is copied by default, because tokens of one session share it (A: no source mentions OBO). The tenant property `oboCopySid` turns this off, and each exchange then gets a new `sid` (A). An assertion without `sid` also gets a new one (A).
- If the assertion lacks `amr` or `ipaddr`, they come from the session named by `sid` while it exists. After that, `amr` comes from the user's settings, and `ipaddr` is absent (A). The session of another user does not count (A). Without `acr`, the value is `1` (A).
- An `amr`, `acr`, `sid`, or `ipaddr` that is unreadable counts as absent (A). This includes an `amr` that is empty, or that has more than 16 methods or 1,024 bytes, and an `acr` other than `0` and `1`. A refresh token keeps these values, so the limit bounds its size.
- `exp` follows Section 10.2, and the assertion does not limit it (A: no source states a limit). The tenant property `oboCapExpiry`, off by default, ends the token 1 to 2 s before the assertion instead. If that leaves no lifetime, the result is 500133.
- No source settles either behaviour, so an application that relies on one needs tests with both values of its property.
- A refresh token is returned only with `offline_access` (D OBO). It belongs to the caller, and the assertion does not limit it (A). A chain can have any number of hops (A: no source gives a limit).

## 8. UserInfo

`GET` or `POST /oidc/userinfo` takes an access token for Microsoft Graph in the `Authorization: Bearer` header. Any other method gives 405, as in Section 5.1.

The body has the string fields `sub`, `name`, `family_name`, `given_name`, and `email`, in this order, and no setting changes them (D UI). `sub` equals `sub` in the ID token of the same client (A: OpenID Connect Core, Section 5.3.2).

The names need the scope `profile`, `email` needs `email`, and a field without a value is absent (A). Known deviation: `picture` is documented and omitted, because phase one has no photo endpoint.

A token that is absent, expired, not valid yet by its `nbf`, wrongly signed, from another issuer, for another audience, without the scope `openid`, of a client without a service principal, or of a user who is disabled or deleted gives 401 with `WWW-Authenticate: Bearer` and the body `{"error":{"code":"InvalidAuthenticationToken","message":"{text}","innerError":{"date":"{time}","request-id":"{guid}","client-request-id":"{guid}"}}}`. The code is O C55, and the rest is A.

The issuer has to be the one that the tenant puts into a version 1.0 token, because every token for Microsoft Graph has that version. A change of `v1Issuer` therefore ends the Microsoft Graph tokens from before the change at this endpoint.

The user is the one in `oid`, or else the one with the pairwise `sub`, as at Microsoft Graph (A).

A token without `nbf` is accepted (A: RFC 7519, Section 4.1.5, makes the claim optional). `exp` and `nbf` can have a fraction (A: RFC 7519, Section 2, permits it in a NumericDate).

The path names no tenant, so the claim `tid` of the token does. A token without a tenant that exists is refused in the same way. Revoking the sessions of a user leaves an access token valid until it expires (A).

Known deviation: with continuous access evaluation, an API can reject an access token before it expires (A). The emulator offers this only as an injected fault, as Section 11 of `docs/design/architecture.md` says. At this endpoint, the fault sets a `status` and cannot return a claims challenge.

## 9. Logout

`GET` or `POST /{tenant}/oauth2/v2.0/logout` ends the browser session (D OIDC). Refresh tokens stay valid (A). The parameters of a POST come from its body and not from the query. A body that is no form gives 9002313 and ends nothing. A POST without a body is accepted, also in chunks (A).

The session also ends when the response is no redirect. The sessions of the browser with other tenants stay (A).

Known deviation: discovery advertises front-channel logout, as the real document does (O LV1), and the emulator does not perform it. It has no setting for the logout URL of an application, and the signed-out page calls no application.

- `post_logout_redirect_uri`: If it matches a redirect URI of any application of the tenant and a session is active, the response is a 302 to it. Otherwise a signed-out page with status 200 stays open (D OIDC, JLOGOUT. "Any application" and both statuses are A).
- `state`: Added to the query of that redirect (A: OpenID Connect RP-Initiated Logout). A URI without a path then gets a `/` before the query, as Section 5.4 says. Without `state`, the redirect goes to the URI as it was sent (A).
- `logout_hint`: The `login_hint` claim of an ID token, which selects the session, and not a user principal name (D OIDC). If it is not the claim of the user who is signed in, the session stays, and a page with status 200 says so (A). A session whose user is deleted ends with any hint (A).
- `id_token_hint`: Accepted and deliberately ignored (A: MSAL.js can send it, and the documentation does not list it).

## 10. Tokens

### 10.1. Version

`api.requestedAccessTokenVersion` of the resource decides the version of an access token. Absent or `1` gives 1.0, and `2` gives 2.0. The endpoint has no influence (D API). An ID token has the version of the endpoint (D IDT), so every ID token of phase one is 2.0. The header has `typ` (`JWT`), `alg` (`RS256`), `x5t` in a 1.0 access token only, and `kid`, in this order (A). `x5t` has the value of `kid` (D ATREF).

An access token for Microsoft Graph also has the header `nonce`, after `typ` (A), and an API cannot validate its signature in the normal way (D AT, O C54). The emulator signs a header whose `nonce` is the base64url SHA-256 of the value that it sends (A: NONCE describes this transformation). An API that validates Graph tokens by mistake then fails in a test, as it does in production.

### 10.2. Lifetimes

- In every token, `iat` = `nbf` = now - 300, where now is the emulated clock (O C44, C45).
- In an access token, `exp` = now + `expires_in`, which is random from 3,600 to 5,400 s (D AT for the range). The formula is O C44, where `exp - iat` is 3,900 s for one hour. `accessTokenLifetimeSeconds` of the resource sets an exact value, within the range of a policy in Entra ID (D CTL).
- In an ID token, `exp` = now + 3,600 (D IDT).

### 10.3. Access Token Claims

| Claim | 1.0 delegated | 2.0 delegated | 1.0 app-only | 2.0 app-only | Value | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| `aud` | Yes | Yes | Yes | Yes | 1.0: the URI or GUID as requested. 2.0: the client ID of the resource. | D ATREF, OPT |
| `iss` | Yes | Yes | Yes | Yes | 1.0: `https://sts.windows.net/{tid}/`, unless the tenant sets `v1Issuer`. 2.0: `{base}/{tid}/v2.0`. | D ATREF |
| `iat`, `nbf`, `exp` | Yes | Yes | Yes | Yes | Numbers | O C44 |
| `acr` | Yes | No | No | No | `"1"` | D ATREF. The value is A. |
| `aio`, `rh`, `uti` | Yes | Yes | Yes | Yes | Opaque strings. `uti` is unique and has 22 base64url characters. | D ATREF. The format is A. |
| `amr` | Yes | No | No | No | Array from the user's settings, by default `["pwd"]` | D OPT. The default is A. |
| `appid`, `appidacr` | Yes | No | Yes | No | Client ID, and `"0"` public, `"1"` secret, or `"2"` certificate | D ATREF |
| `azp`, `azpacr` | No | Yes | No | Yes | As in the row above | D ATREF |
| `email` | Optional | Optional | No | No | The user's `mail`, absent when there is none | D OPT. The source `mail` is A. |
| `family_name`, `given_name`, `ipaddr`, `upn` | Yes | Optional | No | No | Left out without a value. `ipaddr` is the address of the sign-in. | D OPT |
| `groups` | Setting | Setting | No | No | Section 10.6 | D FED, ATREF |
| `idp` | No | No | Yes | No | Equal to `iss`. For a member, absence means `iss`. | D ATREF, O C46, C48 |
| `idtyp` | Optional | Optional | Optional | Optional | `app`. `user` needs `include_user_token`. | D OPT, O C47 |
| `name` | Yes | `profile` | No | No | Display name | D ATREF. Presence in 1.0 is A. |
| `oid` | Yes | `profile`, or issued through OBO | Yes | Yes | Object ID of the user or the service principal | D ATREF. Section 7 for OBO. |
| `preferred_username` | No | `profile` | No | No | User principal name | D IDREF |
| `roles` | Assigned | Assigned | Assigned | Assigned | Array of app role values, absent when empty | D ATREF, O C48 |
| `scp` | Yes | Yes | No | No | Short names with spaces. OIDC scopes only for Graph. | D ATREF. The Graph rule is A. |
| `sid` | Yes | Yes | No | No | GUID of the session | D ATREF, SID |
| `sub`, `tid` | Yes | Yes | Yes | Yes | Section 10.5, and `{tid}` | D ATREF. `tid` without `profile` is A. |
| `unique_name` | Yes | No | No | No | User principal name | D IDREF. The value is A. |
| `ver` | `"1.0"` | `"2.0"` | `"1.0"` | `"2.0"` | String | D ATREF |
| `xms_cc` | Optional | Optional | Optional | Optional | `["cp1"]`, only when the client also requests it | D CLM |
| `xms_edov` | Optional | Optional | No | No | `true`, only together with `email` | Section 10.8.6 |
| `extn.{name}` | Optional | Optional | No | No | Array with the value of a directory extension | Section 10.8.2 |
| Mapped claims | Policy | Policy | Constants | Constants | Text | Sections 10.8.3 and 10.8.8 |

- "Policy" means that the claims mapping policy of the resource names the claim. An app-only token has only the constants of the policy.
- "Optional" means that the resource lists the claim in `optionalClaims.accessToken`. The settings of the client have no effect on an access token (D OPTC). "`profile`" means that the client was granted this scope (D ATREF. Applying it to every resource is A).
- Known deviation: `xms_ftd` was seen in captures (O C48), and no source explains it. `onprem_sid`, `pwd_exp`, `pwd_url`, and `in_corp` are documented for 1.0 (D OPT), and the user object holds no such data. The emulator omits all five.

### 10.4. ID Token Claims

| Claim, version 2.0 | Present | Value | Evidence |
| --- | --- | --- | --- |
| `aud`, `iss`, `tid`, `ver` | Always | Client ID, `{base}/{tid}/v2.0`, `{tid}`, `"2.0"` | D IDREF |
| `iat`, `nbf`, `exp`, `sub` | Always | Sections 10.2 and 10.5 | D IDREF, O C45 |
| `aio`, `rh`, `uti` | Always | Opaque strings | D IDREF |
| `name`, `oid`, `preferred_username` | `profile` | As in Section 10.3 | D IDREF |
| `email` | `email` scope, or optional | The user's address, absent when there is none | D IDREF |
| `nonce` | If sent to the authorize endpoint, but not after a refresh | Unchanged | D IDREF. Absence after a refresh is A. |
| `groups`, `roles` | Setting of the client, or assigned on it | Section 10.6, and the user's app roles | D FED, ATREF |
| `auth_time` | Optional, or with `max_age` | Time of the sign-in | O C45 |
| `sid`, `login_hint` | Optional | Session GUID, and an opaque string | D OPT, OIDC. Absence by default is A. |
| `given_name`, `family_name`, `upn`, `ipaddr` | Optional | As in Section 10.3 | D OPT |
| `xms_edov`, `extn.{name}` | Optional | As in Section 10.3 | Sections 10.8.6 and 10.8.2 |
| Mapped claims | Policy of the client | Text | Section 10.8.3 |

"Optional" means that the client lists the claim in `optionalClaims.idToken`. `c_hash` and `at_hash` are absent, because only tokens from the authorize endpoint have them (D IDREF). The control API rejects any optional claim that is not in these two tables, and any additional property except `include_user_token`, which it accepts only on `idtyp` in an access token (a design choice, because the property would have no effect elsewhere).

### 10.5. Subject

In an app-only token, `sub` equals `oid` (D VERIFY, O C46, C47). In an ID token it is pairwise for the client (D IDREF). In a delegated access token it is pairwise for the resource (A: the page says only "a particular application ID", D ATREF). The real derivation is not public. The emulator uses the base64url SHA-256 of a tenant secret, `oid`, and the client ID, which has 43 characters (A).

### 10.6. Groups

`groupMembershipClaims` of the resource applies to access tokens, and that of the client applies to ID tokens (D OPTC, FED). `None` gives no claim. `SecurityGroup` and `All` both give `groups` with security groups, because directory roles and distribution lists are in phase two. The control API rejects `DirectoryRole` for the same reason. `ApplicationGroup` gives `groups` with the groups assigned to the application, for direct members only.

`groups` lists object IDs and includes nested groups except for `ApplicationGroup` (D FED). App-only tokens have no `groups` (D OPTC), and neither has a token of a user without a group to show (A). The control API rejects name formats such as `sam_account_name`, and `emit_as_roles`.

Above 200 groups, the claims `{"_claim_names":{"groups":"src1"},"_claim_sources":{"src1":{"endpoint":"https://graph.windows.net/{tid}/users/{oid}/getMemberObjects"}}}` replace `groups`, serialized without spaces (D ATREF, O C49). The endpoint names the retired Azure AD Graph, as real tokens do. The limit also applies to `ApplicationGroup` (A).

### 10.7. Agent Identities

A token of an agent identity has the claims of Section 10.3 and these (D AGC). In phase one, a test obtains it only through token minting, because the real flow uses `fmi_path`.

| Claim, always a string | Autonomous | On behalf of a user | Agent's own user account |
| --- | --- | --- | --- |
| `idtyp` | `app` | `user` | `user` |
| `xms_par_app_azp` | Client ID of the blueprint | The same | The same |
| `xms_act_fct` | `11` | `11` | `11` |
| `xms_sub_fct` | `11` | Absent | `13` |
| `xms_idrel` | `7` | `1` | Absent |

The client ID in `appid` or `azp` is that of the agent identity, and `appidacr` or `azpacr` is `"2"` (A: the agent flows authenticate with an assertion). In an autonomous token, `oid` and `sub` are the object ID of the agent identity (A: by analogy with a service principal). In both kinds of token for a user, `oid` is the object ID of the user, also without the scope `profile` (A: the agent flows issue these tokens through OBO, for which Section 10.3 includes `oid`).

"Absent" is A, because the page states no value. The same holds for `xms_tnt_fct`, which is always absent. The last three claims can hold several numbers with spaces between them, in any order, and Microsoft's samples contain numbers that no page explains (D AGC).

### 10.8. Custom Claims

This section specifies the custom claims of item 17 in `docs/design/roadmap.md`. A test can add three kinds of claims to the tokens of an application:

| Kind | Configured in | Claim | Needs `api.acceptMappedClaims` |
| --- | --- | --- | --- |
| Directory extension of a user | `optionalClaims` of the application | `extn.{name}` | No (A: no page that was read names the condition for this kind) |
| Mapped claim | A claims mapping policy on the service principal | The name in `JwtClaimType` | Yes |
| `xms_edov` | `optionalClaims` of the application | `xms_edov` | No (A, for the same reason) |

An access token follows the settings of the resource, and an ID token follows those of the client:

- For `optionalClaims`, this is D OPTC.
- For a policy, the resource is D CMPH. The client is A, because the only explicit statement is about custom claims providers (CCP).

An application with none of these settings gets only the claims of Sections 10.3 to 10.7, and the checks of Section 10.8.7 do not apply to it.

#### 10.8.1. Configuration

The seed file and the control API accept the same fields. This seed adds claims of each kind to the access tokens for `Orders API`:

```json
{"tenants": [{
  "domains": ["alpha.test"],
  "users": [
    {"userPrincipalName": "ada@alpha.test", "displayName": "Ada Example", "mail": "ada@alpha.test", "employeeId": "1001",
     "extension_66666666777788889999aaaaaaaaaaaa_costCentre": "4711"}],
  "applications": [
    {"appId": "66666666-7777-8888-9999-aaaaaaaaaaaa", "displayName": "Orders API",
     "identifierUris": ["api://orders"],
     "api": {"requestedAccessTokenVersion": 2, "acceptMappedClaims": true, "oauth2PermissionScopes": [{"value": "read"}]},
     "optionalClaims": {"accessToken": [
       {"name": "email"}, {"name": "xms_edov"},
       {"name": "extension_66666666777788889999aaaaaaaaaaaa_costCentre", "source": "user"}]}}],
  "servicePrincipals": [
    {"appId": "66666666-7777-8888-9999-aaaaaaaaaaaa",
     "claimsMappingPolicies": [{
       "displayName": "Orders claims",
       "definition": ["{\"ClaimsMappingPolicy\":{\"Version\":1,\"IncludeBasicClaimSet\":\"true\",\"ClaimsSchema\":[{\"Source\":\"user\",\"ID\":\"employeeid\",\"JwtClaimType\":\"employee\"},{\"Value\":\"north\",\"JwtClaimType\":\"region\"}]}}"]}]}]
}]}
```

A delegated access token of Ada for this API then also has these claims:

```json
{"email": "ada@alpha.test", "xms_edov": true, "extn.costCentre": ["4711"], "employee": "1001", "region": "north"}
```

| Object | New field | Value | Default |
| --- | --- | --- | --- |
| User | `extension_{appId}_{name}` | Text | Absent |
| Application | `api.acceptMappedClaims` | Boolean | `false` |
| Application, entry of `optionalClaims` | `source` | `user` or `null` | `null` |
| Application, entry of `optionalClaims` | `essential` | Boolean | `false` |
| Service principal | `claimsMappingPolicies` | List with at most one policy | Empty |

- The names are those of Microsoft Graph (D EXTP, CMPH, OPTC, CMPA). `null` restores the default, and an update without the field changes nothing, as for every other property.
- A response always shows `api.acceptMappedClaims` and `claimsMappingPolicies`. It shows an extension property only if the user has a value, `source` only if it is `user`, and `essential` only if it is `true`. A client can send a response back.
- `essential` is accepted on every entry and changes no token (A: no source recorded here says what it changes). Microsoft's example has it (D OPTC), so a copied entry works.

#### 10.8.2. Directory Extensions

A user holds the value of an extension in a property such as `extension_66666666777788889999aaaaaaaaaaaa_costCentre`. The middle part is the client ID of the application that defines the extension, without hyphens (D EXTP).

The control API checks the property of a user:

- `{appId}` is 32 hexadecimal digits in lowercase. `{name}` is 1 to 64 characters from `A-Z a-z 0-9 _` and is compared with case (a design choice, because no source recorded here gives the rule).
- The value is a text. An empty text counts as absent. Any other JSON type is an error, because no source shows the claim of a Boolean, a number, or a list.
- Section 13 of `docs/design/architecture.md` limits the number of these properties and the length of a value.
- A name that starts with `extension_` and breaks these rules is an error that names the form `extension_{appId}_{name}`, also in `optionalClaims`. Every other unknown field is an error too.

Known deviation: the emulator has no `extensionProperties`, by which an application registers an extension in Entra ID (D EXTP). The application in the name of a user's property therefore does not have to exist, and a misspelled `{name}` gives no error. The token then lacks the claim.

An entry in `optionalClaims.accessToken` or `optionalClaims.idToken` requests the extension by its full name:

- `source` has to be `user` (D OPTC, EXT: only the extensions of users become claims). On an entry for any other claim, only `null` is accepted.
- `{appId}` has to be the client ID of the application itself. An extension of another application needs a claims mapping policy (D EXT). That the control API refuses such an entry is A.
- An application can name at most 10 different extensions in both lists together (D OPTC for 10. Counting a name in both lists once is A).
- `additionalProperties` has to be empty, as for every claim except `idtyp`.

The claim follows these rules:

| Case | Result | Evidence |
| --- | --- | --- |
| Name | `extn.{name}`, without the client ID | D OPTC |
| Value | An array with the one text, such as `["4711"]` | O C57, C58, for an attribute that is a text. That it holds for each token version and for ID tokens is A. |
| User without a value | No claim | A: D ATREF says that a claim is present only if a value exists, and no token shows it for an extension |
| App-only token | No claim | A: D EXT names users only |

#### 10.8.3. Claims Mapping Policy

A service principal has at most one policy, in `claimsMappingPolicies`. A second one is an error, because no source recorded here says how two policies combine (A). The service principal of Microsoft Graph accepts none (a design choice).

Known deviation: in Entra ID, a policy is an object of its own, and a reference assigns it to a service principal (D CMPA). The emulator stores it in the service principal, so it has no `id` and is not shared.

| Field of a policy | Rule |
| --- | --- |
| `displayName` | Optional text. A response shows it, and it has no other effect. |
| `definition` | Required. A list with one text (D CMP), which holds the JSON object below. A response returns the text unchanged. |

Section 13 of `docs/design/architecture.md` limits the size of the definition, the number of entries in `ClaimsSchema`, and the length of a constant.

The JSON object has the one field `ClaimsMappingPolicy`, an object with these fields. Field names are compared with case (A):

| Field | Rule | Evidence |
| --- | --- | --- |
| `Version` | Required, the number 1 | D CMP. The refusal of others is A. |
| `IncludeBasicClaimSet` | Required. The text `"true"` without regard to case, or the Boolean `true` | D CMP for the text. The other forms are A. Section 10.8.4 covers `false`. |
| `ClaimsSchema` | Required. A list, which can be empty | D CMP, which also gives the limit of 50 entries. The empty list is A. |
| `ClaimsTransformation`, `ClaimsTransformations` | Refused, also when empty, with the reason `claims transformations are not emulated` | D CMP and CMPS, which spell the name differently |
| `GroupFilter`, `issuerWithApplicationId`, `audienceOverride` | Refused like any unknown field | D MAPR for the fields, which the emulator does not support |

An entry of `ClaimsSchema` has one source and one name:

| Fields | Value of the claim | Evidence |
| --- | --- | --- |
| `Source` with `user`, and `ID` | The attribute of the user, as a text | D MAPR. The JSON type is A. |
| `Source` with `user`, and `ExtensionID` | The extension property with this full name, of any application, as a text | D MAPR, EXT. The JSON type is A. |
| `Value` | This constant, a text that is not empty | D MAPR for a static value. The JSON type is A, and the refusal of an empty text is a design choice. |
| `JwtClaimType`, required beside each of these | The name of the claim, without a prefix | D MAPR. That it is required is A. |
| `SamlClaimType`, optional beside each of these | None. A text that is accepted and ignored. | A: the emulator issues no SAML token |

MAPR documents these names for `ID` with the source `user`. They are compared without case (A):

| `ID` | Result |
| --- | --- |
| `city`, `companyname`, `country`, `department`, `displayname`, `employeeid`, `givenname`, `jobtitle`, `mail`, `mailnickname`, `mobilephone`, `officelocation`, `postalcode`, `preferredlanguage`, `state`, `streetaddress`, `surname`, `userprincipalname`, `usertype` | The property of the user with this name |
| `objectid` | The `id` of the user |
| `telephonenumber`, `othermail` | The first entry of `businessPhones` or `otherMails`. That a list gives only one value is D MAPR. That it is the first is A. |
| `accountenabled` | `true` or `false`, as a text (A) |
| `createddatetime` | `createdDateTime`, as a text in the form that a response of the control API shows (A) |
| `assignedroles`, `consentprovidedforminor`, `creationtype`, `dnsdomainname`, `extensionattribute1` to `extensionattribute15`, `facsimiletelephonenumber`, `lastpasswordchangedatetime`, `netbiosname`, `onpremisesdomainname`, `onpremisesecurityidentifier`, `onpremisesimmutableid`, `onpremisessamaccountname`, `onpremisessyncenabled`, `onpremisesuserprincipalname`, `preferreddatalocation`, `proxyaddresses` | Refused with the reason `the attribute is not emulated`, because the user object does not hold it |
| Any other name | Refused as unknown (A) |

These rules apply to every entry:

- Any other `Source` is an error, because only `user` is emulated. The others are `application`, `resource`, `audience`, `company`, and `transformation` (D MAPR), and `CustomClaimsProvider` (D CCP), which comes later.
- An entry that mixes two sources, lacks one, or has an unknown field is an error. `TransformationID` and `SAMLNameForm` count as unknown.
- `ExtensionID` follows the rules for the name in Section 10.8.2. The application in it does not have to exist (a design choice).
- `JwtClaimType` has 1 to 256 printable ASCII characters without a space (a design choice). Two entries with the same name are an error (A).
- An attribute without a value gives no claim (A: the rule of D ATREF).

Every error here has HTTP status 400 with the code `invalidRequest` and names the field, such as `claimsMappingPolicies[0].definition[0].ClaimsMappingPolicy.ClaimsSchema[1].JwtClaimType`. It never repeats a value.

#### 10.8.4. Basic Claim Set

With `true`, the token keeps all its other claims (D MAPR).

With `false`, Entra ID leaves out the basic claims, except those that `ClaimsSchema` adds (D MAPR). The page does not say which claims the basic set contains. A guess could remove a claim that the real service sends, so the control API refuses `false`, as a text or as a Boolean, with the reason `the omission of the basic claim set is not emulated`. This is a known deviation.

#### 10.8.5. Restricted Claims

A `JwtClaimType` cannot be a restricted claim (D MAPR). The control API refuses every name that starts with `xms_` or `extn.`, and each name of this list (D MAPR). It compares them without case (a design choice). The first entry is a single dot.

```text
. _claim_names _claim_sources aai access_token account_type acct acr acrs actor actortoken ageGroup aio
altsecid amr app_chain app_displayname app_res appctx appctxsender appid appidacr assertion at_hash aud
auth_data auth_time authorization_code azp azpacr bk_claim bk_enclave bk_pub brk_client_id brk_redirect_uri
c_hash ca_enf ca_policy_result capolids capolids_latebind cc cert_token_use child_client_id
child_redirect_uri client_id client_ip cloud_graph_host_name cloud_instance_host_name cloud_instance_name
CloudAssignedMdmId cnf code controls controls_auds credential_keys csr csr_type ctry deviceid dns_names
domain_dns_name domain_netbios_name e_exp email endpoint enfpolids exp expires_on fido_auth_data fido_ver
fwd fwd_appidacr grant_type graph group_sids groups hasgroups hash_alg haswids home_oid home_puid home_tid
iat identityprovider idp idtyp in_corp instance inviteTicket ipaddr isbrowserhostedapp iss isViral jwk
key_id key_type login_hint mam_compliance_url mam_enrollment_url mam_terms_of_use_url mdm_compliance_url
mdm_enrollment_url mdm_terms_of_use_url msgraph_host msproxy nameid nbf netbios_name nickname nonce oid
on_prem_id onprem_sam_account_name onprem_sid openid2_id origin_header password platf polids pop_jwk
preferred_username previous_refresh_token primary_sid prov_data puid pwd_exp pwd_url rdp_bt redirect_uri
refresh_token refresh_token_issued_on refreshtoken request_nonce resource rh role roles rp_id rt_type scope
scp secaud sid signature signin_state source_anchor src1 src2 sub target_deviceid tbid tbidv2 tenant_ctry
tenant_display_name tenant_id tenant_region_scope tenant_region_sub_scope thumbnail_photo tid
tokenAutologonEnabled trustedfordelegation ttr unique_name upn user_agent user_setting_sync_url username uti
ver verified_primary_email verified_secondary_email vnet vsm_binding_key wamcompat_client_info
wamcompat_id_token wamcompat_scopes wids win_ver x5c_ca xcb2b_rclient xcb2b_rcloud xcb2b_rtenant ztdid
```

- `name`, `given_name`, and `family_name` are not restricted, so a policy can map them. Microsoft's example maps an attribute to `name` (D CMP).
- Every other claim that the emulator issues today is on the list or has one of the prefixes. If it later issues one to which neither applies, the control API refuses that name too (A).
- The refusal by the control API is A. No source says whether Entra ID refuses the policy or drops the claim.
- `SamlClaimType` is not compared with the restricted SAML claims of MAPR, because it has no effect.

#### 10.8.6. Email Domain Owner Verified

`xms_edov` can be listed in `optionalClaims.accessToken` and `optionalClaims.idToken` (D OPT, which gives the token type as JWT and does not distinguish the two). It tells whether the owner of the user's email domain has been verified.

- The token has `xms_edov` only if it also has `email` (D OPT). In an access token, `email` needs its own entry. In an ID token, the scope `email` is enough. An application that lists `xms_edov` without `email` gets no error (A).
- The domain is verified if the part of `mail` after the last `@` equals a domain of the tenant, compared without case. D OPT requires a domain that belongs to the user's tenant and is verified there. That a subdomain does not count is A.
- The value is the Boolean `true` (D OPT, O C59 for a member of a tenant). Two sources also saw the text `"1"` (C59, C60), which C59 ties to personal accounts. The emulator has no such accounts.
- When the domain is not verified, the claim is absent (A). C65 reports `false` without a token.

The emulator treats every entry in `domains` of a tenant as verified (a design choice). `email` stays in the token when its domain is not verified, because Entra ID keeps such an address by default for an application of a single tenant (D BRK). `authenticationBehaviors`, which can change this, is an unknown field.

#### 10.8.7. Conditions for a Policy

Two checks apply when a token follows the settings of an application whose service principal has a policy, even one with an empty `ClaimsSchema` (A):

| Order | Condition | When it fails | Evidence |
| --- | --- | --- | --- |
| 1 | `api.acceptMappedClaims` of the application is `true` | 50146 | D MAPJ |
| 2 | The audience is the client ID of the application, or an Application ID URI on a verified domain | 501461 | D ERR. MAPJ names only the domain. |

The second check reads the value that `aud` will have:

- A version 2.0 access token and an ID token have the client ID as `aud`, so they always pass (A: this follows from the text of 501461, and no page says it).
- In a version 1.0 access token, `aud` is the resource as requested. The client ID passes. A URI passes if its host is a domain of the tenant or a subdomain of one, compared without case. The host is the text between the `://` directly after the scheme and the next `/`, `?`, or `#`, without a port. A URI fails if it has no `://` there, if its port is not a number from 1 to 65535, or if this text is not a DNS name, for example because it has user information, a backslash, or a percent-encoding. That a subdomain passes, and that the host is read in this way, is A: no source says how Entra ID reads the host.
- `api://alpha.test/orders` and `https://orders.alpha.test` therefore pass in a tenant with the domain `alpha.test`. `api://orders` and `api://{client ID}` fail.

An app-specific signing key is the documented alternative to `api.acceptMappedClaims` (D MAPJ). The emulator does not support it, so this property is the only way to satisfy the first check. This is a known deviation. No field configures such a key, and `appid` in the requests of Sections 4.1 and 4.2 has only the effect that those sections describe.

Section 11 has the values of both errors.

#### 10.8.8. Flows

The token endpoint makes these checks last in step 9 of Section 6.2, after the grant or the assignment of the client (A). It checks the access token first, with 50146 before 501461, and then the ID token if there is one. One failure fails the whole request, which then uses up no code and issues no refresh token.

| Flow | Behaviour | Evidence |
| --- | --- | --- |
| Authorize endpoint | No check. The sign-in succeeds and returns a code. | O C62 for 501461 at the token endpoint. The rest is A. |
| Authorization code | The access token follows the resource, and the ID token follows the client. | As at the start of Section 10.8 |
| Request with OIDC scopes only | The access token is for Microsoft Graph, which has no policy. The policy of the client still applies to the ID token, so 50146 is possible. | A: MAPJ names no kind of token. C64 says the same, and C63 reports a sign-in without an API scope that worked. |
| Refresh token | As for a code. The settings, the policy, and the values of the user are read at the refresh, and the refresh token stores none of them. | A |
| On-Behalf-Of | The access token follows the next API, and an ID token follows the caller. No custom claim is copied from the assertion, and a custom claim in the assertion has no effect. | A |
| Client credentials | The policy of the resource applies with both checks. The token gets the constants, and no claim from a user. | A |
| UserInfo | No change. No setting changes its fields. | D UI |
| Token minting | The token has the custom claims of its parties. The two checks do not apply, because a test asks for the token itself. `claims` in the body is applied last and can replace or remove any claim. | None: it exists only in the emulator |

#### 10.8.9. Precedence

The claims of a token are built in this order, and a later step replaces a claim of the same name:

1. The claims of Sections 10.3 to 10.6, with the optional claims and `xms_edov`.
2. The directory extensions. No other claim starts with `extn.`, so none is replaced.
3. The mapped claims.
4. For a minted token, the claims of an agent identity (Section 10.7), and then `claims` of the request.

Section 10.8.5 refuses every name of the first two steps except `name`, `given_name`, and `family_name`, so a policy can replace only these three. A mapped one is present even without the scope `profile` and without an entry in `optionalClaims` (A). If the user has no value for its attribute, the claim stays as it would be without the policy (A).

Each name occurs once in the payload. The position of a claim has no meaning.

#### 10.8.10. Effects on Other Parts

- Known deviation: a name in `optionalClaims` that Sections 10.3, 10.4, and 10.8 do not list is an error in the control API. No page says what Entra ID does. One report shows such names stored and then marked as unsupported (C61). The error makes a misspelled name visible.
- Microsoft Graph neither shows nor accepts the fields of Section 10.8.1. An extension property in `$select` or `$filter` gives `NotEmulated`, as Section 9.5 of `docs/design/graph.md` says.
- The change log names an extension property that was set, changed, or removed.

#### 10.8.11. Tests

| Test | What it proves |
| --- | --- |
| One application without the new settings, with a fixed seed | Its tokens hold the same claims as before |
| An extension in an access token of version 1.0 and of version 2.0, and in an ID token | `extn.{name}` is an array with one text and appears only in the token whose list names it |
| A user without a value, and an app-only token | The claim is absent |
| Extension of another application, `source` missing, `source` on `email`, and an eleventh extension | Each gives 400 and names the field |
| Extension properties with a bad name, a number, a list, and a text over 1 KiB | Each gives 400. So does a misspelled field such as `displayNames`. |
| Set, read, send back, and remove an extension property | The value survives, `null` removes it, and the change log names it |
| Delete and restore a user with an extension property | The property is still there |
| A user and a policy at each limit | Both are accepted, and one more extension property gives the code `limitExceeded` |
| A policy with an attribute, an extension of another application, and a constant | Each claim is a text under its `JwtClaimType`, and an attribute without a value gives none |
| Two policies, one on the client and one on the resource | The ID token has the claims of the first only, and the access token those of the second only |
| Each supported `ID`, one of them in another case, with two entries in `businessPhones` and `otherMails` | Each claim has the value in the table of Section 10.8.3 |
| `IncludeBasicClaimSet` with `"true"`, `"TRUE"`, and the Boolean `true` | Each is accepted, and the response returns the text unchanged |
| `ClaimsTransformation`, `ClaimsTransformations`, `"false"`, the Boolean `false`, another `Source`, an unknown `ID`, a second policy, 51 entries, and a repeated name | Each gives 400 and names the field |
| Each documented `ID` that is not emulated | 400 with the reason `the attribute is not emulated` |
| A definition that is truncated or is not JSON | 400 without a panic, and the error text does not repeat the input |
| Every name in the list of Section 10.8.5, which includes `.`, one name with each prefix, and `EMAIL` | Each gives 400, and `name`, `given_name`, and `family_name` are accepted |
| `name`, `given_name`, and `family_name` mapped with and without the scope `profile`, and for a user without the attribute | Section 10.8.9, with each name once in the payload |
| No `api.acceptMappedClaims` on the resource, and separately on the client | 50146 for the code, and the code works after the property is set |
| The same for a refresh, On-Behalf-Of, and client credentials | 50146 in each grant, with its body and status |
| Version 1.0 with `api://orders`, `api://{client ID}`, the client ID, a URI on the domain, one on a subdomain, and one on a domain that only ends with the same letters | 501461 for the first two and the last, and a token for the others |
| Version 1.0 with a URI that names a domain of the tenant only in its user information, its query, or its fragment, or after an encoded slash or a backslash | 501461 |
| A code for a scope of an API alone, and one for the scopes of OpenID Connect alone, with a policy of the client that fails | Tokens without an ID token for the first, and 50146 for the second |
| A policy of the resource that fails with 501461, and one of the client that fails with 50146 | 501461 |
| No grant for the scope, together with a policy that would fail | 65001 and not 50146 |
| A policy that changes between two refreshes | The second token has the new claims |
| `xms_edov` with a verified domain, another domain, a subdomain, no `mail`, and no `email` in the token | `true` in the first case, and no claim in the others |
| `xms_edov` in an ID token with the scope `email` alone | `true` |
| A minted token without `api.acceptMappedClaims`, and one whose `claims` replace a mapped claim | A token with the custom claims, and the value of the request |
| UserInfo for a user with all three kinds of claims | The same body as before |

## 11. Error Catalogue

In "Marks", the first mark covers `error` and HTTP status, and the second covers the message. Most messages come from Microsoft's lookup page (D LOOKUP) with its placeholder names. The service can send another text, as it does for 50058 and 90023, so a test asserts the code and not a message marked D. "URI" means that `error_uri` is present.

A placeholder in this table always has the same value, and each value is A. The value of `{namePhrase}` starts with a space.

| Placeholder | Fixed value |
| --- | --- |
| `{redirectTerm}` | `redirect URI` |
| `{akamsLink}` | `https://learn.microsoft.com/en-us/entra/identity-platform/reply-url` |
| `{namePhrase}` | ` named '{appName}'` |
| `{detail}` | empty |
| `{detailsPhrase}` | empty |
| `{time}` | `90.00:00:00` |
| `{state}` | `noncompliant` |

Known deviation: `{appIdentifier}` repeats the sent `client_id` only if it is a GUID, and is `unknown` otherwise. A client that exchanges its ID and its secret would otherwise find the secret in the error, and so in its own log.

At the authorize endpoint, a code with status 400 becomes a page or a redirect, as Section 5.3 says. 90002 at the token endpoint is A: the capture is from discovery, and the one report for the token endpoint shows `invalid_request` (LITELLM).

| Code | `error`, `suberror` | HTTP | Message | Marks |
| --- | --- | --- | --- | --- |
| 28000 | `invalid_request` | 400 | `Provided value for the input parameter scope is not valid because it contains more than one resource. Scope {scope} is not valid.` | O C1, status A / D LOOKUP |
| 28003 | `invalid_request` | 400 | `Provided value for the input parameter scope cannot be empty when requesting an access token using the provided authorization code. Please specify a valid scope.` | O C2 / D LOOKUP |
| 50011 | page | 200 | `The {redirectTerm} '{replyAddress}' specified in the request does not match the {redirectTerm}s configured for the application '{identifier}'. Make sure the {redirectTerm} sent in the request matches one added to your application in the Azure portal. Navigate to {akamsLink} to learn more about how to fix this. {detail}` | A / D LOOKUP |
| 50013 | `invalid_grant` | 400 | `Assertion failed signature validation. Possibly because the token issuer doesn't match the API version within its valid time range, it's expired or malformed, or the refresh token in the assertion is not a primary refresh token.` | A / D LOOKUP |
| 50027 | `invalid_request` | 400 | `JWT token is invalid or malformed.` | A / D LOOKUP |
| 50049 URI | `invalid_instance` | 400 | `Unknown or invalid instance.` | O LV5 / O LV5 |
| 50057 | `invalid_grant`, `bad_token` | 400 | `The user account is disabled.` | O C3 / D LOOKUP |
| 50058 | `login_required`, or page | redirect, 200 | `A silent sign-in request was sent but no user is signed in. The cookies used to represent the user's session were not sent in the request to Azure AD. This can happen if the user is using Internet Explorer or Edge, and the web app sending the silent sign-in request is in different IE security zone than the Azure AD endpoint (login.microsoftonline.com).` | D AC, O LV19 / O LV19 |
| 50105 | `interaction_required` | 400 | `Your administrator has configured the application {appName} ('{appId}') to block users unless they are specifically granted ('assigned') access to the application. The signed in user '{user}' is blocked because they are not a direct member of a group with access, nor had access directly assigned by an administrator. Please contact your administrator to assign access to this application.` | D BRK, status A / D LOOKUP |
| 50146 | `invalid_request` | 400 | `This app is required to be configured with an app-specific signing key. It's either not configured with one, or the key has expired or isn't yet valid. Please contact the owner of the application.` | A / D ERR |
| 501461 | `invalid_request` | 400 | `AcceptMappedClaims is only supported for a token audience matching the application GUID or an audience within the tenant's verified domains. Either change the resource identifier, or use an application-specific signing key.` | A / D ERR |
| 50149 | `invalid_request` | redirect | `Invalid Code_Challenge_method parameter.` | A / D LOOKUP |
| 501491 | `invalid_request` | redirect | `Invalid size of Code_Challenge parameter.` | A / D LOOKUP |
| 50173 | `invalid_grant` | 400 | `The provided grant has expired due to it being revoked, a fresh auth token is needed. The user might have changed or reset their password. The grant was issued on '{authTime}' and the TokensValidFrom date (before which tokens are not valid) for this user is '{validDate}'.` | A / D LOOKUP |
| 500011 | `invalid_resource` | 400 | `The resource principal named {name} was not found in the tenant named {tenant}. This can happen if the application has not been installed by the administrator of the tenant or consented to by any user in the tenant. You might have sent your authentication request to the wrong tenant.` | O C13 / D LOOKUP |
| 500014 | `invalid_resource` | 400 | `The service principal for resource '{identifier}' is disabled.` | A / D ERR |
| 500112 | `invalid_client` | 400 | `The reply address '{actual}' does not match the reply address '{provided}' provided when requesting Authorization code.` | O C14 / D LOOKUP |
| 500131 | `invalid_grant` | 400 | `Assertion audience does not match the Client app presenting the assertion. The audience in the assertion was '{tokenAudience}' and the expected audience is '{expectedAudience}' or one of the Application Uris of this application with App ID '{appId}'({appName}). The downstream client must request a token for the expected audience (the application that made the OBO request) and this application should use that token as the assertion.` | O C38, status A / D LOOKUP |
| 500133 | `invalid_grant` | 400 | `Assertion is not within its valid time range. Ensure that the access token is not expired before using it for user assertion, or request a new token. Current time: {curTime}, expiry time of assertion {expTime}.` | O C39 / D LOOKUP |
| 501051 | `invalid_client` | 400 | `Application '{appId}'({appName}) is not assigned to a role for the application '{resourceId}'({resourceName}).` | D EXPOSE, status A / D LOOKUP |
| 501481 | `invalid_grant` | 400 | `The Code_Verifier does not match the code_challenge supplied in the authorization request.` | O C6 / D LOOKUP |
| 54005 | `invalid_grant` | 400 | `OAuth2 Authorization code was already redeemed, please retry with a new valid code or use an existing refresh token.` | O C9 / D LOOKUP |
| 65001 | `invalid_grant`, `consent_required` | 400 | `The user or administrator has not consented to use the application with ID '{identifier}'{namePhrase}. Send an interactive authorization request for this user and resource.` | O C10 / D LOOKUP |
| 65004 URI | `consent_required` | redirect | `User declined to consent to access the app.` | O C28 / D LOOKUP |
| 70000 | `invalid_grant` | 400 | `Provided grant is invalid or malformed.` | O C11 / D LOOKUP |
| 70003 | `unsupported_grant_type` | 400 | `The app requested an unsupported grant type '{grant_type}'.` | O LV8 / O LV8 |
| 70008 | `invalid_grant` | 400 | `The provided authorization code or refresh token has expired due to inactivity. Send a new interactive authorization request for this user and resource.` | O C12 / D LOOKUP |
| 70011 | `invalid_scope` | 400 | `The provided request must include a 'scope' input parameter. The provided value for the input parameter 'scope' is not valid. The scope {scope} is not valid.{detailsPhrase}` | D CC / D LOOKUP |
| 700016 URI | `unauthorized_client` | 400 | `Application with identifier '{appIdentifier}' was not found in the directory '{tid}'. This can happen if the application has not been installed by the administrator of the tenant or consented to by any user in the tenant. You may have sent your authentication request to the wrong tenant.` | O LV14 / O LV14 |
| 700021 | `invalid_client` | 401 | `Client assertion application identifier doesn't match 'client_id' parameter. Review the documentation at https://learn.microsoft.com/entra/identity-platform/certificate-credentials .` | A / D LOOKUP |
| 700023 | `invalid_client` | 401 | `Client assertion audience claim does not match Realm issuer. Review the documentation at https://learn.microsoft.com/entra/identity-platform/certificate-credentials .` | O C26, status A / D LOOKUP |
| 700024 | `invalid_client` | 401 | `Client assertion is not within its valid time range. Current time: {curTime}, assertion valid from {validTime}, expiry time of assertion {expTime}. Review the documentation at https://learn.microsoft.com/entra/identity-platform/certificate-credentials .` | O C25 / D LOOKUP |
| 700025 | `invalid_client` | 401 | `Client is public so neither 'client_assertion' nor 'client_secret' should be presented.` | O C16 / D LOOKUP |
| 700026 | `invalid_client` | 401 | `Client application has no configured keys.` | O LV9 / O LV9 |
| 700027 | `invalid_client` | 401 | `Client assertion failed signature validation.` | O C17 / D LOOKUP |
| 700051 | `unsupported_response_type` | redirect | `response_type '{response_type}' is not enabled for the application.` | D AC, code A / D LOOKUP for `token`, other values A |
| 700082 | `invalid_grant` | 400 | `The refresh token has expired due to inactivity. The token was issued on {issueDate} and was inactive for {time}.` | O C18 / D LOOKUP |
| 90002 URI | `invalid_tenant` | 400 | `Tenant '{tenant}' not found. Check to make sure you have the correct tenant ID and are signing into the correct cloud. Check with your subscription administrator, this may happen if there are no active subscriptions for the tenant.` | O LV3 / O LV3 |
| 90009 | `invalid_request` | 400 | `Application '{appId}'({appName}) is requesting a token for itself. This scenario is supported only if resource is specified using the GUID based App Identifier.` | A / D LOOKUP |
| 90014 URI | `invalid_request` | 400 | `The required field '{name}' is missing from the credential. Ensure that you have all the necessary parameters for the login request.` | O LV16 / O LV16 |
| 90023 | `invalid_request` | 400 | `Unsupported '{parameter}' value.` | A / O C53 for `prompt` |
| 900144 URI | `invalid_request` | 400 | `The request body must contain the following parameter: '{parameter}'.` | O LV7 / O LV7 |
| 901002 | `invalid_request` | 400 | `The '{name}' request parameter is not supported.` | A / D LOOKUP |
| 900561 | page | 200 | `The endpoint only accepts POST, OPTIONS requests. Received a {method} request.` | O LV11 / O LV11 |
| 1002012 | `invalid_scope` | 400 | `The provided value for scope {scope} is not valid. Client credential flows must have a scope value with /.default suffixed to the resource identifier (application ID URI).` | O C19 / D LOOKUP |
| 240002 | `invalid_request` | 400 | `Input id_token cannot be used as 'urn:ietf:params:oauth:grant-type:jwt-bearer' grant.` | O C40 / D LOOKUP |
| 5002723 | `invalid_client` | 401 | `Invalid JWT token. No certificate SHA-1 thumbprint, certificate SHA-256 thumbprint, nor keyId specified in token header.` | A / D LOOKUP |
| 5002738 | `invalid_client` | 401 | `Invalid JWT token. '{algorithmFromJwtHeader}' is not a supported signature algorithm. Supported signing algorithms are: 'RS256,RS384,RS512,PS256,PS384,PS512'` | A / D LOOKUP, O C42 for the list |
| 7000112 | `unauthorized_client` | 400 | `The application is disabled.` | A / D ERR |
| 7000114 | `unauthorized_client` | 400 | `Application '{appIdentifier}' is not allowed to make application on-behalf-of calls.` | O C41, status A / D LOOKUP |
| 7000215 | `invalid_client` | 401 | `Invalid client secret provided. Ensure the secret being sent in the request is the client secret value, not the client secret ID, for a secret added to app '{identifier}'.` | D AZID / D LOOKUP |
| 7000216 URI | `invalid_client` | 401 | `'client_assertion', 'client_secret' or 'request' is required for the 'client_credentials' grant type.` | O LV15 / O LV15 |
| 7000218 | `invalid_client` | 401 | `The request body must contain the following parameter: 'client_assertion' or 'client_secret'.` | O C21 / D LOOKUP |
| 7000222 | `invalid_client` | 401 | `The provided client secret keys for app '{identifier}' are expired. Visit the Azure portal to create new keys for your app: https://aka.ms/NewClientSecret, or consider using certificate credentials for added security: https://aka.ms/certCreds.` | O C22 / D LOOKUP |
| 7000229 | `unauthorized_client` | 400 | `The client application {appId} is missing service principal in the tenant {tenantId}. See instructions here: https://go.microsoft.com/fwlink/?linkid=2225119` | A: by analogy with 700016 / D LOOKUP |
| 9002313 URI | `invalid_grant` | 400 | `Invalid request. Request is malformed or invalid.` | O LV17 / O LV17 |
| 9002326 | `invalid_request` | 400 | `Cross-origin token redemption is permitted only for the 'Single-Page Application' client-type. Request origin: '{origin}'.` | O C24 / D LOOKUP |

### 11.1. Injected Outcomes

The emulator never raises these codes itself. A fault for one of them uses these values. Section 11 of `docs/design/architecture.md` defines the fields of a fault and what a code in neither table needs.

| Code | `error`, `suberror` | HTTP | Message, all D LOOKUP | Evidence for the rest |
| --- | --- | --- | --- | --- |
| 50076 | `invalid_grant`, `basic_action` | 400 | `Due to a configuration change made by your administrator, or because you moved to a new location, you must use multi-factor authentication to access '{resource}'.` | O C4 |
| 50079 | `invalid_grant`, or `interaction_required` in OBO, and `basic_action` | 400 | `Due to a configuration change made by your administrator, or because you moved to a new location, you must enroll in multi-factor authentication to access '{identifier}'.` | O C5, C52, D OBO |
| 50158 | `interaction_required`, `basic_action` | 400 | `External security challenge not satisfied. User will be redirected to another page or authentication provider to satisfy additional authentication challenges.` | O C51. The status is A. |
| 50196 | `invalid_grant` | 400 | `The server terminated an operation because it encountered a client request loop. Please contact your app vendor.` | O C7, D BRK |
| 53000 | `interaction_required`, `additional_action` | 400 | `Device is not in required device state: {state}. Conditional Access policy requires a compliant device, and the device is not compliant. The user must enroll their device with an approved MDM provider like Intune.` | O C50 |
| 53003 | `invalid_grant`, `message_only` | 400 | `Access has been blocked by Conditional Access policies. The access policy does not allow token issuance.` | O C8 |

- An example of `claims` in a fault is `{"access_token":{"capolids":{"essential":true,"values":["{guid}"]}}}` (O C52, D OBO). `{resource}` and `{identifier}` are the client ID of the requested resource (A). For a code in neither table, the message is `Injected outcome.` unless the fault has a `message`. In every other message, a placeholder whose value the request does not show becomes `unknown` (A). A `message` in a fault is used as it is.
- An injected 429 has the `Retry-After` header with the value of `retryAfter`, 1 by default (D THROTTLE for the header, A for the default). The default is short because a client can cache the response for that period, as Section 11 of `docs/design/architecture.md` describes. In its body, `error` is `temporarily_unavailable`, `error_codes` is empty, and the text is `Injected outcome.` (A: no capture of the body exists). Every other injected status has the same body, and `Retry-After` only if the fault sets it (A).

## 12. Phase Two Requests

Entra ID acts on each of these, and phase one models none of them. Kerberos stays out of scope in phase two. Each returns the unmodelled response of Section 3.3 with this `error`.

| Request | `error` | Evidence that Entra ID acts on it |
| --- | --- | --- |
| `grant_type` of `urn:ietf:params:oauth:grant-type:device_code`, `device_code`, or `password` | `unsupported_grant_type` | D DC, ROPC. The short name is A: MSAL.js has it as a constant. |
| `response_type` with `id_token` or `token` | `unsupported_response_type` | D IMP |
| `requested_token_type` for SAML, and `fmi_path` | `invalid_request` | D OBO, AGO |
| `client_id` of an agent identity at the authorize or the token endpoint | `invalid_request` | A: the agent flows name the agent identity as the client. That Entra ID acts on it at the authorize endpoint rests on no source. |
| Tenant segment `common`, `organizations`, or `consumers`, except in Section 4.3 | `invalid_request` | D OIDC |
| `/{tenant}/oauth2/v2.0/devicecode`, `/{tenant}/v2.0/adminconsent`, `/{tenant}/adminconsent` | `invalid_request` | D DC, ADM, CC |
| v1.0 endpoints: `/{tenant}/oauth2/authorize`, `/oauth2/token`, `/.well-known/openid-configuration`, and `/discovery/keys` | `invalid_request` | D V1 for the first two, A for the others |
| `/{tenant}/users/{id}/getMemberObjects`, to which a client can send the request that the claims of Section 10.6 ask for | `invalid_request` | A |
| `/{tenant}/saml2`, `/{tenant}/kerberos` | `invalid_request` | O LV1 for `kerberos`, A for the others |

`docs/design/graph.md` specifies the answers of Microsoft Graph below `/v1.0`, `/beta`, and `/v2`, which are never the unmodelled response of this section. It also specifies a hint in the response for `getMemberObjects`.

An unknown `grant_type` gives 70003 instead (O LV8). When implicit flows arrive, a token from the authorize endpoint carries `hasgroups` in place of a long `groups` claim (D FED). A federated credential as client assertion gives 700021, because none can be registered. A `spa` redirect URI gives the unmodelled response with `invalid_request`, as Section 5.2 says. The control API rejects the configuration of features that have no request of their own: front-channel logout, federated credentials, claims transformations, custom claims providers, app-specific signing keys, guests, directory roles, distribution lists, and `knownClientApplications`.

## 13. Resolved Conflicts

| Conflict | Decision | Reason |
| --- | --- | --- |
| Unknown tenant: `invalid_request` (LITELLM) or `invalid_tenant` (LV3). `tenant_discovery_endpoint`: v1.0 URL (MSAL Java page) or v2.0 URL (LV6). | `invalid_tenant`, and the v2.0 URL | Our captures rank first |
| Client ID: 700016 (C15, LV14) or 700026 (LV9) | 700016 without an application, 700026 for one without keys | Both were captured, and the text of 700026 speaks of an application |
| No credential: 7000218 (C21) or 7000216 (LV15). Absent parameter: 900144 (LV7) or 90014 (LV16). | 7000216 for client credentials only. 90014 for `scope` only. | Each was captured for its own case |
| Message of 50058 and 90023: LOOKUP, or LV19 and C53 | The captured text | Captures rank above documentation |
| Separator in `error_description`: `\r\n` or a space | A space | Our captures, and others since 2024 |
| Refresh scope: a subset of the original (AC) or any resource (RT) | Any resource with a grant | The example in AC agrees with RT |
| Absent `redirect_uri`: an error (AC) or a random choice (OIDC) | The first registered URI | OIDC describes what the service does, and a fixed choice keeps tests stable |
| Multi-factor `error`: `invalid_grant` (C4) or `interaction_required` (OBO) | Section 11.1 | Captures rank above documentation, and a fault can override it |
| OIDC scopes in the returned `scope`: present (C33) or absent (C31) | Present for Graph only | Each capture agrees for its own resource |
| 70008: refresh tokens only (ERR) or codes too (C12) | Codes. An inactive refresh token gives 700082. | Both were captured |
| Silent sign-in: `login_required`, `interaction_required`, or `user_authentication_required` | The first without a session, otherwise the second | AC defines both for the code flow |
| Cancelled sign-in: `error_description` (AC) or `error_subcode` (C28). PKCE mismatch: 50148 (ERR) or 501481 (C6). | `error_subcode=cancel`, and 501481 | Captures rank above documentation |
| `response_type` not enabled: `unsupported_response` or `unsupported_response_type` (both OIDC) | `unsupported_response_type` | AC and RFC 6749 use it too |
| Assertion algorithm: PS256 with `x5t#S256` (CERT) or RS256 with `x5t` (CC) | Both, in any combination | Client libraries use each |
| Issuer URL as `aud` of a client assertion: accepted in 2019 (C56) or refused in 2026 (C43) | Refused with 700023 | The newer capture |
| Overage host: `graph.windows.net` or `graph.microsoft.com` (both ATREF) | `graph.windows.net` | Every capture |
| Groups in app-only tokens: none (OPTC) or some (C44) | None | C44 shows both within seconds |
| `idtyp` in app-only tokens: by default or on request (both OPT) | On request | A maintainer confirms it for custom APIs (C47) |
| OBO with a wrong audience: 500131 (C38) or 50013 (agent flow page) | 500131 | Captured, and LOOKUP agrees |
| ID token as OBO assertion: always refused (v1.0 page) or only for implicit flow (OBO) | Always refused with 240002 | C40, from 2026 |
| `{own client ID}/.default`: an ID token rather than an access token (SC), or a supported token for itself of no named kind (text of 90009) | An access token (A) | An API that exchanges a token for itself needs an access token. This departs from SC, the only explicit source, until a tenant answers. |
| `{own client ID}/.default` without consent: 90008 (ERR), or 65001 as for any other API | 65001 (A) | No source shows a response with 90008, or says which permission of the client it misses |
| `.default` in OBO: required (SC) or optional (OBO) | Optional | The page of the flow requests named scopes |
| `ext_expires_in`: 0 (sample in OBO) or a normal lifetime | Equal to `expires_in` | MSAL Python assumes this when the field is absent |
| 1.0 `aud`: only URIs (AT) or also the client ID (ATREF) | Both, as requested | ATREF defines the claim |
| Audience of a token with mapped claims: a verified domain only (MAPJ), or also the client ID (text of 501461 in ERR) | Both | The error states the rule that the service applies |
| `IncludeBasicClaimSet`: a text (CMP) or a Boolean (MAPR) | Both (A) | The example in CMP is a text, and MAPR names the data type without an example |
| `xms_edov`: a Boolean (OPT), or also the text `"1"` (C59, C60) | `true` | C59 ties the text to personal accounts, which the emulator does not have |
| `xms_edov` for a domain that is not verified: `false` (C65), or no statement (OPT) | Absent (A) | C65 shows no token |
| Policy of the client without `api.acceptMappedClaims`: an ID token fails (C64), or a sign-in without an API scope works (C63) | 50146 (A) | MAPJ makes no exception for ID tokens, and C63 describes a tenant of External ID |

## 14. Open Questions

A capture from a test tenant decides each of these. Until then, the emulator behaves as the cited section says.

| Section | Question |
| --- | --- |
| 5.2 | Does `127.0.0.1` need the exact port, as one report says? Are scheme and host compared with case? |
| 5.3, 5.4 | Does the assignment requirement of an API stop a user of its client? What does `.default` give for a resource without a grant and without an entry in `requiredResourceAccess`? How long does a session last without use today? Is an unregistered redirect URI of a known application reported before the sign-in page? What does an unknown application give after the sign-in? Which errors redirect? Which parameters does a successful redirect carry, and in what order? |
| 6.2, 6.6 | In what order do the checks of step 4 run, and those after step 5? Which missing parameters give 90014 in place of 900144? When is a code malformed, and when unknown? |
| 6.3 | What clock skew applies to assertions, does a repeated `jti` fail, which other `aud` values work, and is `ES256` accepted with an EC certificate? |
| 6.4 | What do the bodies of the code, refresh, and OBO grants contain, and what is `ext_expires_in` today? Does `scope` echo a resource named by its GUID as requested? What does it hold when a client requests the full form of a scope, such as `https://graph.microsoft.com/User.Read`, or of an OIDC scope, such as `https://graph.microsoft.com/openid`? MSAL Go compares the full string. |
| 6.5, 6.6 | Does a token always carry every granted scope? Does `{own client ID}/.default` return an access token or an ID token in each grant, what do its `aud` and `scp` hold, and does the client need consent to itself, or the sign-in permission of Microsoft Graph? When does the service give 90008, and with which `error`? Does code reuse revoke issued tokens? Does a rotated refresh token get a new 90 days? What does revoking the sessions of a user do to a browser session and to a code that is not yet redeemed? Does an ID token from a refresh have a `nonce`? Does a refresh whose own `scope` leaves out `openid` return an ID token? Does a refresh keep a client capability that only the authorize request declared? Does a code give 50105 after the user loses the assignment? Does a refresh token still work after the Application ID URI of its API changes? Does a code yield an ID token when only the token request names `openid`, as MSAL Go v1.10.1 does if the application leaves it out of the authorize request? The emulator issues one only if a grant exists. |
| 7 | In what order are the checks of an OBO request made? What do a lost assignment and a revocation of the sessions do to an assertion? Which error does an assertion before its `nbf` give, and which another `requested_token_type`? How does the service find the user of an assertion without `oid`? From where do `amr` and `ipaddr` come if the assertion lacks them, and what does a malformed `amr`, `acr`, or `sid` do? Does OBO keep `sid`, `amr`, and `auth_time`, does it cap `exp`, and how many hops work? Does it drop an OIDC scope without a grant, always issue `oid`, and answer 90009 to the caller's own Application ID URI? |
| 8, 9 | What does UserInfo return for a bad token? Does it accept a token from before a revocation of the sessions? Does logout echo `state`? |
| 10.2 | Is `expires_in` one second below the lifetime? A sample shows `3599` with a span of 3,900 s (D IMDS). |
| 10.6 | Is `groups` absent or empty for a user without a group? |
| 10.4, 10.5 | Do 2.0 ID tokens hold `sid` and `login_hint` by default? Is `sub` in a delegated access token pairwise for the resource? |
| 10.7 | What are the values of `xms_sub_fct`, `xms_idrel`, and `xms_tnt_fct` where the page is silent? |
| 10.8.2 | Is `extn.{name}` an array in both token versions and in ID tokens? Which JSON type does the claim have for a Boolean, a number, or a list? Is it absent without a value? Does Microsoft Graph accept an unknown name in `optionalClaims`? |
| 10.8.3, 10.8.9 | Is a mapped claim a text, also from an extension, `accountenabled`, or `createddatetime`? Which entry of a list does it hold? What happens to `name`, `given_name`, and `family_name` without a value, and without the scope `profile`? |
| 10.8.4 | Which claims are in the basic claim set of each kind of token? Does the service accept the Boolean `true` in the definition? |
| 10.8.5 | Does the service refuse a policy with a restricted claim, or drop the claim? |
| 10.8.6 | Is `xms_edov` `false` or absent for a domain that is not verified? Does its type depend on the token version? |
| 10.8.7, 10.8.8 | Which `error` and status do 50146 and 501461 have? Does an ID token alone give 50146, and at which endpoint? Do the checks and the constants apply to client credentials? Does a subdomain count as a verified domain? |
| 11.1 | What does a 429 response contain, and what decides between `invalid_grant` and `interaction_required`? |

## 15. Security Considerations

Section 17 of `docs/design/architecture.md` holds the threat model. These points belong to the protocol:

- The core validates `redirect_uri` before any redirect, so the emulator does not redirect to unregistered addresses. `state` and every other request value in `form_post` and on an error page is HTML-escaped.
- An error text contains no secret. Section 3.3 limits the values that an unmodelled response repeats. `none` and the HMAC algorithms are rejected in assertions, because accepting them would hide a defect in the client under test.
- A claims mapping policy can name any claim that Section 10.8.5 does not refuse. The restricted names keep a policy from replacing the user, the issuer, the audience, or the roles of a token. Only token minting can do that.

## 16. References

All pages were read on 2026-12-24 unless an item says otherwise, and the date after an address is that of the page or post. The captures of this project were made on 2026-12-24 with `curl` against `https://login.microsoftonline.com`, without a sign-in and with invented identifiers.

- Discovery: LV1 for `common` gave 200 and the document of Section 4.1 with real hosts. LV2 for a tenant named by its domain gave the same with the GUID in every URL. LV3 for an unknown GUID gave 400, `invalid_tenant`, 90002. Key set: LV4 for a tenant gave 200 and six keys. Instance discovery: LV5 for an unknown host gave 400, `invalid_instance`, 50049. LV6 for `login.microsoftonline.com` with `api-version=1.1` gave 200 and five entries.
- Token endpoint, POST: LV7 with an empty body and LV10 with a JSON body gave 400, `invalid_request`, 900144. LV8 with `grant_type=nonsense` gave 400, `unsupported_grant_type`, 70003. LV9 with client ID `00000000-0000-0000-0000-000000000001` and an invented secret gave 401, `invalid_client`, 700026. The next four used a random client ID that is not registered. For client credentials, LV14 with an invented secret gave 400, `unauthorized_client`, 700016, LV15 without a credential gave 401, `invalid_client`, 7000216, and LV16 without `scope` gave 400, `invalid_request`, 90014. LV17 with a malformed code gave 400, `invalid_grant`, 9002313. Other methods: LV11, a GET, gave 200 and an HTML page with 900561 and `"iHttpErrorCode":400`. LV13, an OPTIONS, gave 200, no body, and the headers of Section 6.1.
- Authorize endpoint: LV12, a GET with the client ID of LV9 and `response_type=code`, gave 200 and the HTML sign-in page. LV18 with a random, unregistered client ID gave the same. LV19, the request of LV18 with `prompt=none`, gave 200 and an HTML error page with 50058 and `"iHttpErrorCode":400`.
- Below `https://learn.microsoft.com/en-us/entra/identity-platform/`, all of 2026-12-05: AC `v2-oauth2-auth-code-flow`, ADM `v2-admin-consent`, DC `v2-oauth2-device-code`, IMP `v2-oauth2-implicit-grant-flow`, ROPC `v2-oauth-ropc`, CC `v2-oauth2-client-creds-grant-flow`, CERT `certificate-credentials`, CLM `claims-challenge`, CTL `configurable-token-lifetimes`, ERR `reference-error-codes`, EXPOSE `scenario-protected-web-api-expose-scopes`, IDREF `id-token-claims-reference`, IDT `id-tokens`, KEY `signing-key-rollover`, MAPJ `jwt-claims-customization`, OBO `v2-oauth2-on-behalf-of-flow`, OIDC `v2-protocols-oidc`, OPT `optional-claims-reference`, OPTC `optional-claims`, SC `scopes-oidc`, UI `userinfo`, VERIFY `scenario-protected-web-api-verification-scope-app-roles`. Of other dates: AT `access-tokens` (2026-12-17), ATREF `access-token-claims-reference` (2026-12-18), BRK `reference-breaking-changes` (2026-12-07), RT `refresh-tokens` (2026-12-10), URI `reply-url` (2026-12-18).
- Below `https://learn.microsoft.com/en-us/`: AGC `entra/agent-id/agent-token-claims` (2026-12-08), AGO `entra/agent-id/agent-on-behalf-of-oauth-flow` (2026-11-17), API `graph/api/resources/apiapplication?view=graph-rest-1.0` (2026-09-29), FED `entra/identity/hybrid/connect/how-to-connect-fed-group-claims` (2026-02-26), HA `entra/msal/dotnet/advanced/high-availability` (2026-11-02), JLOGOUT `entra/msal/javascript/browser/logout` (2026-10-23), THROTTLE `entra/msal/dotnet/advanced/client-and-server-throttling` (2026-11-02), IMDS `entra/identity/managed-identities-azure-resources/how-to-use-vm-token` (2026-06-15), LOC `entra/external-id/customers/how-to-customize-languages-customers` (2026-12-08), PYREF `python/api/msal/msal.application.publicclientapplication?view=msal-py-latest` (2026-03-06), SID `entra/identity/authentication/how-to-authentication-track-linkable-identifiers` (2026-12-16), V1 `previous-versions/azure/active-directory/azuread-dev/v1-protocols-oauth-code` (2023-10-23).
- Elsewhere: AZID <https://raw.githubusercontent.com/Azure/azure-sdk-for-go/main/sdk/azidentity/TROUBLESHOOTING.md> (branch `main`), LOOKUP `https://login.microsoftonline.com/error?code={code}` (undated, one page for each code), MSB <https://www.microsoft.com/en-us/security/blog/?p=145415> (2026-03-02).
- Below `https://github.com/`, as the next item: C1 `dotnet/aspnetcore/issues/33241` (2021-06-03), C2 `openriti-platform/openriti/issues/5321` (2026-11-05), C3 `AzureAD/microsoft-authentication-library-for-dotnet/issues/2535` (2021-04-08), C5 `microsoft/vscode/issues/192806` (2023-09-11), C6 `erlef/oidcc/issues/401` (2024-11-14), C7 `Azure/azure-storage-azcopy/issues/2047` (2023-02-02), C8 `Azure-Samples/azure-search-openai-demo-purviewdatasecurity/issues/14` (2025-06-25), C9 `MISP/MISP/issues/10113` (2024-12-18), C12 `Azure/azure-sdk-for-net/issues/19201` (2021-03-04), C13 `hashicorp/vault-helm/issues/801` (2022-10-20), C14 `AzureAD/microsoft-identity-web/issues/3114` (2024-10-28), C15 `alan-turing-institute/data-safe-haven/issues/2263` (2024-10-25), C16 `Softeria/ms-365-mcp-server/issues/664` (2026-09-03), C17 `Azure/ARO-HCP/pull/1585` (2025-04-02), C18 `Azure/azure-cli/issues/20071` (2021-10-27), C19 `simonrob/email-oauth2-proxy/issues/82` (2022-10-24), C21 `AzureAD/microsoft-authentication-library-for-go/issues/503` (2024-09-16), C23 `gaoDean/oauthRefreshToken/issues/1` (2023-02-03), C24 `umijs/umi-request/issues/299` (2022-06-10), C25 `Azure/go-autorest/pull/719` (2023-02-26), C27 `microsoft/kiota-authentication-phpleague-php/pull/123` (2026-10-06), C28 `AzureAD/microsoft-identity-web/issues/125` (2020-04-23), C29 `Versent/saml2aws/issues/350` (2020-02-12), C30 `AzureAD/microsoft-authentication-library-for-js/issues/5388` (date not recorded).
- C31 `AzureAD/microsoft-authentication-library-for-python/issues/222` (2020-07), C32 `wazuh/wazuh/issues/26956` (2024-11-21), C33 `secureworks/PhishInSuits` (2020-10-27), C34 `oauth2-proxy/oauth2-proxy/issues/2095` (2023-04-25), C35 `Azure/azure-cli/issues/26721` (2023-06-21), C36 `JoshuaRowePhantom/Phantom.Workspaces/issues/1426` (2026-09-04), C37 `microsoft/vscode-azure-account/issues/699` (2023-01-21), C39 `AzureAD/microsoft-authentication-library-for-js/issues/5330` (2022-10-24), C40 `LibreChat-AI/LibreChat/issues/16903` (2026-10-08), C41 `AzureAD/microsoft-authentication-library-for-dotnet/issues/2130` (2020-10-22), C42 `AzureAD/microsoft-identity-web/issues/3467` (2025-09), C43 `daniel-ac-martin/react-foundry/issues/511` (2026-11), C46 `Azure/azure-cli/issues/13188` (2020-04), C47 `AzureAD/microsoft-identity-web/issues/3882` (2026-07-06), C48 `camunda/camunda-security-library/issues/859` (2026-11-20), C49 `goharbor/harbor/issues/21120` (2024-10-31), C50 `microsoft/AzureTRE/issues/816` (2021-09-05), C51 `microsoft/managed-apps/issues/31` (2026-09-23), C52 `juunas11/aspnetcore2aadauth/issues/6` (2018-03-16), C54 `AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet/issues/1334` (2020-02-19), C55 `Azure/azure-cli/issues/29222` (2024-06-21), C56 `AzureAD/microsoft-authentication-library-for-dotnet/issues/891` (2019).
- Below `https://learn.microsoft.com/en-us/answers/`: C4 `a/2053756` (2025-05-22), C10 `questions/1279350/error-invalid-grant-error-description-aadsts65001` (2023-05-07), C11 `questions/5514938/aadsts70000-error-with-token-generation-in-bubble` (2025-08-05), C22 `questions/765589/using-terraform-unable-to-authenticate-my-app-via` (2022-03), C26 `questions/1388776/how-to-get-access-token-using-certificate-based-au` (2024-01-03), C38 `questions/1355086/authentication-error-while-calling-azure-apis-in-s` (2023-08-07), C44 `questions/1319094/azure-ad-oidc-jwt-access-token-from-client-credent` (2023-06-26), C45 `questions/1377508/oauth-tokens-endpoint-issues-expired-token` (2023-09-28), C53 `questions/1921274/microsoft-entra-external-id-customers-how-to-trigg` (2024-08-21).
- For Section 10.8, read on 2026-12-31, as were OPT, OPTC, MAPJ, ERR, ATREF, and BRK again. Below `https://learn.microsoft.com/en-us/`: CCP `entra/identity-platform/custom-extension-tokenissuancestart-configuration` (2026-12-05), CMP `graph/api/resources/claimsmappingpolicy` (2025-06-19), CMPA `graph/api/serviceprincipal-post-claimsmappingpolicies` (2025-07-23), CMPH `graph/how-to-claims-customization` (2025-07-23), CMPS `entra/identity-platform/claims-customization-powershell` (2026-12-05), EXT `entra/identity-platform/schema-extensions` (2026-12-05), EXTP `graph/api/application-post-extensionproperty?view=graph-rest-1.0` (2025-07-23), MAPR `entra/identity-platform/reference-claims-customization` (2026-12-05), read as its source in Microsoft's public documentation repository on GitHub.
- Reports for Section 10.8, read on 2026-12-31. Below `https://github.com/`: C57 `Azure-Samples/active-directory-verifiable-credentials/issues/31` (2021-05-11), C59 `appstrate/appstrate/pull/2178` (2026-11-30), C64 `21bshwjt/entra-id-claims-and-tokens` (undated, without a captured error), C65 `zitadel/zitadel/issues/12421` (2026-07-13). Below `https://learn.microsoft.com/en-us/answers/`: C61 `questions/179993/custom-saml-claims-for-a-app-registration-(not-ent` (2020-11-30, for SAML tokens), C62 `questions/2111879/how-to-fix-aadsts501461-when-logging-into-spa` (2024-10-27), C63 `questions/1688591/entra-id-oidc-bff-pattern-does-not-work` (2024-05). Elsewhere: C58 <https://docs.flowx.ai/5.1/setup-guides/access-management/configuring-an-iam-solution-entra> (undated, a version 1.0 sample that its author can have edited), C60 <https://raw.githubusercontent.com/supabase/auth/master/internal/api/provider/oidc.go> (branch `master`, a comment in the code).
- PERM: "Microsoft Graph permissions reference", read on 2026-12-25, <https://learn.microsoft.com/en-us/graph/permissions-reference> (2026-12-21).
- LITELLM: An example log line in a pull request, 2026-12-16, <https://github.com/BerriAI/litellm/pull/59093>. NONCE: A gist by watahani, undated, <https://gist.github.com/watahani/6ddd7f1cbd8197c30e4adad9d09a6c12>. TEN: Tenable, "TRA-2026-51", 2026, <https://www.tenable.com/security/research/tra-2026-51>. MSAL Python, JavaScript, Go, and .NET, default branches, <https://github.com/AzureAD>. RFC 6749, <https://www.rfc-editor.org/info/rfc6749>, RFC 7515, <https://www.rfc-editor.org/info/rfc7515>, RFC 7636, <https://www.rfc-editor.org/info/rfc7636>, and RFC 9110, <https://www.rfc-editor.org/info/rfc9110>. OpenID Connect Core 1.0, <https://openid.net/specs/openid-connect-core-1_0.html>, and RP-Initiated Logout 1.0, <https://openid.net/specs/openid-connect-rpinitiated-1_0.html>.
