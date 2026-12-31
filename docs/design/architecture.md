# Architecture

| Field | Value |
| --- | --- |
| Status | Approved |
| Date | 2026-12-31 |
| Applies to | The crates `fakedoor-core`, `fakedoor-graph`, `fakedoor-server`, and `fakedoor-cli`, and the contract tests |

## Abstract

This document specifies the structure of the emulator: the crates, the state of a tenant, time and randomness, TLS and host names, the control API, fault injection, the request log, limits, startup, and the contract tests.

## 1. Introduction

`fakedoor` replaces a real Entra ID tenant in the tests of an application. An application points its client library at the emulator, and a test arranges tenants and outcomes through a control API.

`docs/design/protocol.md` specifies endpoints, grants, tokens, and protocol errors. `docs/design/provisioning.md` specifies outbound provisioning, and `docs/design/roadmap.md` gives the order of work.

`docs/design/graph.md` is the approved design for Microsoft Graph. It replaces parts of Sections 4, 5.1, 7.1 to 7.3, 8.2, and 9 to 13 of this document, as its Section 15 lists. The change that builds each part updates the section here, which applies as written until then.

`docs/design/sample-data.md` is the approved design for sample data. It adds to Sections 4, 9, 13, and 18 of this document, as its Section 1 lists.

## 2. Terminology

`docs/rust-coding-standards.md` defines core, emulated clock, modelled, request log, and secret. This document adds:

- base URL: The one public address of an emulator, such as `https://localhost:8443`. Advertised endpoints start with it, written as `{base}`.
- instance discovery: The request with which a Microsoft Authentication Library (MSAL) checks that an authority host is known.
- control API: The JSON interface below `/_fakedoor/v1/` through which a test manages the emulator.
- offset: The number of seconds that a test has added to the emulated clock of one tenant.
- SCIM: System for Cross-domain Identity Management, the provisioning protocol.
- OBO: The On-Behalf-Of flow, in which an API exchanges a user's token for a token to another API.

## 3. Goals

The owner made these decisions on 2026-12-24 and approved the rest of the design on the same day.

- The emulator is written in Rust, under AGPL-3.0-or-later, and is published on github.com.
- It matches the real service as closely as possible, except for delays that slow CI.
- Phase one of the roadmap comes before phase two.
- The project has a running joke, which Section 15 confines.

Three more goals are proposed:

- Tests run in parallel against one process, each in its own tenant.
- Client libraries work unmodified. Mode A of Section 7.3 still needs a code change in an application that offers no setting to disable instance discovery.
- A known feature that is not modelled returns an explicit error with HTTP 400, never a 5xx status, because a client library may retry a 5xx response. Section 6.3 of `docs/design/protocol.md` states the exception for mutual TLS.

Consent, key rotation, and directory changes act at once. Throttling (HTTP 429), response delay, and loop detection (AADSTS50196) occur only when a test injects them (Section 11).

The emulator does not protect real data, evaluate Conditional Access policy, keep state across a restart, or copy the look of the Microsoft login page.

## 4. Crates

| Crate | Owns | Never does |
| --- | --- | --- |
| `fakedoor-core` | State, validation, grants, claims, signing, SCIM planning, fault matching, and the check of a token for Microsoft Graph | HTTP, `async`, reading a clock, or drawing entropy |
| `fakedoor-graph` | The published types, permissions, and operations of Microsoft Graph, and which of them the emulator models. The path, the permissions, and the answer of each request to Microsoft Graph. | HTTP, `async`, reading a clock, or drawing entropy |
| `fakedoor-server` | Routes, TLS, HTML, the control API, outbound calls, timers, clock, and entropy | Deciding about a grant, a token, or a claim |
| `fakedoor-cli` | Command line, configuration, seed file, and exit status | Protocol logic |

These values cross the boundary between the server and the core:

| Into the core | Out of the core |
| --- | --- |
| A parsed request, with its tenant segment, parameters, credentials, and client address | A decision: a success, a protocol error, a redirect, or the data of a page to show |
| The sessions of a browser, one for each tenant, and the values of `Origin` and `Sec-Fetch-Site` | A new session for the browser to keep. The server reads and writes it as a cookie. |
| The current real time, read for each call into the core. A request that a fault delays gets the time after the delay. | A fault to carry out: a status, a delay, or a dropped connection |
| The response to an outbound SCIM request | The next outbound SCIM request, or the end of the run |
| Entropy, when the emulator starts and when a tenant is created | Nothing |
| The permissions of Microsoft Graph, when the emulator starts | Nothing |

`fakedoor-graph` stands between the server and the core for a request to Microsoft Graph. Section 5 of `docs/design/graph.md` lists what crosses its two boundaries.

The core makes every time comparison itself, against the time it was given. It uses no JWT library to check an assertion, because such a library reads the system clock for `exp`, and the core gets each time from its caller.

The server uses `axum` and `tokio`. TLS uses `rustls`, and signatures use `aws-lc-rs`, which `rustls` also uses. `x509-cert` reads the certificates of applications. It adds fewer crates than `x509-parser`, and all of them are under Apache-2.0 or MIT.

The core writes the header of a token itself, because the order of its fields is part of the format. The tests validate tokens with another library, `jsonwebtoken`.

The published crates `aws-lc-rs` 1.20.0 and `aws-lc-sys` 0.48.0 were read on 2026-12-24. They declare parts under ISC, Apache-2.0, MIT, and BSD-3-Clause, hold nothing under the old OpenSSL licence, and build without CMake or clang. `deny.toml` therefore allows ISC and BSD-3-Clause.

Outbound calls use the client of `hyper`, on which `axum` is built, so they add no HTTP library. `webpki-roots` holds the public roots, which are the ones that Mozilla trusts.

The licence file of version 1.0.12, read on 2026-12-25, is CDLA-Permissive-2.0. Its one condition is that whoever shares the data also makes the text of the agreement available, which is compatible with AGPL-3.0-or-later.

A release of the binary therefore includes that text. `deny.toml` and `container/about.toml` allow this licence for this crate only.

## 5. State

### 5.1. Objects

Each object belongs to one tenant, and its identifier is unique only within that tenant. Section 8.1 says how properties are named.

| Object | Identified by | Holds or refers to |
| --- | --- | --- |
| Tenant | `id`, a GUID | `displayName`, domains, offset, random generator, secret for `sub`, `v1Issuer`, and two OBO switches: `oboCopySid`, on by default, and `oboCapExpiry`, off by default, which ends a token before its assertion |
| Domain | DNS name in lowercase, unique in the emulator, and no GUID, reserved segment, or path of Microsoft Graph | The tenant |
| User | `id`, `userPrincipalName` | The properties in the next table, `amr`, and the time of the last session revocation |
| Group | `id` | `displayName`, `description`, `mailNickname`, `securityEnabled`, `mailEnabled`, `owners`, users and nested groups as members |
| Application | `appId`, the client ID | `id`, `owners`, and the properties in the next table |
| Service principal | `appId` | `id`, `accountEnabled` (`true` by default), `appRoleAssignmentRequired`, `owners`, and `claimsMappingPolicies` with at most one policy |
| App role assignment | `id` | `principalId`, `resourceId`, `appRoleId`, `createdDateTime` |
| Assignment of a directory role | `id` | `principalId`, `roleDefinitionId` |
| Grant | `id` | `clientId`, `resourceId`, `consentType`, `principalId`, `scope` |
| Agent identity | `appId` | `id`, and `blueprintAppId` for its parent application |
| Change log | Sequence number in the tenant | The changes of users, groups, applications, and service principals, as Section 12.1 of `docs/design/graph.md` defines them |
| Session | Secret value of a cookie | Session ID (`sid`), user, time and address of the sign-in, the `amr` of the user at that time |
| Authorization code | Opaque value | User, client, redirect URI, scopes, challenge and method of Proof Key for Code Exchange (PKCE), `nonce`, a copy of the session, whether it is used |
| Refresh token | Opaque value | User, client, original scopes, time of issue, session |
| Signing key | Key ID (`kid`) | Active, previous, or withdrawn |
| Provisioning job | `appId` of its application | Configuration, links, run reports, and watermark, as `docs/design/provisioning.md` defines them |

| Group of properties | Properties |
| --- | --- |
| User, identity | `id`, `userPrincipalName`, `mailNickname`, `accountEnabled` (`true` by default), `userType`, `employeeId` |
| User, profile | `displayName`, `givenName`, `surname`, `mail`, `jobTitle`, `department`, `companyName`, `officeLocation`, `manager`, `preferredLanguage` |
| User, contact | `streetAddress`, `city`, `state`, `postalCode`, `country`, `usageLocation`, `businessPhones`, `mobilePhone`, `otherMails` |
| User, directory extensions | `extension_{appId}_{name}`, where `{appId}` is a client ID without hyphens |
| Application, identity | `displayName`, `identifierUris`, `signInAudience` |
| Application, redirect URIs | `web.redirectUris`, `publicClient.redirectUris`, `spa.redirectUris` |
| Application, credentials | `passwordCredentials` with `secretText`, and `keyCredentials`, each with `displayName`, `startDateTime`, and an optional `endDateTime`. The times have whole seconds, so a fraction is left out. A secret without `endDateTime` never expires. |
| Application, as an API | `api.requestedAccessTokenVersion`, `api.oauth2PermissionScopes`, `api.preAuthorizedApplications`, `api.acceptMappedClaims` (`false` by default), `appRoles` |
| Application, claims | `groupMembershipClaims`, `optionalClaims.accessToken`, and `optionalClaims.idToken`, such as `idtyp` with `include_user_token`. An entry can also have `source` and `essential`. |
| Application, as a client | `requiredResourceAccess`, the permissions that `.default` asks consent for |
| Application, emulator only | `accessTokenLifetimeSeconds` (600 to 86,399, or absent for a random lifetime) and `autoApproveUser` |

- A user, a group, an application, and a service principal also have `createdDateTime` and `deletedDateTime`, by the emulated clock. The emulator sets both. A create accepts a valid `createdDateTime` without using it, and only `null` for `deletedDateTime`. An update accepts only the value that a response shows. A `hint` shows the start of a secret, and a request without `secretText` can repeat it only with the right value.
- `owners` lists the `id` of each user and each service principal that owns the object. A create sets it, and an update replaces it. Section 10.2 of `docs/design/graph.md` has the rules for the other properties that Microsoft Graph needs.
- `mailNickname` of a user defaults to the local part of `userPrincipalName`, and `manager` holds the `id` of a user. An empty text counts as absent.
- Section 10.8 of `docs/design/protocol.md` has the rules for directory extensions, `api.acceptMappedClaims`, `claimsMappingPolicies`, and `source` and `essential` in `optionalClaims`.
- `userPrincipalName` is unique in the tenant without regard to case. Its domain can be one that the tenant does not list.
- The path of a group shows and changes its members one by one. Only the body that creates a group can also list them, as IDs in `members`.
- An app role assignment names a user, a group, or a service principal in `principalId`. An assignment to a group counts for its direct members only (Documented, [ASSIGN]). An application without app roles accepts an assignment of the role `00000000-0000-0000-0000-000000000000` (Documented, [ASSIGN]). Microsoft Graph has app roles, so that role is an error for it (Assumed, because no source shows such an assignment).
- A redirect URI with a scheme other than `http` and `https` belongs to `publicClient` only, and one that a browser would run or show in place of leaving the page is an error. These are `about`, `blob`, `data`, `file`, `filesystem`, `javascript`, `vbscript`, and `view-source` (a design choice, so that a response never becomes a script).
- `autoApproveUser` takes the `id` or the `userPrincipalName` of a user and returns the `id`.
- A scope of an application has `type` `User` and is enabled, because consent of an administrator is not emulated. The consent page shows its display name and its description.
- `requiredResourceAccess` holds entries of `type` `Scope`, and for Microsoft Graph also of `type` `Role`. Section 8.3 of `docs/design/graph.md` says what they do. An ID that no permission of Microsoft Graph has is an error.
- A service principal with `accountEnabled` set to `false` gets no new token, and neither does a client that asks for a token for it. Section 8.1 of `docs/design/graph.md` gives the errors.
- A change that would remove an assigned app role or a granted scope is an error, also if a deleted object holds the assignment or the grant, and so is a second grant between the same parties.
- Phase one accepts only `Member` for `userType`, `AzureADMyOrg` for `signInAudience`, and `true` for `securityEnabled`, because guests, multi-tenant applications, and distribution lists are in phase two.
- An entry of `keyCredentials` takes a certificate in `key`, as PEM text or as DER in base64. Other lines around the PEM text have no effect, but a second certificate or a private key is an error. The certificate needs an RSA key of 2,048 to 8,192 bits with the type `rsaEncryption`, because Section 6.3 of `docs/design/protocol.md` lists only RSA algorithms. The emulator derives the SHA-1 and SHA-256 thumbprints from it. A response shows them as `x5t` and `x5t#S256` in base64url, and never `key`. An application can have several certificates, but the same one twice is an error. An entry with the `x5t#S256` of a certificate and without `key` keeps that certificate, and an unknown one alone is an error. A thumbprint beside `key` has to match the certificate, so an entry that replaces a certificate leaves out the old ones.
- An entry of `passwordCredentials` has a `keyId`, which every response shows. An entry with the `keyId` of a secret and without `secretText` keeps that secret, so a test can change an application and send it back. The secret also keeps its `startDateTime`, which cannot change. An entry with neither gets a new secret, and one with an unknown `keyId` alone is an error.
- A response never holds a certificate, and holds a secret only if its request created that secret. The credentials of an application that was read therefore cannot create another application as they are. A test that creates one from such a response adds `secretText` and `key` to them, or leaves them out.
- An app role without `allowedMemberTypes` can be assigned to users and applications (a design choice). Without `api.requestedAccessTokenVersion`, a response shows the 1 that applies.
- The `startDateTime` of a secret and of a certificate comes from the emulated clock. The `endDateTime` of a secret is compared with it too. The `endDateTime` of a certificate is compared with real time, like everything else that Section 6.1 says about an assertion.
- Every new tenant holds a service principal for Microsoft Graph, because UserInfo needs a Graph token. A grant names it by its object ID, so an entry in `servicePrincipals` with the `appId` of Microsoft Graph can choose that `id`.
- An agent identity is a static object. In phase one, only token minting produces its tokens, because the flow that acquires them is in phase two. Its client ID differs from that of every application, and its blueprint is an application of the same tenant. It gets no token while its blueprint is deleted softly, and it ends with the permanent delete of the blueprint. It can have neither an app role assignment nor a grant.
- An access token is not stored.

### 5.2. Evidence for the Model

A service principal is separate from its application and is created separately (Documented, [APP-SP]). A refresh token is bound to a user and a client, and to no resource or tenant (Documented, [REFRESH]). Sections 4.1, 4.2, and 6.6 of `docs/design/protocol.md` hold the evidence for domain names, signing keys, and `sid`.

Known deviation: in phase one, the emulator also binds a refresh token to its tenant. Multi-tenant applications remove this in phase two.

### 5.3. Tenant Isolation

- Every tenant endpoint that the emulator advertises contains the tenant GUID. A request may use the GUID or a domain of the tenant.
- No request reads or changes an object of another tenant. A code or token of tenant A is unknown in tenant B.
- The base URL, the TLS material, the limits, the index of domain names, and the random generator for requests that name no existing tenant belong to the emulator as a whole. Everything else belongs to one tenant, including the lock, offset, random generator, faults, settings, key rotation, and request log.

Parallel tests that share a tenant also share its clock, its signing keys, its faults, and the `autoApproveUser` of each application. A test of the clock or of key rotation therefore needs its own tenant, and its own instance of an application that is configured with one tenant.

`autoApproveUser` names one user, so parallel sign-ins as different users go through the login page. A fault can be limited to one of them with `userId` (Section 11).

### 5.4. Signing Keys

Four RSA 2048 test keys are committed, each with its certificate. All tenants use them, so an API that checks only the signature accepts a token of any tenant. The issuer and `tid` tell the tokens apart.

A tenant publishes two keys: the active key, which signs, and the previous one. A rotation activates the next of the four, keeps the old active key as the previous one, and withdraws the one before it. A token therefore validates after one rotation and fails after two.

A key signs again only after a full round of four rotations. A token that it signed earlier and that has not expired then validates again, so a test that rotates four times uses a new tenant.

The control API lists all four keys with the state `active`, `previous`, or `withdrawn`. A key that the tenant has not used yet is also `withdrawn`, because the tenant does not publish it. The list always has the same order, in which the keys take over, and the first key follows the fourth.

The next rotations publish the withdrawn keys in turn, so a token that a withdrawn key signed can become valid. The key after the active one in the list becomes active with the next rotation, and the key after that with the second.

For a token that has to stay invalid the longest, a test chooses the second key after the active one. It is the only withdrawn key that the next rotation does not publish. This holds after any number of rotations.

The key that is active when the emulator decides about a request signs its tokens. A code, a refresh token, and a session depend on no key, so a rotation leaves them valid.

A client that caches the key set meets an unknown `kid` after a rotation. Microsoft advises a client to refetch at most every 5 minutes in that case [ROLLOVER], and the emulator cannot shorten that.

## 6. Time and Randomness

### 6.1. Emulated Clock

The emulated clock of a tenant is the real time plus its offset. The control API can increase the offset and never decreases it, so an expired code stays expired.

The offset does not reach a client, which validates with its own clock. To show a client an expired token, a test therefore mints an expired or short-lived one. After an offset of more than 300 s, new tokens have `nbf` in the client's future, and the client may reject them.

The core validates a client assertion against the real time and never against the tenant's clock. The client dates it with its own clock, and Microsoft recommends a lifetime of 5 to 10 minutes [CERT], so an advance of 10 minutes would otherwise break certificate authentication.

### 6.2. Randomness

The server passes entropy into the core when it creates a tenant. The core seeds one generator from it, which produces every identifier, code, and random lifetime of that tenant. A second generator, seeded when the emulator starts, produces the identifiers in answers to requests that name no existing tenant.

A test may set the seed. The same seed and the same requests in the same order then give the same values. Parallel requests have no fixed order, so their values can swap.

Before the first release, a new version of the emulator can give other values for the same seed. Each release after it states whether it does (a design choice).

## 7. TLS and Host Names

### 7.1. Listener and Certificates

One HTTPS listener serves the protocol and the control API. There is no plain HTTP listener in phase one.

MSAL for Python, Go, and JavaScript reject an authority that is not `https`, and no exception for `localhost` was found in them [MSAL-PY] [MSAL-GO] [MSAL-JS]. The same is assumed for .NET and Java, because no source is recorded for them.

By default, the server creates a certificate authority (CA) named `Real Fake Doors Test CA` and a server certificate at each start. It writes the CA certificate to a configured path.

The CA key stays in memory and is dropped after it signs. The server certificate covers the host of the base URL, the host of the Graph address in Section 7.2, `localhost`, `127.0.0.1`, and `::1`. A user can instead supply a certificate and a key as files, and the server then writes no CA file. The start fails if that certificate does not name the host that `--graph-base-url` sets.

In CI, a supplied, long-lived test certificate and CA are the recommended setup. The variables in Section 7.4 replace a client's default roots, so a client that also calls public hosts needs one file with the public roots and the test CA. With a generated CA, that file can be built only after the emulator has started, and every client has to start later still.

For outbound provisioning calls, the process setting `--outbound-ca-file` names a PEM file of CAs that the server trusts besides the public roots bundled in the binary. It applies to every tenant, and no setting turns verification off.

### 7.2. Base URL

One emulator has one base URL, by default `https://localhost:8443`. With `--graph-base-url`, Microsoft Graph has a public address of its own, written as `{graph}`. It is the base URL otherwise. The bind address and port are configurable, including port 443, and default to `127.0.0.1:8443`. The server answers a request with an unknown `Host` header using the base URL and never reflects the header.

A browser on the host and a service in a container must therefore reach the emulator under the same name, or the issuer will not match for one of them. `localhost` cannot be that name, because inside a container it means the container itself.

This compose file shares the name `entra.test`, and the invented application `orders` finds the CA certificate in a shared volume:

```yaml
services:
  entra:
    image: fakedoor
    command: ["--base-url", "https://entra.test:8443", "--ca-file", "/ca/ca.pem"]
    ports: ["127.0.0.1:8443:8443"]
    volumes: ["ca:/ca"]
    networks: {default: {aliases: ["entra.test"]}}
  orders:
    image: orders
    environment: {AUTHORITY: "https://entra.test:8443/{tid}", SSL_CERT_FILE: /ca/ca.pem}
    volumes: ["ca:/ca:ro"]
    depends_on: {entra: {condition: service_healthy}}
volumes:
  ca: {}
```

The hosts file of the computer that runs the browser maps `entra.test` to `127.0.0.1`. A browser that runs in a container of the same network needs no such entry. `container/mode-a.compose.yaml` and `container/mode-b.compose.yaml` are complete examples for the two modes of Section 7.3, on networks without outside access.

Section 10.3 of `docs/design/protocol.md` gives the issuer of each token version. The tenant property `v1Issuer` replaces the v1.0 issuer.

### 7.3. Host Modes

| | Mode A: own host name (default) | Mode B: DNS alias |
| --- | --- | --- |
| Base URL | Any, such as `https://localhost:8443` | `https://login.microsoftonline.com` |
| Graph address | The base URL | `https://graph.microsoft.com`, from `--graph-base-url` |
| Port that clients reach | Any | 443 |
| DNS | None | `login.microsoftonline.com` and `graph.microsoft.com` resolve to the emulator for the clients under test |
| Client library | Authority, and instance discovery disabled | No change |
| Main risk | A client that still performs instance discovery contacts Microsoft | A missing alias sends the test to the real service |

In mode B on a container network, the emulator itself listens on port 443, under the condition in Section 18.2, and has the network aliases `login.microsoftonline.com` and `graph.microsoft.com`. Such a network does not apply port mappings.

Without the second alias, an application that calls `graph.microsoft.com` reaches the real Microsoft Graph.

A client that follows the overage claims of a token contacts `graph.windows.net` in both modes. Section 10.6 of `docs/design/protocol.md` describes these claims, whose address is the one that Entra ID sends. A test network can alias this host too, with a supplied certificate that names it. The emulator then answers with the unmodelled response.

### 7.4. Client Configuration

In mode A, the authority is `{base}/{tid}` and each library needs one more setting. In mode B, only the last column applies.

| Client | Setting for mode A | Source | How the client trusts the CA |
| --- | --- | --- | --- |
| MSAL Python | `instance_discovery=False` | [MSAL-PY] | `REQUESTS_CA_BUNDLE`. One application can also need `SSL_CERT_FILE`, depending on its other HTTP libraries. |
| MSAL Go | `WithInstanceDiscovery(false)` | [MSAL-GO], v1.10.1 | `SSL_CERT_FILE` on Linux, or `WithHTTPClient` |
| MSAL.NET | `WithInstanceDiscovery(false)` | [MSAL-NET] | The trust store of the operating system |
| MSAL.js | `knownAuthorities` with the host of the base URL | [MSAL-JS] | `NODE_EXTRA_CA_CERTS`, or the trust store of the browser |
| MSAL Java | `instanceDiscoveryMetadata(...)` | [MSAL-JAVA] | `javax.net.ssl.trustStore` |
| An identity broker, such as Keycloak | Not checked | None | The broker's own truststore |

The CA column, and the statement in Section 7.1 that the variables replace the default roots, come from general knowledge of each runtime and have not been checked, except that the contract tests confirm `REQUESTS_CA_BUNDLE` for MSAL Python and `SSL_CERT_FILE` for MSAL Go. No planned test covers the others.

## 8. Control API

### 8.1. Conventions

The control API lives at `{base}/_fakedoor/v1/`. It speaks JSON and has no authentication.

- Every property name is in camelCase. An object or property that Microsoft Graph has keeps its Graph name and nesting, so that a reader can copy values from Graph documentation and the Graph subset of phase two can share the model.
- A path identifies an application or its service principal by `{appId}`. The object ID appears only as the property `id`.
- A test may supply any identifier or secret, and the emulator generates what is missing.
- A POST, PATCH, or PUT needs `Content-Type: application/json`, also without a body, so that a web page cannot send one with a plain form.
- An unknown field is an error, because a misspelled setting would otherwise pass unnoticed.
- An error has the form `{"error":{"code":"...","message":"..."}}`. A secret is returned only by the request that creates it.

### 8.2. Resources

Paths are relative to `/_fakedoor/v1`, and `{t}` stands for `/tenants/{tid}`.

| Resource | Path | Operations |
| --- | --- | --- |
| Health | `/health` | GET |
| Tenants and settings | `/tenants`, `{t}` | POST, GET, PATCH, DELETE |
| Users | `{t}/users`, `{t}/users/{id}` | POST, GET, PATCH, and DELETE for a soft delete |
| Deleted objects | `{t}/directory/deletedItems`, `{t}/directory/deletedItems/{id}` | GET, and DELETE for the permanent delete of one |
| Restore an object | `{t}/directory/deletedItems/{id}/restore` | POST, with an empty body or `{}` |
| Session revocation | `{t}/users/{id}/revokeSignInSessions` | POST, with an empty body or `{}`. It returns `{"value": true}` (assumed: the shape of an action of Microsoft Graph, without a source). |
| Groups | `{t}/groups`, `{t}/groups/{id}` | POST, GET, PATCH, and DELETE, which is permanent, as for the next two objects |
| Members | `{t}/groups/{id}/members`, `{t}/groups/{id}/members/{memberId}` | POST and GET, and DELETE for one member |
| Applications | `{t}/applications`, `{t}/applications/{appId}` | POST, GET, PATCH, DELETE |
| Service principals | `{t}/servicePrincipals`, `{t}/servicePrincipals/{appId}` | POST, GET, PATCH, DELETE |
| App role assignments, grants | `{t}/appRoleAssignments`, `{t}/oauth2PermissionGrants`, each also with `/{id}` | POST and GET, and DELETE for one item |
| Assignments of directory roles | `{t}/roleAssignments`, `{t}/roleAssignments/{id}` | POST, GET, DELETE |
| Agent identities | `{t}/agentIdentities`, `{t}/agentIdentities/{appId}` | POST, GET, DELETE |
| Clock | `{t}/clock`, `{t}/clock/advance` | GET, POST |
| Signing keys | `{t}/signingKeys`, `{t}/signingKeys/rotate` | GET, POST |
| Token minting | `{t}/tokens` | POST |
| Faults, request log | `{t}/faults`, `{t}/requests` | GET and DELETE, and POST for faults |
| Provisioning | `{t}/applications/{appId}/provisioning` | Defined in `docs/design/provisioning.md` |

A soft-deleted user cannot sign in, and appears in no list. The memberships, ownerships, assignments, and grants of the user come back with a restore and end with the permanent delete (Assumed, because no source in this design describes them).

Another user can take the `userPrincipalName` meanwhile, and a restore then fails (Assumed, for the same reason). A deleted object is deleted permanently once the emulated clock has moved 30 days past the deletion. `docs/design/provisioning.md` names the source of the 30 days, and defines what each deletion sends to a target.

Section 10.7 of `docs/design/graph.md` defines the soft delete of groups, applications, and service principals through Microsoft Graph. Their `DELETE` here stays permanent.

The deleted items hold the objects of all four types, each with its type in `@odata.type`. The path names each of them by its `id`, also an application. A service principal can be restored only while its application exists and has no other one.

A role in `{t}/roleAssignments` is one of those in Section 8.4 of `docs/design/graph.md`, named by its `roleDefinitionId`, and `principalId` is a user. The emulator only stores the assignment, and no token shows it.

Token minting signs whatever claims the test asks for, including an expired token or a wrong audience. It can also sign with a withdrawn key, which the tenant does not publish. The body names the client, the API, and the user with the same fields as a fault. `agentUserId` exists only here.

| Field | Meaning |
| --- | --- |
| `appId`, required | The client, which is an application with a service principal or an agent identity |
| `resource`, required | The client ID or an Application ID URI of the API |
| `userId` | The `id` of a user, for a delegated token. Without it, the token is app-only. |
| `agentUserId` | In place of `userId`, the `id` of the user account that belongs to the agent identity in `appId` |
| `kid` | One of the four signing keys. The default is the active key. |
| `claims` | Claims with any JSON value. Each replaces or adds a claim, and `null` removes one. |

- Without `claims`, the token has the claims of Section 10 of `docs/design/protocol.md` for these parties, at the emulated time. An application counts as authenticated with a secret if it has one, else with a certificate if it has one, and else as a public client. Section 10.7 of `docs/design/protocol.md` gives the value for an agent identity.
- These claims include the custom claims of Section 10.8 of `docs/design/protocol.md`. The two conditions of its Section 10.8.7 for a claims mapping policy do not apply, because a test asks for the token itself.
- A delegated token has the scopes that are granted, and a new `sid` that belongs to no session. It has no `scp` without a grant, and no `ipaddr`. For Microsoft Graph, a missing grant is an error unless `claims` has `scp`, because Graph takes a token without `scp` for one of an application.
- Minting is no sign-in, so a user who is disabled or whose sessions were revoked still gets a token. A deleted user is an error.
- In `claims`, a whole number from -2^63 to 2^64 - 1 stays exact. Any other number, and `-0`, becomes a 64-bit floating-point number, so `1e3` arrives as `1000.0` and `-0` as `-0.0`. Only a number that is too large for a 64-bit floating-point number is an error.
- A test that sets `groups` for a user in more than 200 groups also sets `_claim_names` and `_claim_sources` to `null`, because the overage claims otherwise stay in the token.
- A claim that `claims` names twice is an error. Inside the value of a claim, the last of two equal names counts.
- The response has status 200 and the form `{"token": "..."}`. The emulator does not store the token, and neither log shows the request.

The body of `POST {t}/signingKeys/rotate` is empty or `{}`, and the response is the list of the keys after the rotation.

### 8.3. Examples

Section 9 shows the body of `POST /tenants`, whose response has status 201 and holds the tenant with its `id` and its `authority`.

`POST {t}/faults` makes the next client credentials request fail:

```json
{ "match": { "endpoint": "token", "grantType": "client_credentials" }, "count": 1, "outcome": { "aadsts": 7000215 } }
```

`POST {t}/tokens` returns an expired token for the API of the seed:

```json
{ "appId": "11111111-2222-3333-4444-555555555555", "resource": "api://orders", "claims": { "exp": 1700000000 } }
```

## 9. Seed File

The command line can name a JSON file with the form `{"tenants": [...]}`. Each entry has the format of the body of `POST /tenants`, so one parser and one set of checks serve both.

The file holds no provisioning jobs and no faults, which only the control API creates. An invalid file stops the start with a message that names the field and never prints a secret.

This seed serves a web application that signs users in and has an API. The sign-in and the API are separate registrations:

```json
{"tenants": [{
  "id": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "domains": ["alpha.test"],
  "users": [
    {"userPrincipalName": "ada@alpha.test", "displayName": "Ada Example", "mail": "ada@alpha.test", "accountEnabled": true},
    {"userPrincipalName": "ben@alpha.test", "displayName": "Ben Example", "mail": "ben@alpha.test", "accountEnabled": true}],
  "applications": [
    {"appId": "11111111-2222-3333-4444-555555555555", "displayName": "Orders Web",
     "web": {"redirectUris": ["https://app.example/callback"]},
     "passwordCredentials": [{"secretText": "example-secret"}]},
    {"appId": "66666666-7777-8888-9999-aaaaaaaaaaaa", "displayName": "Orders API",
     "identifierUris": ["api://orders"],
     "api": {"requestedAccessTokenVersion": 2, "oauth2PermissionScopes": [{"value": "read"}]},
     "optionalClaims": {"accessToken": [{"name": "idtyp"}, {"name": "email"}]},
     "accessTokenLifetimeSeconds": 3600}],
  "servicePrincipals": [
    {"appId": "11111111-2222-3333-4444-555555555555"}, {"appId": "66666666-7777-8888-9999-aaaaaaaaaaaa"}]
}]}
```

The defaults follow the real service, as Section 10 of `docs/design/protocol.md` specifies, so `Orders API` sets what the application relies on. Without its `optionalClaims`, an app-only token has no `idtyp` and a delegated token has no `email`. Without `api.requestedAccessTokenVersion`, the token has version 1.0 and the `sts.windows.net` issuer, and without `accessTokenLifetimeSeconds` its lifetime is random.

The keys of an entry are the resource names of Section 8.2, such as `groups` and `oauth2PermissionGrants`. The seed holds no grant, so the first sign-in of each user asks for consent on the login page.

## 10. Login Page

The login page lists the enabled users of the tenant, and the person or browser test picks one. It has no password field and no CAPTCHA. The user that the parameter `login_hint` names, by the principal name or by the value of the claim `login_hint`, is selected already.

The page shows at most 100 accounts, in the order of their principal names, and then says that `login_hint` selects any other one, who takes the last place. A value of `login_hint` over 1,024 bytes names nobody, and no user has a longer name (Section 13). A person who sends the page without a choice, or with a user who no longer exists, gets it again with a line that says so.

The consent page follows if the client needs a permission without a grant. It lists every such permission, and accepting creates one grant for the user and each API. The page replaces the consent step of Entra ID, so its look is a design choice.

Both pages are plain HTML that needs no script. Each has one form, which goes to `POST /{tid}/login`, a path of the emulator that Entra ID does not have.

| Element | Name and value | `id` |
| --- | --- | --- |
| Radio button for each user, with a label | `user`, the object ID | `user-{object ID}` |
| Buttons of the login page | `action`, `sign-in` or `cancel` | The value |
| Buttons of the consent page | `action`, `accept` or `decline` | The value |
| List of permissions on the consent page | None | `permissions` |

Hidden fields carry the parameters of the authorize request and the session ID. The emulator checks these parameters again after each step and keeps no state for an open page, so several tabs do not disturb each other. An answer to the consent page of another session shows the login page again.

A test without a browser sets `autoApproveUser`, and the authorize endpoint then signs in that user and redirects at once. It does so when the browser has no usable session, also with `prompt=login` and `prompt=select_account`, and it ignores `login_hint`. With `prompt=none`, only a session counts.

Auto-approve never creates a grant, so the test creates it through the control API or the seed file. Section 5.4 of `docs/design/protocol.md` gives the outcome of a missing consent.

## 11. Fault Injection

A fault belongs to one tenant. It matches on any combination of `endpoint`, `grantType`, `appId`, `userId`, and `resource`, and for Microsoft Graph also of `method` and `path`. It applies to the next `count` matching requests, 1 by default. When several match, the oldest applies.

Without `endpoint`, it matches a request to every endpoint in the next paragraph except `graph`. A new MSAL client asks for discovery first, so a fault that is meant for its token request needs `"endpoint": "token"`.

`endpoint` is `discovery`, `keys`, `token`, `authorize`, `userinfo`, `logout`, or `graph`, and later milestones add the endpoints that they build. Section 13.1 of `docs/design/graph.md` specifies the faults of `graph`, which have other criteria and outcomes. The forms of the login page and of the consent page belong to `authorize`. At every endpoint except `graph`, a preflight request, a wrong method, and an endpoint that is not emulated use up no fault.

`userId` is the `id` of the user whose session, code, refresh token, or assertion the request uses. For the form of the login page, it is the chosen user. When a request that opens the authorize endpoint has no session that it accepts, it is the user in `autoApproveUser`, except with `prompt=none`, which then has no user. An answer to the consent page of another session has no user either. `resource` is the client ID or an Application ID URI of the requested resource. A fault that names either one does not match a request without it. A logout names no client, no resource, and no grant type, so a fault for `logout` with `appId`, `resource`, or `grantType` is an error.

| Outcome | Effect |
| --- | --- |
| `aadsts`, with optional `error`, `status`, `message`, and `claims` | The error for that code. The request is not processed. |
| `status` from 400 to 599, with optional `retryAfter` | That HTTP status and `Retry-After` header, with the body that Section 11.1 of `docs/design/protocol.md` gives for 429. The request is not processed. |
| `delayMs` | The server waits, then processes the request normally. It does so also if the client gives up, within a limit of Section 13. |
| `dropConnection` | The server closes the connection without a response. The request is not processed. |

Section 11 of `docs/design/protocol.md` records the `error` value and HTTP status of each AADSTS code. For a code without a record of one of them, the control API rejects a fault that lacks it.

At the authorize endpoint, `aadsts` redirects to the client if the redirect URI is registered, and otherwise shows a page, so a fault with `aadsts` that names this endpoint accepts neither `status` nor `claims`. The logout endpoint shows every error on a page, and the same holds for a fault that names it. A fault with `status` alone is accepted for both, and always shows a page.

The errors of UserInfo have no AADSTS code, so a fault that names it cannot have `aadsts`, and a fault with `aadsts` passes over a request to it.

A fault has exactly one outcome, and a combination of fields in which one would have no effect is an error.

A response to `POST` and an entry in the list show a fault with its `id` and with the `count` that is left. A fault whose count is used up leaves the list.

The request log names the `id` as `fault`. A seed file cannot hold faults.

`count` counts requests that reach the emulator, as the request log shows them, and a client can report one fault more often. MSAL Python 1.38.0 caches an HTTP 400 for 60 s and returns it to each identical request [MSAL-PY-CACHE]. It caches a 429, a 5xx, or any response with `Retry-After` for the period in that header, or for 5 s without one, and returns it to requests with the same client, scope, and account.

A client can also hide a fault. The `net/http` package of Go repeats a GET by itself when a reused connection closes without a response, but not the POST of a token request. A dropped connection with a `count` of 1 on `discovery` or `keys` is therefore invisible to such a client, except on a new connection.

Conditional Access, multi-factor authentication, and continuous access evaluation appear only as injected outcomes. No source states the rule by which Entra ID chooses between `invalid_grant` and `interaction_required` for the same code, so a policy engine would have to invent it.

## 12. Request Log

Each tenant keeps a log of the requests that named it, for UserInfo and Microsoft Graph by the claim `tid` of the access token. An entry holds the emulated time, method, path without the query string, grant type, client ID, scopes, correlation ID, parameter names, HTTP status, AADSTS code, and applied fault. A request whose connection a fault closed has no status. Section 13.2 of `docs/design/graph.md` lists the fields of a request to Microsoft Graph.

The entry for a form of the login page or of the consent page describes the authorize request that the form continues, with the parameter names of the form. An entry never holds a secret, the value of an unrecognized parameter, or a response body. EMU-6 of `docs/rust-coding-standards.md` defines which parameter names are recorded.

A client ID is recorded only as a GUID. A grant type is recorded only if Section 6.6 or Section 12 of `docs/design/protocol.md` names it, and as `(unrecognized)` otherwise. A request that names no existing tenant goes only to the process log, under the same rules.

The process log also has a line when the operating system begins to refuse new connections, such as for too many open files. A thread of its own writes the log to standard error, so a reader that stops reading holds up neither a request nor the shutdown.

## 13. Limits

These defaults are proposed and have not been measured. A deleted object counts as a directory object until its permanent delete, and so does each assignment and each grant. The rows for request bodies, connections, tenants, directory objects, codes, sessions, refresh tokens, request log entries, and the injected delay are configurable at startup. The memory of all request bodies follows from the largest one.

| Limit | Default | When it is reached |
| --- | --- | --- |
| Request body, emulated endpoints | 64 KiB | HTTP 413, or the usual answer if the endpoint does not use the body. Then the connection closes. |
| Form of the login page or the consent page | Four times the limit of the row above or of a query, whichever is more, and 1 KiB, because it repeats the request in an encoding | HTTP 413 |
| Request body, Microsoft Graph | As Section 13.3 of `docs/design/graph.md` says | HTTP 413. Then the connection closes. |
| Requests to Microsoft Graph, and items of its batches, that are worked on at once | One for each processor | The request waits for a place |
| Answers of Microsoft Graph that are not sent yet | As Section 13.3 of `docs/design/graph.md` says | HTTP 503 |
| Request body, control API and seed file | 4 MiB | HTTP 413, or the start fails |
| All request bodies above 64 KiB together | 64 MiB, or the largest body if that is more | HTTP 503, with the error `temporarily_unavailable` at an OAuth endpoint. Then the connection closes. |
| Open connections | 1,024 | Another client waits until a connection closes |
| Tenants, and directory objects in a tenant | 1,000, and 10,000 | The control API returns an error |
| Path and query of a request | 8 KiB | HTTP 414 |
| Header of a request | 100 fields, and about 400 KiB | HTTP 431 |
| Handshake of TLS | 10 s, and 1,024 at once | The connection closes, or waits for a place |
| Wait for the header of a request, which includes an idle connection | 60 s | The connection closes |
| Wait for a client that does not read an answer | 60 s | The connection closes |
| Wait for the body of a request | 30 s | HTTP 408 up to 1 s later, or the usual answer if the endpoint does not use the body. Then the connection closes. |
| Open requests at the shutdown | 5 s | The connection closes |
| Members of all groups, and owners of all objects, in a tenant together | 100,000 | The control API returns an error |
| Assignments of directory roles in a tenant | As Section 13.3 of `docs/design/graph.md` says | The control API returns an error |
| Entries in the change log of a tenant | As Section 13.3 of `docs/design/graph.md` says | The oldest entry is dropped |
| `userPrincipalName` | 1,024 bytes, so that `login_hint` reaches every user | The control API returns an error, or the start fails |
| Slashes in the value of a scope | 15, because a request does not show where the resource ends. The value cannot end with `/.default` either, which names all scopes of an API (a design choice), or start with a dot (Documented, [SCOPE]). | The control API returns an error, or the start fails |
| Domains of a tenant | 1,000 | The control API returns an error |
| Directory extensions of a user | 100, each with a value of at most 1 KiB | The control API returns an error, or the start fails |
| Definition of a claims mapping policy | 64 KiB, with at most 50 entries in `ClaimsSchema` and 1 KiB for each constant | The control API returns an error, or the start fails |
| Names and permissions in a log entry | 20 recognized names, 20 others, 10 scopes, and 10 application permissions | The rest is counted in `omittedParameters`, `omittedScopes`, and `omittedRoles` |
| Text in a log entry | 256 bytes for each path, scope, or other value | The text is cut and ends in `...` |
| Names from the input in an error of the control API | 256 bytes for the field, and 1,024 for the reason | The text is cut and ends in `...` |
| Codes, and refresh tokens, in a tenant | 10,000 each | The one that was issued first is forgotten, and a client that sends it gets AADSTS70000 |
| Directory objects in a tenant, when a consent adds one | 10,000 | The request fails with HTTP 400 |
| `nonce` | 2 KiB | The authorize request fails with HTTP 400 |
| Sessions in a tenant | 10,000 | The least recently used session ends, and its browser gets the login page |
| Request log entries in a tenant | 1,000 | The oldest entry is dropped, and a counter records it |
| Lines that wait for the process log | 1,024 | The line is lost |
| Injected delay | 30 s, and at most 4,294,967 s | The control API rejects the fault |
| Delays, and requests to Microsoft Graph, that go on when their client leaves | The limit of open connections | The request gets its usual answer, but it ends when its client leaves, without an entry in the request log |
| Faults in a tenant | 1,000 | The control API returns an error |
| Text in a fault, such as `message` or `claims` | 8 KiB | The control API rejects the fault |
| Values of `claims` that faults returned, in a tenant | 100 | The oldest value is forgotten |
| Attribute mappings of a provisioning job | 100 for users and 100 for groups | The control API returns an error |
| Constant in an attribute mapping | 1 KiB | The control API returns an error |
| Run reports in a provisioning job | 20, and 32 MiB together | The oldest report is dropped. The last one always stays. |
| Exchanges in a run report | 10,000 | The rest are left out, and the report says so |
| Paths and bodies of the requests in a run report | 16 MiB | A body that exceeds it is left out, a path is cut after 256 characters, and the report says so |
| Identifier that a provisioning target gives to a resource | 1 KiB | The object fails, as Section 11 of `docs/design/provisioning.md` says |
| Response body from a provisioning target | 1 MiB | A transport failure, as Section 11 of `docs/design/provisioning.md` says |

A claims mapping policy can make a token larger than the default of `--max-body-bytes`. The emulator then answers a request that sends the token in its body, such as On-Behalf-Of, with HTTP 413.

At the limit of connections, everything waits, including `/health`. A connection whose client does nothing closes after 60 s, so this is how long idle clients can hold up another one.

A body stays in memory if it has the method POST, PATCH, or PUT and the content type of its API, also at a path that does not exist. A body above 64 KiB counts toward the limit on all such bodies until its answer is ready, also if the client of a delayed request has left. The body of a batch counts only until its items are read, and what they keep then counts as a part of the answer. The server reads any other body and discards it, so that the connection can serve the next request.

The delay of a fault goes on when its client leaves, so that the request log shows where the count of the fault went. Such a request no longer holds a connection, so these delays have a limit of their own. It bounds the small bodies that they keep, which count toward no other limit. A request never fails because of it, since a client that waits holds a connection and needs no such place (a design choice). A request to Microsoft Graph takes such a place too, from the start of its work.

A body takes memory only as its bytes arrive, so a client that announces a large body and sends nothing takes none. No body waits for memory, because several bodies that have arrived in part could wait for each other.

After a body exceeds its limit, finds no memory, or still arrives when its time ends, the server still reads and discards up to 64 MiB of it for up to 5 s, so that a client that writes its whole request first gets the answer. A client that still writes after that can find the connection closed without an answer. A body counts as still arriving if more of it comes within 1 s after its time has ended (a design choice). The server therefore answers a client that has stopped within 1 s, and not after the whole 5 s, while a client that still sends does not lose its answer. A client that sent `Expect: 100-continue` with a length above the limit gets the answer at once.

One startup setting covers codes, sessions, and refresh tokens, each up to that number. None of them makes a request fail at its limit, because an application that drops its cookies or its tokens would otherwise block its tenant for up to 90 days (a design choice).

A code that is used or has expired counts too. It stays until newer codes displace it, so that a client still learns the reason.

A limit response states that it comes from the emulator and carries no AADSTS code. At Microsoft Graph, it has the code `EmulatorLimit`. Two responses have no body. One is the 431 for a header, because the HTTP library sends it before the emulator sees the request. For the same reason, a 400 for a request that is no valid HTTP has none. The other is the 414 for a path outside the control API and Microsoft Graph, and from 65,535 bytes also for their paths, because the library then sends it too.

## 14. Contract Tests

Contract tests drive the emulator with real client libraries: MSAL Python and Microsoft's Graph library for Python in `contract/python/`, and MSAL Go in `contract/go/`. CI runs them against the emulator on every change, which shows that the libraries accept its responses. `uv.lock` pins every Python package by hash, and `go.sum` every Go module.

`just contract` runs them against the built binary, and `just contract-image` against the container image.

Each run covers mode A and mode B, and no request in it can reach the real service. For the binary, the tests, the libraries, and the emulator share one container that has no network, and in mode B the hosts file of that container maps the login host and the host of Microsoft Graph to the loopback address. For the image, the emulator runs from the compose examples of Section 7.2, and the tests run in a second container on their network, which has no outside access and in mode B gives the emulator the aliases of both hosts.

The suite resolves both hosts before its first request, and it fails unless mode B finds only the address of the emulator and mode A finds none.

Both MSAL libraries tolerate wrong content in the instance discovery document, so the suite proves only that the emulator serves it. The metadata tests of the crate `fakedoor-server` check its content.

The run also fails when a test is skipped, or when fewer tests pass than the file `minimum-tests` in the directory of the suite says. Both suites register the applications in `contract/registration.json`.

A person who holds credentials for a test tenant can run the same suite by hand against the real service, which shows that its expectations are true. Tests of faults, the clock, and other emulator features are marked emulator-only and are left out.

The mark is `emulator_only` in Python and a name that starts with `TestEmulatorOnly` in Go. A test that uses the emulator itself and lacks the mark fails.

A run against the real service writes recordings to `contract/recordings/`. The recorder replaces every identifier and secret before it writes, and a person reviews the result before a commit. Comparison ignores values that change between runs, such as GUIDs, times, and signatures.

Recordings from other projects sit in the same directory, each with its origin, revision, and licence file.

When sources conflict, the design records the conflict and follows the first of these that exists: a capture by this project, a recent capture by others, Microsoft's documentation, the behaviour of a client library, or an assumption.

### 14.1. Observations of a Real Tenant

This section is a proposal. The package `contract/python/observations/` answers some of the questions of Section 7 of `docs/design/roadmap.md` and Section 14 of `docs/design/protocol.md` in a test tenant that holds nothing else. Section 7 of the roadmap says which stay open.

Only the owner runs it with `just tenant`, and `just contract observations` runs the same checks against the emulator in the container without a network.

| Command | Effect |
| --- | --- |
| `just tenant setup` | Prints every step that the owner has to do, and changes nothing |
| `just tenant setup --tenant {tid} --client {id}` | Creates the objects below through Microsoft Graph |
| `just tenant observe --tenant {tid}` | Runs the checks that need no browser, and writes `contract/recordings/tenant-app.jsonl` |
| `just tenant sign-in --tenant {tid}` | Runs the checks that need one sign-in, and writes `contract/recordings/tenant-user.jsonl` |
| `just tenant teardown --tenant {tid} --client {id}` | Removes what the setup created |

The setup creates these objects. Each application, service principal, and user has a name that starts with `fakedoor-observe-` and a run ID, and holds a random marker of the run.

- A web client with a secret and a certificate
- Three APIs with a secret, scopes, and an app role each, which call each other in a circle. The second one issues tokens of version 1.0.
- One enabled and one disabled test user
- Seven grants and one app role assignment. One grant is of the first API for itself. A setup from before this grant was added has six, and stays usable.

Each command that names a tenant holds a lock on `contract/private/` until it ends. A second command that starts in this time changes nothing, says that another one is running, and exits with status 1.

The secrets and the certificate end after 7 days. The password of the enabled user has no end, so it works until the teardown.

#### 14.1.1. Access to the Tenant

`--client` names a public client that the owner registers by hand with the redirect URI `http://localhost`. The setup asks for the delegated permissions `Application.ReadWrite.All`, `DelegatedPermissionGrant.ReadWrite.All`, `User.Read`, and `User.ReadWrite.All` of Microsoft Graph. Its token stays in memory, and it asks for no refresh token.

Both sign-ins use the authorization code flow. The owner opens an address in any browser and pastes the address at which the browser ends, so multi-factor authentication works and nothing has to listen at the redirect URI.

Five more requests of the second sign-in use the same browser session, and each can be skipped. The owner opens all six addresses in one new private window, because a session of the administrator would change the answers.

The setup and the teardown go on only after the owner types the display name of the tenant, which guards against the wrong tenant. The setup then counts the users and the application registrations. If either count is above one, the tenant holds more than its owner and the application for the setup, and the setup goes on only after a typed `yes`.

#### 14.1.2. Removal

The setup writes each object to `contract/private/tenant.json` before it requests it, so that an interrupted setup leaves nothing unknown. The teardown refuses a file with a value that no setup writes, before it sends a request.

The teardown reads each object again, and deletes it only if its name, its client ID, and its marker are those of the run. For a grant or an assignment, both ends must be objects of the run, and its scope or role must match. A changed state file can therefore not direct it at another object.

The file holds the time before each creation, each deletion, and each removal from the deleted items. The check of the file refuses a time before the start of the setup, a deletion before its creation, and a removal before its deletion. It also refuses a finished setup that lacks an object.

A started teardown makes the setup unusable for the checks, because a tenant with a part of the objects gives other answers.

An object counts as removed when Graph confirms the deletion. A new object can be missing from an answer, and so can a deleted one among the deleted items (Assumed: no source gives the delay). An absence therefore counts only 10 minutes after the last request that created, deleted, or finally removed the object, or after the answer to its deletion if that is later. A deletion that Graph answers with HTTP 404 is an absence too. Until then the object stays in the file and the command exits with status 1.

A teardown can end before the answer to a deletion arrives. The next one then looks for an application or a service principal among the deleted items at once, and goes on to the final removal if the object there has the marker of the run. A user waits for the 10 minutes.

The setup repeats the creation of an object that refers to a new one when Graph answers with HTTP 404 or 400, and a change of a new application only after 404 (Assumed: no source gives the status for an object that a part of the directory does not know yet).

The setup and the teardown also pause when Graph asks for it, and they say so before each long pause. All pauses of one request together last at most 10 minutes. If Graph asks for more, the command ends and says how long to wait.

Entra ID keeps a deleted object for 30 days (Documented, [DELETED]). The teardown removes the applications and the service principals for good. It knows only the objects in its file, so at the end it names the prefix to look for in the admin center. The two users stay among the deleted items, because their final removal needs the permission `User.DeleteRestore.All` (Documented, [PURGE]).

#### 14.1.3. Report

The first line of a report names the target, the phase, and the date. Every other line holds one fact with the expectation, the observation, and a verdict:

| Verdict | Meaning |
| --- | --- |
| `confirmed`, `differs` | The observation is, or is not, what the emulator is expected to do |
| `recorded` | The fact has no expectation |
| `not available` | The emulator does not have the flow |
| `not observed` | A step did not happen, a connection was lost, the service refused it because of load, or the answers do not decide the fact. The line gives the reason. |

The facts of `client-assertion` depend on the clock of the computer. They are `not observed` when the clock differs by more than 10 seconds from the `Date` header of the service, because the nearest limit that they test is 30 seconds away. An answer without a readable `Date` header skips this comparison.

The line `exp against the assertion` compares the expiry of On-Behalf-Of tokens with the expiry of their assertion. A random lifetime can end before the assertion by chance, so the check makes up to 20 exchanges and ends at the first token that expires more than 5 seconds later than the assertion.

Without a later token, the line reports a cap only if at least two tokens expire within 5 seconds of the assertion, and it is `not observed` otherwise. If the lifetimes are random and evenly spread from 3,600 to 5,400 seconds, a service without a cap is reported as capped in about 0.04 % of the runs. The line is `not observed` in about 5 % of the runs without a cap, and in about 9 % of the runs with one. The run against the emulator sets the shortest lifetime for the assertion, so chance cannot fail it.

A value that is missing or has another type is an observation too, such as `absent` or `no number`, and it costs only the facts that need it.

The lines `error-text` show the field names and the message of the first token endpoint answer with each error code, and the lines `not covered` name what the run leaves out. Two reports can have different lines, so they are compared by behaviour and fact and not by position. A new report keeps the earlier one under a name with `-earlier-` and a number, because a run with a lost connection can hold fewer facts.

A check that fails because of its own program costs only its own facts, and the terminal names it. After such a failure or a failed request, the command writes the report, exits with status 1, and gives the repetition as the next step. A step that the owner skipped changes neither.

If a request fails before the first check, every fact of the report is `not observed` with that reason. The command ends without a report if the first sign-in gives no token for another reason, such as a skipped address, or if the service does not accept a new secret within 5 minutes.

A report is public, so it holds only numbers, booleans, placeholders, and members of closed sets, such as the names of claims and headers, the messages of the error catalogue, and some messages of UserInfo (Assumed: no source lists them). The one exception is the code at the start of a UserInfo message, which is `IDX` and five digits. Everything else becomes `{withheld}`, the line names the kind of the value, and the terminal says where the owner can read it.

A second check searches each observed value, and the answer of the service at the end of a reason, for known values and for the shape of an identifier, an address, or a credential. It runs when the line is made and again at the end of the run, because a later answer can make a private value known. A confirmed line and the rest of a reason need no check, because they are text of this program.

Raw answers and the addresses that the owner pastes during the checks go only to `contract/private/raw/`, which git ignores and only its owner can read. They hold tokens, so the owner deletes `contract/private/` after the review. Section 17 names the residual risk.

## 15. Text for People

Hard Rule 18 of `AGENTS.md` restricts the running joke. It may appear only in `README.md`, the name of the generated CA, the help text of the command line, the start page at `{base}/`, and the footer of the login page.

### 15.1. Start Page

The content of the start page is a proposal. `{base}/` answers GET and HEAD with the same page in both host modes, so a person who opens the login host in mode B by mistake learns what answers there. Any other method gets 405, as at the other endpoints.

- It says that it is not Microsoft Entra ID but `fakedoor`, an unofficial emulator for tests.
- It says that the signing keys are public and that the emulator must never protect anything real.
- It shows the version, the base URL, and the form of the discovery address, in which `{tenant}` stands for the ID or a domain of a tenant.
- It links to the health endpoint and to the list of tenants in the control API. It shows no tenant itself.
- It ends with a line from the sketch that gave the project its name, below everything that a person needs.

The page is plain HTML without a script, a form, or an external resource, and has the headers of the logout page. It repeats nothing from the request. The links are relative, so they also work under another name than that of the base URL.

A request to the start page names no tenant, so only the process log records it. No fault applies to it.

## 16. Open Questions

This document has no open question of its own. Section 8 of `docs/design/roadmap.md` asks about the content of the start page.

## 17. Security Considerations

The emulator assumes that everyone who can reach it is trusted. It defends its host against malformed input and its users against leaking a real secret, and nothing else.

**A container that publishes the port exposes the control API with it. Run the container only on a private test network.**

| Threat | Treatment | Residual risk |
| --- | --- | --- |
| Forged tokens. The signing keys are public. | The start page and the description in the image say so. The default v2.0 issuer names the emulator's host. | v1.0 tokens carry the real `sts.windows.net` issuer, and mode B uses the real v2.0 issuer. A system that skips signature checks, or trusts the public keys, accepts them. |
| Anyone who reaches the control API controls the emulator. | The default bind address is loopback. | A container binds a wider address. |
| A web page sends requests to the control API. | The control API requires the JSON content type and sends no cross-origin headers. | A local program is not stopped. |
| A page of another site answers the login page or the consent page. | The emulator refuses the form if `Sec-Fetch-Site` is present and is not `same-origin`, or if only `Origin` is present and names another origin. No page can remove these headers. Other sites cannot show either page in a frame (`X-Frame-Options: DENY`). | A client that sends neither header is accepted, because it is no browser. |
| A session is stolen or guessed. | The cookie holds 32 random bytes, which no token, log, or page shows. It is `Secure` and `HttpOnly`, and its name has the prefix `__Host-`. `SameSite` is `None`, because a client can open the authorize endpoint in a frame or by a form post from its own site. | Any site can start a silent sign-in, as with Entra ID, but the response goes only to a registered redirect URI. |
| A page of another site ends a session through the logout endpoint. | None, because an application on another site signs its users out in this way. | A test that opens such a page signs in again. |
| A request injects a script or an open redirect. | Every text on a page is escaped. Before the redirect URI is known to be registered, an error shows a page. | None known |
| A real secret arrives by mistake. | SECRET-1 and SECRET-2 of the coding standard, and Section 12. | The secret was still sent over the network, so its owner should replace it. A secret that contains `&` and is sent without escapes falls apart into two parameters. If an equals sign and more text follow the `&`, the log records the text between them as a name. The log also records the scopes as they were sent. |
| Data of a real tenant leaves the owner's computer, or the commands of Section 14.1 change an object of somebody else. | The closed sets and the ownership checks of Section 14.1. The owner types the name of the tenant before a change, and confirms again when it holds other objects. The administrator token stays in memory. | `contract/private/` holds working credentials and tokens until the owner deletes it. A public word in a report can also be a private name, which the report does not show. |
| A test reaches the real service at `login.microsoftonline.com`, `graph.microsoft.com`, or `graph.windows.net`, as Section 7.3 describes. | Tests use invented secrets and tenants. | The emulator cannot log or stop requests that it never sees. |
| Outbound provisioning is pointed at an internal address. | Only the control API sets targets. | The emulator can call any address that its host can reach. |
| The generated CA stays trusted on a developer's computer. | The CA key is never written, as Section 7.1 says. The name of the CA tells a person who finds it where it came from. | A supplied CA is the user's responsibility. |
| Oversized or malformed input. | Section 13, and errors in place of panics. | A flood of requests slows the emulator, because signing uses CPU time. A client that opens every connection and keeps them busy keeps others out. A client that sends more than 32 MiB in unfinished bodies can make other bodies above 64 KiB fail with HTTP 503 until its own time out after 30 s. |

Dependencies follow Section 12 of the coding standard. `aws-lc-sys` compiles native code in a build script, so building the emulator runs code from that dependency.

## 18. Operational Considerations

At startup, the program reads its configuration and the seed file, binds the address, creates the tenants of the seed, prepares the certificates, and writes the CA file. It binds before the last three steps, because the default base URL needs the port, and because a second start on the same address then fails before it replaces the CA file of the first.

It then prints the base URL on standard output and accepts connections. Port 0 selects a free port, which the default base URL uses.

An open port does not mean that the emulator is ready, because connections wait until the start is complete. A script waits for that line, or for HTTP 200 from `/_fakedoor/v1/health`. On `SIGTERM` or `SIGINT`, the server stops accepting connections, finishes open requests within a short limit, and exits with status 0.

The program listens for these signals before it reads the seed file or binds the address, because the kernel discards a signal that the first process of a container does not handle. A signal also ends a start that still waits, such as for a seed file that is a pipe, with status 0.

No crate has a Cargo feature. The published image covers Linux on x86-64 and ARM64. The same platforms are proposed for a published binary.

### 18.1. Container Image

The image holds the static binary `/fakedoor`, the licence texts in `/licenses`, and the empty directory `/ca`. It has no shell, runs as user and group 65532, and works with a read-only root file system and without any capability. `just image` builds it.

The user sets `--base-url` to the name that clients use. The image sets the environment variable `FAKEDOOR_BIND` to `0.0.0.0:8443`, which replaces the default of `--bind`.

The health check of the image is `/fakedoor --check-health`. It asks for `/_fakedoor/v1/health` at the address in `FAKEDOOR_BIND`, and it accepts any certificate, because it sends no secret and may not know the CA. For `[::]`, it tries `[::1]` and then `127.0.0.1`, because a container can have IPv6 turned off.

The check gives up after 4 s, so that it can report the cause before Docker ends it after 5 s. Docker repeats it every second during the first 10 s and then every 5 s, and three failures after the first 10 s make the container unhealthy. These numbers are design choices.

A health check cannot see the command of its container, so a container that sets another port with `--bind` counts as unhealthy, and so does one that binds port 0. The container has to set the port in `FAKEDOOR_BIND` instead. When both are set and differ, the emulator writes a warning to standard error.

A client gets a CA certificate that it can trust in one of these ways:

- With `--ca-file /ca/ca.pem` and a named volume at `/ca`, other containers mount the same volume. The emulator writes the file before it becomes healthy, so a client that waits for the health check finds it.
- The computer that runs the container copies the file out of it, such as with `docker compose cp entra:/ca/ca.pem .` after `docker compose up --detach --wait entra`.
- A directory of that computer, mounted at `/ca`, has to be writable for the user of the container. With Docker that runs as root, the option `--user` can name the numeric user and group that own the directory. With rootless Docker, the person who runs Docker is root in the container, so that option is `--user 0` for a directory of that person.
- With a supplied certificate, the mounted files have to be readable for the user of the container, and `/ca` is not used.

A new volume takes over the owner of `/ca`. A volume that already has content keeps its own owner, and a new volume at another path belongs to root. The emulator cannot write to a volume that belongs to another user.

A restart replaces the CA file in one step and keeps its permissions, so no client reads a part of it. A client that mounts only the file and not its directory keeps the old one. The emulator writes in place when it cannot replace the file without a change to its owner or group, or when the file is itself a mount point.

Tests that run on the computer itself, or in the steps of a CI job, need no compose file. These commands use the default base URL `https://localhost:8443`, and the image has to exist on the computer:

```sh
docker run --detach --name entra --publish 127.0.0.1:8443:8443 fakedoor --ca-file /ca/ca.pem
for _ in $(seq 60); do
    [ "$(docker inspect --format '{{.State.Health.Status}}' entra)" = healthy ] && break
    sleep 1
done
docker cp entra:/ca/ca.pem /tmp/ca.pem
```

The loop has a limit, because a container that stopped never becomes healthy. The file has to come from a layer or a volume, because `docker cp` cannot read a tmpfs, so a container with `--read-only` needs a volume at `/ca`.

Another port on the computer needs `--base-url` with that port, such as `--publish 127.0.0.1:9443:8443` with `--base-url https://localhost:9443`, because the emulator cannot see the mapping.

A seed file is mounted into the container, such as with `--volume /tmp/seed.json:/seed.json:ro` before the name of the image and `--seed-file /seed.json` after it. User 65532 has to be able to read the file, and also a file for `--outbound-ca-file`, which is mounted in the same way. Section 9 gives the format of a seed file, and Section 7.4 what each client library needs to use the emulator.

A CI service that starts a container for a job, such as a service container of GitHub Actions, pulls its image from a registry. It therefore needs a published image, which Section 18.4 describes. The option `--ca-file /ca/ca.pem` belongs in the command of that container, and a step of the job gets the file with `docker cp` and the ID of the container.

A job that itself runs in a container reaches the emulator under the name of the service, so `--base-url` has to contain that name.

The setting `ports` has no effect on the internal network of the two compose examples, so a client on the computer needs a network like the one in Section 7.2.

`container/THIRD-PARTY-NOTICES.txt` holds the licence texts of the crates in the binary. `just notices` generates it from `Cargo.lock`, and `just check-notices` fails when it is out of date. The image also carries the notices of the Rust standard library, which come with the toolchain, and of musl, because the static binary contains both. It carries the licences of the two repositories from which the tables of `fakedoor-graph` come too, because no Cargo tool sees those files.

### 18.2. Port 443 in a Container

Docker lets the user of the image bind port 443 without a capability, because it sets `net.ipv4.ip_unprivileged_port_start` to 0 in the network namespace of each container. This was observed on 2026-12-25 with rootless Docker Engine 29.10.2 on Linux. No other runtime has been checked.

The same test with that setting at 1024, the default of Linux, shows what a stricter runtime needs:

| Container | Result on port 443 |
| --- | --- |
| User of the image | The start fails with `Permission denied` |
| User of the image, with the capability `NET_BIND_SERVICE` | The start fails in the same way |
| Root, with only `NET_BIND_SERVICE` | The emulator listens |

Such a runtime therefore has to set `net.ipv4.ip_unprivileged_port_start` to 443 or less for the container, as Docker does with `--sysctl`. A container on the network of its host uses the setting of the host.

The other choice is to run the container as root with that one capability. Root without the capability `DAC_OVERRIDE` cannot write the CA file to `/ca`, which belongs to the user of the image, so such a container also needs that capability, a directory that root owns, or a supplied certificate.

### 18.3. Failures and Recovery

| Failure | Behaviour | Recovery |
| --- | --- | --- |
| The address is in use, the seed file is invalid, or a certificate path or the outbound CA file cannot be used | The start fails and names the cause | Correct the cause |
| The container stays unhealthy although the emulator started | A client that waits for the health check never starts | Set the port with `FAKEDOOR_BIND` and not with `--bind` |
| The CA file cannot be written in a container | The start fails and names the file | Mount a volume at `/ca`, or check the owner of the mounted directory |
| A client rejects the certificate | The TLS handshake fails | Trust the CA file of the current start, or supply a certificate and CA (Section 7.1) |
| A client reports an unknown authority or issuer | The client stops before it requests a token | Check the base URL and the setting in Section 7.4 |
| The process restarts | All state is gone | Create the tenants again, or use a seed file |

### 18.4. Published Pre-releases

**The signing keys of the emulator are public. No system with real data may trust them, and a published image does not change that.**

Only pre-releases are published. Each version has one tag, such as `0.1.0-alpha.1`, and there is no `latest` and no other tag that moves.

The image has the name `ghcr.io/g-whiz/fakedoor`, which covers Linux on x86-64 and on ARM64.

A user pins the image by its digest, because whoever can write the package can move a tag. The summary of the workflow run that published the version prints the full reference, which has this form:

```text
ghcr.io/g-whiz/fakedoor:0.1.0-alpha.1@sha256:<64 hexadecimal digits>
```

After the version `0.1.0-alpha.1` is published, this command prints its digest:

```sh
docker buildx imagetools inspect ghcr.io/g-whiz/fakedoor:0.1.0-alpha.1
```

The workflow `.github/workflows/publish-image.yml` starts when a version tag of git is pushed, such as `v0.1.0-alpha.1`, and works in three steps:

1. It refuses a tag without a pre-release part, a tag on a commit that is not on `main`, and a tag that differs from the version in `Cargo.toml`. The workspace version therefore holds the pre-release part, and `fakedoor --version` prints it.
2. On a computer of each platform, it builds the image, stores it in a registry on that computer, and runs `just check-image` and `just contract-image` against the stored image.
3. When both platforms have passed, a job copies the two stored images to the public registry by their digests and joins them under the version. If the version exists with the same two images, the job changes nothing and prints the reference. It refuses a version that exists with other images, and two images with different commits.

The tested images are the published ones, because the digests stay the same. Only the third step can write packages, and it neither builds nor starts the emulator. `just publish-image-self-test` tests the first and the third step with a registry on the same computer.

The image carries its version and its commit in the labels `org.opencontainers.image.version` and `org.opencontainers.image.revision`. It has no software bill of materials and no record of its provenance. A record without a signature proves nothing, and a signed one would need another permission for the workflow.

Three facts limit what the workflow protects:

- Its checks guard against mistakes and not against a person with push access, because GitHub runs the workflow file of the tagged commit. The control is who has push access.
- It does not check the result of CI. The owner pushes the tag only after CI has passed for that commit, and pushes that one tag by its full name, such as `refs/tags/v0.1.0-alpha.1`. GitHub starts no workflow when more than three tags are pushed at once [GH-PUSH].
- The page of the package on GitHub shows no warning about the public keys. GitHub takes that text from annotations of the joined manifest [GH-CONTAINER], and the manifest lists that Docker makes on the runners have none. The warning is in the label `org.opencontainers.image.description` of the image and in the summary of the run.

After a failed run, the owner first looks whether the version exists, with the command above:

- If it does not exist, all jobs are run again. The answer 403 means that the package does not exist or is private. The list of packages of the account on GitHub shows which.
- If it exists, it is published, and the command shows its digest. Running only the failed job again, within the 7 days for which the tested images are kept and before all jobs are run again, prints the reference in the summary. Running all jobs builds images with other digests, which the third step refuses.

**Nobody may delete untagged versions of the package as a clean-up.** The two platform images of a good version have no tag of their own. They look the same as the images that a failed run can leave behind.

A published version with a defect stays as it is, and the next version replaces it.

## 19. References

All pages were read on 2026-12-24 unless an entry says otherwise.

- [APP-SP] Microsoft, "Apps and service principals", <https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals>.
- [ASSIGN] Microsoft, "appRoleAssignment resource type", Microsoft Graph, read on 2026-12-25, <https://learn.microsoft.com/en-us/graph/api/resources/approleassignment>.
- [CERT] Microsoft, "Certificate credentials", <https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials>.
- [DELETED] Microsoft, "directory resource type", Microsoft Graph, read on 2026-12-25, <https://learn.microsoft.com/en-us/graph/api/resources/directory>.
- [GH-CONTAINER] GitHub, "Working with the Container registry", read on 2026-12-25, <https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry>.
- [GH-PUSH] GitHub, "Events that trigger workflows", section "push", read on 2026-12-25, <https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#push>.
- [MSAL-GO] Microsoft, MSAL Go, `apps/confidential/confidential.go` at v1.10.1, <https://github.com/AzureAD/microsoft-authentication-library-for-go/blob/v1.10.1/apps/confidential/confidential.go>.
- [MSAL-JAVA] Microsoft, "Instance discovery", MSAL Java, <https://learn.microsoft.com/en-us/entra/msal/java/advanced/instance-discovery>.
- [MSAL-JS] Microsoft, MSAL.js, `UrlString.ts` and `Authority.ts` on the branch `dev`, <https://raw.githubusercontent.com/AzureAD/microsoft-authentication-library-for-js/dev/lib/msal-common/src/url/UrlString.ts>.
- [MSAL-NET] Microsoft, "WithInstanceDiscovery", MSAL.NET, <https://learn.microsoft.com/en-us/dotnet/api/microsoft.identity.client.abstractapplicationbuilder-1.withinstancediscovery>.
- [MSAL-PY] Microsoft, MSAL Python, `authority.py` on the branch `dev`, <https://raw.githubusercontent.com/AzureAD/microsoft-authentication-library-for-python/dev/msal/authority.py>.
- [MSAL-PY-CACHE] Microsoft, MSAL Python 1.38.0, `msal/throttled_http_client.py`, read in the published package, <https://pypi.org/project/msal/1.38.0/>.
- [PURGE] Microsoft, "Permanently delete item (directory object)", Microsoft Graph, 2025-11-17, <https://learn.microsoft.com/en-us/graph/api/directory-deleteditems-delete>.
- [REFRESH] Microsoft, "Refresh tokens", <https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens>.
- [ROLLOVER] Microsoft, "Signing key rollover", <https://learn.microsoft.com/en-us/entra/identity-platform/signing-key-rollover>.
- [SCOPE] Microsoft, "permissionScope resource type", Microsoft Graph, read on 2026-12-25, <https://learn.microsoft.com/en-us/graph/api/resources/permissionscope>.
