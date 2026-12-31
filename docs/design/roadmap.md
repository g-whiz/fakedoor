# Roadmap

| Field | Value |
| --- | --- |
| Status | Approved |
| Date | 2026-12-31 |
| Applies to | The order in which the emulator is built |

## Abstract

This document orders the work on the emulator. Phase one makes it complete enough for the CI of an application that relies on Entra ID, in five milestones with exit criteria that a test can check. Phase two adds the rest of what can reasonably be reproduced. The document also lists the behaviours to confirm against a real tenant.

## 1. Introduction

An agent reads this document to learn the order of the milestones and what each must prove. The issues on GitHub hold the status of each feature and what is planned next, an owner decision of 2026-12-29. The designs are in `docs/design/architecture.md`, `docs/design/protocol.md`, `docs/design/provisioning.md`, `docs/design/graph.md`, and `docs/design/sample-data.md`. Project Status in `AGENTS.md` records what exists.

The order of the two phases is an owner decision of 2026-12-24. The place of Microsoft Graph in phase two and the order of its items are owner decisions of 2026-12-29 and 2026-12-30, and the place of item 17 is one of 2026-12-31 (Section 5). The milestones, the order among the other items from 9 to 18 of phase two, and the numbers in the exit criteria are proposals.

## 2. Terminology

`docs/design/architecture.md` defines control API, instance discovery, SCIM, and OBO. This document adds:

- milestone: A set of features that is merged and usable before the next one starts.
- exit criterion: A statement that an automated test proves, unless it names a manual step.
- contract suite: The contract tests that Section 14 of `docs/design/architecture.md` describes.
- CAE: Continuous access evaluation, by which an API rejects a token before it expires.

## 3. Principles

1. Phase one covers sign-in, app-to-app access, delegated access, and provisioning. Phase two then adds as much of the remaining feature set as can reasonably be reproduced.
2. A known feature that is not built yet returns HTTP 400 with an error that names it.
3. Each phase two item gets its own design section, with evidence, before any code.
4. The checks marked "Early" in Section 7 run as soon as a test tenant is available, independent of the milestones.

## 4. Phase One

### 4.1. M1: Server and Client Credentials

Depends on: nothing.

Scope: the server, TLS, tenants, control API, seed file, emulated clock, request log, error format, basic fault injection, discovery, key set, instance discovery, client credentials with a secret or a certificate, `roles` and `idtyp`, configurable access token lifetimes, and the contract suite.

Exit criteria:

- The contract suite passes in mode A and in mode B. In each mode, MSAL Python and MSAL Go obtain an app-only token with a secret and with a certificate.
- An app-only token for the API in the seed of Section 9 of `docs/design/architecture.md` has the `idtyp`, version, issuer, and lifetime that the section promises.
- A standard JWT library validates a version 2.0 token of that kind from the discovery document alone. The v2.0 document does not name the issuer of a version 1.0 token.
- `roles` lists the assigned app roles and is absent when there are none.
- Two tenants with the same client ID accept only their own secrets.
- An injected AADSTS code, status, delay, and dropped connection each apply to exactly `count` requests in the request log.
- A secret sent in a request appears in neither the request log nor the process output.

### 4.2. M2: User Sign-In

Depends on: M1.

Scope: authorization code with PKCE, login page with a consent step, consent errors, auto-approve, ID tokens, `sid`, UserInfo, refresh tokens with rotation, resource switching and revocation, groups and overage, minimal logout, and the container image. An application sees the overage claims, and the Graph lookup behind them arrives with the directory subset in phase two.

Exit criteria:

- MSAL Python completes a sign-in through the login page and one through auto-approve. With the seed of Section 9 of `docs/design/architecture.md`, the delegated access token has `email`.
- A second redemption of a code fails, as does a redemption after the clock passes the lifetime of the code.
- A refresh token obtains a token for a second resource, and fails after its sessions are revoked.
- A scope without a grant returns AADSTS65001 with auto-approve. Accepting consent on the login page creates the grant.
- A request with a `spa` redirect URI returns the unmodelled response.
- A user in 200 groups gets `groups`, and a user in 201 gets the overage claims.
- The contract suite passes against the container image.

### 4.3. M3: Delegated Access

Depends on: M2, for user tokens and grants.

Scope: OBO with chains and the tenant properties `oboCopySid` and `oboCapExpiry`, token minting for negative tests and for agent identities, and key rotation.

Exit criteria:

- MSAL Python and MSAL Go each complete an OBO exchange, and a chain of three APIs keeps `oid` and `tid`.
- OBO rejects an app-only assertion, a wrong audience, and an expired assertion with the errors in `docs/design/protocol.md`.
- A minted token that is expired, has a wrong audience, or is signed by an unpublished key fails validation in a standard JWT library.
- After one rotation, new tokens carry a new `kid` from the key set, and an earlier token still validates. After a second rotation, the earlier token fails.
- A minted agent identity token carries the claims in `docs/design/protocol.md`.

### 4.4. M4: Provisioning

Depends on: M1. It can run in parallel with M2 and M3.

Scope: everything in `docs/design/provisioning.md`, which includes users and groups, both dialects, and `--outbound-ca-file`. The default dialect is in this milestone because recordings of real traffic exist for it.

Before a crate that bundles the public roots is added, such as `webpki-roots`, its licence is checked as Section 12 of `docs/rust-coding-standards.md` requires.

Exit criteria:

- An initial cycle, an incremental cycle, and an on-demand run each start from the control API and end without a timer.
- User requests match the recordings in both dialects, apart from the differences that Section 14 of `docs/design/provisioning.md` allows.
- Group requests match Microsoft's published samples, and the group probe filters on the attribute by which the job matches groups.
- Creating, changing, disabling, and permanently deleting a user produce the requests in `docs/design/provisioning.md`.
- A mapping with an ordered list of attributes sends the first non-empty value.
- A response body over the limit gives the reaction code `response_too_large`.
- A job with a scoping filter or an accidental deletion threshold returns HTTP 400.

### 4.5. M5: Hardening and First Release

Depends on: M1 to M4, a test tenant, and the owner's go-ahead to publish.

Scope: the injected outcomes in Section 11.1 of `docs/design/protocol.md`, a test of every error code, parallel load, a full contract run against a real tenant, the start page at the base URL, and the first release. Pre-releases of the container image, which Section 18.4 of `docs/design/architecture.md` describes, do not wait for this milestone.

Exit criteria:

- Every AADSTS code in Section 11 of `docs/design/protocol.md` has a test for its body and status.
- With 100 tenants under parallel sign-in, no response or log entry holds an identifier of another tenant.
- The start page names the emulator and says that its signing keys are public.
- Reaching each limit in Section 13 of `docs/design/architecture.md` has the effect that the table states, and the next valid request succeeds.
- Manual step: the contract suite passes against a real tenant, except for tests marked emulator-only.
- Every "Assumed" record that the run covered is now "Observed" or corrected.

## 5. Phase Two

The owner decided on 2026-12-29 that Microsoft Graph comes first in phase two, and that the Microsoft infrastructure that can be queried through it gets a reasonably realistic mock wherever that is reasonable. On 2026-12-30, the owner approved the division of this work into items 1 to 8 and their order, and decided that all of them come before item 9. The owner looks at the order again after item 2.

On 2026-12-31, the owner moved item 17 forward. The work goes in this order:

1. Item 1, and the reads of users and groups of item 2.
2. Custom claims, the first part of item 17.
3. The v1.0 endpoints, the second part of item 17.
4. The rest of item 2, and then the other items in the order of their numbers.

Item 17 keeps its number, because other sections and documents cite items by number.

Evidence and difficulty are judgements from the published sources.

| Item | Contents | Why at this place | Evidence | Difficulty |
| --- | --- | --- | --- | --- |
| 1 | Microsoft Graph, foundation: addresses, authorization, permissions, query options, errors, and batches | Every other Graph item needs it | Good for the formats, thin for error texts | Medium |
| 2 | Microsoft Graph, directory: users, groups, membership, applications, service principals, grants, and the organization, then delta and optional replication lag. Assignment of built-in directory roles to users. | Lets an application read the directory and resolve a group overage. A delegated write needs a role. | Very good for reads, good for the rest | Medium to high. Filter support varies by property. |
| 3 | Teams, with the bot connector | An application sends messages through a bot, whose tokens the emulator can issue | Good for requests, thin for errors | Medium |
| 4 | Mail, calendar, and contacts | The connected organization needs mailboxes and calendars | Good | Medium. Recurrence and time zones. |
| 5 | Files, sites, and lists | The connected organization needs drives and sites | Good for files, partial for lists | Medium |
| 6 | Connected organization, and change notifications | A new team then has a site and a mailbox, and an application learns of changes | Very good for notifications, partial for the rest | Medium to high. Encryption, retries, and calls to other hosts. |
| 7 | Governance: policies, privileged roles, reviews, and the audit and sign-in logs | The emulator performs the logged events itself | Good for logs, partial for the rest | Medium to high. State changes are not documented. |
| 8 | Workloads with prepared data only | Serves reads whose real values come from engines and devices | Good | Low |
| 9 | Code redemption for single-page applications, then device code, password grant (ROPC), and implicit and hybrid flows | MSAL.js in a browser cannot redeem a code without the first. The rest completes sign-in for command-line tools. | Very good for device code, good for the rest | Low to medium |
| 10 | `common` and `organizations`, multi-tenant applications, guests | Many applications accept more than one tenant | Good | Medium. Refresh tokens stop being bound to one tenant. |
| 11 | Admin consent endpoint | Builds on multi-tenant applications | Good for v2.0, thin for v1.0 | Low |
| 12 | Directory roles in tokens and lists, and distribution lists. `DirectoryRole` and `All` give `wids` with role template IDs, `SecurityGroup` adds directory roles to `groups`, and `All` also adds distribution lists. | Completes the values of `groupMembershipClaims` | Good, from the sources FED and ATREF of `docs/design/protocol.md` | Low |
| 13 | SCIM provisioning: simulation of retry intervals and quarantine | Lets a test check how a job recovers from failures of its target | Good, from the source S4 of `docs/design/provisioning.md` | Medium |
| 14 | Workload identity federation, managed identity endpoints, and agent identity flows | Replaces secrets in deployed workloads | Good. Federation error codes come from captures. | Medium. Fixed paths and addresses. |
| 15 | SAML sign-in and logout, and front-channel logout | Serves older enterprise applications | Good for sign-in, partial for logout | High. XML signatures. |
| 16 | Conditional Access and CAE outcomes | Injected codes from phase one already cover the token endpoint | Thin for errors, good for the claims challenge | Low as injected outcomes |
| 17 | Custom claims: directory extensions, claims mapping policies, and `xms_edov`. Then the v1.0 endpoints. Custom claims providers and claims transformations come later, without a place in the order yet. | Comes directly after the reads of users and groups of item 2, by the owner decision above. Serves applications that customize claims, and older ones. | Good for the configuration of custom claims, thin for errors and value types. Partial for the v1.0 endpoints. | Medium |
| 18 | External ID | A separate product with its own hosts and API | Partial | Medium |

`docs/design/graph.md` specifies items 1 and 2, and says what each of the items 3 to 8 contains. Section 10.8 of `docs/design/protocol.md` specifies the custom claims of item 17. `docs/design/sample-data.md` specifies a sample organization that starts with item 2 and grows with each workload, and a program that generates others.

## 6. Out of Scope

- A Conditional Access policy engine, for the reason in Section 11 of `docs/design/architecture.md`.
- An admin portal. The control API and the seed file do its work.
- Real throttling accounting. A test needs the 429 response, which a fault provides.
- Kerberos, and client authentication with mutual TLS.

## 7. Behaviours to Confirm

The full contract run in M5 covers the rows not marked "Early", ordered by how much code and how many tests they affect. "Used from" is the first milestone that relies on the assumption.

| Order | Behaviour to confirm | Used from | What depends on it |
| --- | --- | --- | --- |
| Early | OBO keeps `sid`, and its token can outlive the assertion | M3 | Every OBO chain, session tracking |
| Early | `sub` in a user's access token is pairwise for each resource | M2 | Every API that stores `sub` |
| Early | Live SCIM group traffic: probe attribute, batch size, membership check, and `DELETE` | M4 | Group provisioning |
| 4 | `iat` and `nbf` are 300 s before issue, and `ext_expires_in` equals `expires_in` | M1 | Every token |
| 5 | How client assertions treat clock skew, `jti` reuse, and other forms of `aud` | M1 | Every certificate sign-in |
| 6 | Success bodies and headers for the code and refresh grants, and the returned `scope`, including a resource named by its GUID and a Microsoft Graph scope in its full form | M2 | Every sign-in |
| 7 | Which authorize errors redirect and which show a page | M2 | Error handling in web applications |
| 8 | OBO works across more than two APIs and accepts v1.0 and v2.0 assertions | M3 | Every OBO chain |
| 9 | OBO and refresh requests drop an OIDC scope without a grant and still give AADSTS65001 for a resource scope, and an OBO token always has `oid` | M2 | Every OBO and refresh request from MSAL |
| 10 | OBO for the caller's own Application ID URI gives AADSTS90009 | M3 | APIs that request a token for themselves |
| 11 | A rotated refresh token starts a new lifetime, and code reuse revokes no issued token | M2 | Tests of long sessions |
| 12 | SCIM request headers, and the reaction to 409, 429, and 5xx | M4 | Error handling in SCIM servers |
| 13 | When the same code returns `invalid_grant` or `interaction_required` | M5 | Injected Conditional Access outcomes |
| 14 | Body and headers of a 429 response | M1 | Tests of client retries |
| 15 | The outcome of a sign-in with `offline_access` as the only scope | M2 | Clients that ask for a refresh token alone |
| 16 | Values of `xms_idrel` and the facet claims beyond the documented ones | M3 | Agent identity tokens |
| 17 | A code yields an ID token when only the token request names `openid`, as MSAL Go does if the application leaves it out of the authorize URL | M2 | Sign-in with MSAL Go, which finds no account without an ID token |
| 18 | Revoking the sessions of a user ends the browser session and gives AADSTS50173 for an outstanding code, and an ID token from a refresh has no `nonce` | M2 | Tests of revocation, and applications that check `nonce` after a refresh |
| 19 | A refresh gives AADSTS50105 after the user loses the assignment that the client requires, and a code that is not yet redeemed does not | M2 | Tests that remove the access of a user |
| 20 | A refresh returns an ID token when its own `scope` leaves out `openid` | M2 | Applications that read an ID token after a refresh for another API |
| 21 | `.default` with the client's own client ID gives an access token whose `aud` is the client. Without consent to itself it gives AADSTS65001, although the documentation lists AADSTS90008 for a token for itself. | M2 | Clients and APIs that request a token for themselves |

These rows belong to items of phase two, so "Used from" names the item of Section 5. The run in M5 does not cover them.

| Order | Behaviour to confirm | Used from | What depends on it |
| --- | --- | --- | --- |
| 22 | Microsoft Graph gives 401 for a token with a wrong audience, a wrong signature, or no token, with the texts in Section 9.5 of `docs/design/graph.md` | Item 1 | Every client that tells 401 from 403 |
| 23 | The rights of a member without a role, which roles can create a grant, and whether a role keeps the creator of a group from becoming its owner | Item 2 | Every delegated write |
| 24 | The bodies of the validation and conflict errors, first for a duplicate `userPrincipalName`, app role assignment, or grant | Item 2 | Tools that create objects and continue after a conflict |
| 25 | The errors of the query options: an unknown property in `$select`, `$top` out of range, `/$count`, and `not` without the header | Item 1 | Clients that build queries |
| 26 | `id` can be filtered and is absent when `$select` does not name it, names are compared with case, and `$search` matches the start of a token | Item 1 | Every list and every query |
| 27 | A next link without `ConsistencyLevel`, a changed page token, and the lifetime of a page token | Item 1 | Clients that follow pages |
| 28 | An expired delta token gives 410 after 7 days, and when `members@delta` appears | Item 2 | Clients that synchronize the directory. The expiry needs a wait of a week. |
| 29 | Which identifiers stay reserved after a soft delete, what a restore brings back, and the error of a restore that conflicts | Item 2 | Tests of deletion |
| 30 | The bodies of batch errors, and of an item whose dependency failed | Item 1 | Clients that send batches |
| 31 | `memberOf` and `getMemberObjects` contain directory roles, and the page sizes of memberships | Item 2 | Applications that resolve a group overage |
| 32 | The usual replication delay | Item 2 | The default of the simulated lag, which stays off |
| 33 | A disabled service principal gives AADSTS7000112 as the client and AADSTS500014 as the API, and Graph accepts its earlier tokens | Item 2 | Tests that block an application |
| 34 | What the basic permissions for users and groups hide, what a filter on a hidden property gives, whether `Directory.ReadWrite.All` can change `passwordProfile`, and which permissions work that Microsoft's lists leave out | Item 1 | Applications with few permissions |
| 35 | The context of `/me`, and how `request-id` and `client-request-id` relate | Item 1 | Clients that compare these values |
| 36 | Which passwords are weak, for which objects `mailNickname` is unique, and the error for a foreign domain in `userPrincipalName` | Item 2 | Tools that create users and groups |
| 37 | `extn.{name}` is an array with one text in access tokens of both versions and in ID tokens, and is absent without a value | Item 17 | Applications that read a directory extension |
| 38 | AADSTS50146 and AADSTS501461 come from the token endpoint with `invalid_request` and HTTP 400, and the policy of the client gives AADSTS50146 also when only an ID token follows it | Item 17 | Applications with a claims mapping policy |
| 39 | A claims mapping policy on the API applies to client credentials, with its checks and its constants | Item 17 | Services that call such an API |
| 40 | A policy that names a restricted claim is refused, and the claim is not dropped silently | Item 17 | Tools that create policies |
| 41 | A mapped claim is a text, and `name`, `given_name`, and `family_name` keep their usual value when the mapped attribute has none | Item 17 | Applications that read a mapped claim |
| 42 | `xms_edov` is absent, and not `false`, for an email domain that is not verified | Item 17 | Applications that link accounts by email address |
| 43 | What Microsoft Graph answers to an unknown name in `optionalClaims`, which the emulator refuses as a known deviation | Item 17 | Tools that configure applications |
| 44 | Which claims a policy leaves out when `IncludeBasicClaimSet` is `false`, a value that the emulator refuses as a known deviation | Item 17 | Applications whose policy leaves out the basic claims |

`docs/design/protocol.md`, `docs/design/provisioning.md`, and `docs/design/graph.md` hold the evidence record of each behaviour.

Section 14.1 of `docs/design/architecture.md` describes the commands that observe a tenant. The lines of their report answer these rows:

| Order | Lines of the report |
| --- | --- |
| Early, OBO | `on-behalf-of-token` |
| Early, `sub` | `subject` |
| 4 | `app-only-token-2.0`, `app-only-token-1.0`, `delegated-token-2.0`, `id-token` |
| 5 | `client-assertion` |
| 6 | `code-response`, `refresh` |
| 7 | `authorize-errors`, `authorize-errors-with-session`, `authorize-response`, `redirect-uri-matching` |
| 8 | `on-behalf-of-chain` |
| 9 | `refresh`, `on-behalf-of-scopes`, `on-behalf-of-chain` |
| 10 | `on-behalf-of-scopes` |
| 11 | `code-reuse`. The new lifetime of a refresh token would need a wait of 90 days. |
| 13 | `password-grant`, in part |
| 21 | `refresh`, `on-behalf-of-scopes`. The kind of a token from a code would need one more sign-in. |

A free tenant leaves the rest open. A Conditional Access policy for row 13, and the assignment of a group for rows Early and 12, need Entra ID P1 (Assumed: the licence terms were not checked). SCIM traffic also needs a target with a public address.

Row 14 needs a load that would disturb the service, and row 16 needs an agent identity. No command asks for row 15 yet, because it needs one more sign-in.

No command covers rows 22 to 44. For rows 22 to 36, the owner allows such a command, under the condition in Section 1 of `docs/design/graph.md`.

## 8. Open Questions

| Question | What decides it |
| --- | --- |
| Who provides the test tenant? It has to allow assigning groups for provisioning. | The owner |
| Is the content of the start page in Section 15.1 of `docs/design/architecture.md` right? | The owner, before the first release |

## 9. Security Considerations

This plan changes no trust boundary. The threat model is in Section 17 of `docs/design/architecture.md`, and Section 18 of `docs/design/graph.md` adds the points of Microsoft Graph.

A run against a real tenant uses real credentials, which never enter the repository and are not available to CI. The contract suite takes them from the environment of the person who runs it. The commands of Section 14.1 of `docs/design/architecture.md` create them, and keep them in `contract/private/`, which git ignores.

The residual risk is a recording that still holds an identifier after the review in Section 14 of `docs/design/architecture.md`.

A published image makes the public signing keys widely available. Each release and each pre-release therefore states that no system with real data may trust them.
