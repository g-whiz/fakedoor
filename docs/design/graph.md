# Microsoft Graph

| Field | Value |
| --- | --- |
| Status | Approved |
| Date | 2026-12-31 |
| Applies to | The crate `fakedoor-graph`, and the parts of `fakedoor-core` and `fakedoor-server` that it needs |

## Abstract

This document specifies how the emulator answers Microsoft Graph v1.0. It ranks the workloads by how closely each is emulated, gives their order, and defines the parts that all of them share: published descriptions, addresses, authorization, query options, errors, batches, change tracking, faults, and tests. It then specifies the directory in detail. Each later workload gets its own design section before any code.

## 1. Introduction

An application that reads its users and groups through Microsoft Graph needs a Graph that accepts the tokens of the emulator, because the real service refuses them. An implementer builds the shared parts and the directory from this document.

The owner decided on 2026-12-29:

- Microsoft Graph comes first in phase two.
- Wherever it is reasonable, the Microsoft infrastructure that can be queried through Graph gets a reasonably realistic mock.

The owner made these decisions on 2026-12-30 and approved the rest of the design on the same day:

- All eight items of Section 4.2 come before the rest of phase two. Small sign-in features, such as code redemption for single-page applications and the device code flow, wait for them. Custom claims and then the v1.0 endpoints are exceptions by an owner decision of 2026-12-31, and come directly after the reads of users and groups of item 2 (Section 5 of `docs/design/roadmap.md`). After item 2, the owner looks at the order again.
- The observations of a real tenant may also cover Graph, and may create and delete users, groups, and applications. They use the same test tenant and the same guards as today, and need more permissions. They start only after the owner has read the terms of the Microsoft APIs (Section 6.4).
- The project may restate facts from Microsoft's documentation in its own words, with a link.

Section 3 lists the main choices, and Section 17 the questions that are still open.

`docs/design/sample-data.md` covers seeds and generated content. `docs/design/architecture.md` and `docs/design/protocol.md` specify the emulator without Graph, and point here where this design replaces them. Section 15 lists those changes.

### 1.1. Evidence

Each behaviour carries one of these marks, with a source key from Section 20. The keys of `docs/design/protocol.md` do not apply here.

| Mark | Meaning |
| --- | --- |
| D KEY | Documented. The text of the page was read. |
| D? KEY | Documented, but a tool that summarizes the page relayed the text. It is not firm. |
| O? KEY | Observed by somebody else, in a recording, an issue, or a forum post. Every such report was relayed in the same way, and many are single reports. It is not firm. |
| A | Assumed, with the basis where it is more than the author's judgement. |

This project has no capture of Microsoft Graph yet. A test asserts the string of a D? or O? record because the design states it, and Section 17.2 lists what a real tenant has to confirm.

Where sources conflict, Section 16 records the choice. A statement about the emulator alone is a design choice and has no mark.

## 2. Terminology

`docs/rust-coding-standards.md`, the coding standard, defines core, emulated clock, modelled, request log, and secret, and holds the rules with names such as WEB-1. `docs/design/architecture.md` defines base URL (`{base}`), control API, and SCIM. Its Section 7.3 describes modes A and B, and its Section 9 the seed file. `docs/design/protocol.md` defines app-only token, delegated token, and unmodelled response. This document adds:

- workload: One area of Microsoft Graph with its own data, such as mail.
- Graph address: The public address with which every link in a Graph response starts, written `{graph}`.
- CSDL: Common Schema Definition Language, the XML format in which Microsoft publishes the types of Graph.
- OData: Open Data Protocol, the standard on which the query options of Graph are based.
- derived table: A small committed file that a recipe extracts from Microsoft's published descriptions.
- operation: One HTTP method on one path template, such as `GET /users/{id}`.
- advanced query: A request with the header `ConsistencyLevel: eventual` and either `$count=true` or a path that ends in `/$count`.
- `NotEmulated`: The error code with which the emulator answers a Graph request that needs a feature it does not model (Section 9.4).
- change log: The ordered record of changes in one tenant, from which delta queries are answered.
- first version, second version: The two steps in which the directory is built (Section 10.1).

## 3. Main Choices

| Choice | Reason | Rejected alternative |
| --- | --- | --- |
| Emulate workloads at four levels, in the order of Section 4 | Some workloads store what a client writes. Others need an engine that nobody documents. | One generic store for every path. It accepts requests that the real service refuses, so a test passes and production fails. |
| A new crate `fakedoor-graph` without HTTP, on top of the core (Section 5) | The core stays small, and the rule that decisions are made outside the server still holds | Graph in the core, which would mix mail and files with token issuing. Graph in the server, which breaks WEB-1 of the coding standard. |
| The directory stays in the tenant of the core | Sign-in and Graph have to see the same users, groups, and applications | A second copy for Graph, which would drift |
| One store for each tenant and later workload, with its own lock and limits | A large file or mailbox then does not hold up a sign-in | One lock for the whole tenant, as today |
| Derived tables from Microsoft's MIT-licensed files (Section 6) | Property types and nearly all permission GUIDs are correct without being typed by hand | The 45 MB OpenAPI file, which adds little for a server, and tables written by hand |
| A token can hold every Graph permission with a known GUID, also for a workload that is not modelled (Section 8.3). This needs an exception to EMU-2 of the coding standard (Section 9.1). | An application that asks for many permissions at once can sign in, and a call to a workload that is not modelled still returns an error that names it | Refusing the sign-in, which blocks the tests of everything else in that application |
| No text from the documentation repository | Its licence files contradict each other (Section 6.4) | Copying its tables |
| Graph answers below `{base}` in mode A, and mode B adds `graph.microsoft.com` (Section 7) | The path `/v1.0` is already reserved, and mode B promises that a client needs no change | A second port or a path prefix, which a client library may not accept |
| `/beta` stays unmodelled | Microsoft can change it at any time (A: general knowledge), so tests against it go stale | Answering `/beta` like `/v1.0`, which hides the differences |
| A wrong audience gives 401 (Section 8.1) | Captures show 401 and contradict the documentation | 403, as documented |
| Assignment of built-in directory roles moves forward (Section 8.4) | A delegated write for another user needs a role, so the check needs one too | No check of the user, which lets a test pass that fails in production |
| Behave like the real service by default. A parameter that it ignores silently is ignored here too, with a note in the request log (Section 9.1). | The test sees what production does, and its author can still find the mistake | A strict mode that refuses such a request. It fails clients that work in production, and doubles the tests. |
| A feature that is not modelled gives HTTP 400 with the code `NotEmulated` (Section 9.4) | It is never retried and never mistaken for an answer of Microsoft | HTTP 501, which a client library may retry |
| `graph.windows.net` stays unmodelled (Section 10.8) | The API behind it is retired, so an answer would hide a defect of the client | Answering `getMemberObjects` there |
| Replication lag is off by default | It slows a test and makes it unstable | Always on, as in the real service |
| Throttling only as a fault | A test needs the 429 response and not the accounting | Counting resource units |

## 4. Scope

### 4.1. Workloads

The levels are judgements from the published documentation. No public ranking of how much each workload is used was found. The column Item holds the number from Section 4.2.

- Realistic: Reads, writes, permissions, errors, and side effects follow the documentation.
- Partial: The listed part is realistic, and the rest returns `NotEmulated`.
- Prepared data: Reads return what a seed or a test has put there. No engine produces it.
- Never: The request returns `NotEmulated`, if it is a request to Graph.

| Workload | Level | Item | Reason |
| --- | --- | --- | --- |
| Users, groups, applications, service principals, grants, assignments, organization | Realistic | 2 | Every other workload refers to them, and the core already holds them |
| Teams, channels, chats, messages, installed apps, app catalogue | Realistic | 3 | Well documented, with little hidden logic |
| Bot connector, which is not part of Graph | Realistic | 3 | An application cannot send a normal message app-only through Graph, whose only such permission is for migration (D CHMSG). It needs a bot. |
| Online meetings, presence | Partial: create, read, change | 3 | Recordings and transcripts need media |
| Mail, contacts | Realistic, inside the emulator | 4 | Clear contracts. No mail leaves the emulator. |
| Calendar | Partial: events, recurrence, invitations | 4 | `findMeetingTimes` is documented as unstable (D? FINDTIMES) |
| Licences of a user | Partial: list, assign, remove | 4 | A mailbox depends on them. Licences through groups have undocumented conflict rules. |
| Files, sites, lists | Realistic for files, partial for lists | 5 | Upload sessions, copies, and tags have precise contracts. Column types and list indexes do not. |
| Planner, To Do | Partial: plans, lists, tasks | 5 | Simple state, but undocumented merge rules in Planner |
| Change notifications | Realistic | 6 | The most precisely documented contract, with encryption, retries, and lifecycle events |
| Sign-in and audit logs | Realistic for the emulator's own events | 7 | The emulator performs the sign-ins and the writes itself |
| Conditional Access policies | Partial: stored and returned | 7 | No evaluation, for the reason in Section 11 of `docs/design/architecture.md` |
| Privileged Identity Management, access reviews, entitlement management | Partial: stored objects | 7 | The transitions between their states are not documented |
| Usage reports, secure score, alerts, incidents, Intune devices | Prepared data | 8 | Real values come from engines and devices |
| Printers, bookings, education, external connectors | Prepared data | 8 | Narrow use, simple storage |
| Search | Prepared data | 8 | Ranking is not documented |
| OneNote, Excel cells | Prepared data | 8 | Page normalization and calculation are products of their own |
| Excel calculation, advanced hunting with Kusto Query Language (KQL), risk detection, incident correlation | Never | - | Each one is an engine that nobody documents |
| Office 365 connector webhooks | Never | - | Retired in May 2026 (D CONNECTORS). They have hosts of their own, so such a request never reaches Graph, and no answer is promised. |
| Azure subscriptions, virtual machines, storage | Never | - | They belong to Azure Resource Manager, which is another service (D? ARM), and not to Graph (A: the overview of Graph does not list them, D? OVERVIEW). Such a request never reaches Graph, so no answer is promised. |

### 4.2. Order

| Item | Contents | Depends on |
| --- | --- | --- |
| 1. Foundation | Crate, derived tables, addresses, authorization, query options, errors, `$batch`, faults, request log | Nothing |
| 2. Directory | Section 10, role assignments (Section 8.4), change log, delta, replication lag | 1 |
| 3. Teams | Microsoft 365 groups, Teams, chats, messages, app installation, bot connector, online meetings, presence | 2 |
| 4. Mail | Mail, calendar, contacts, user licences | 2 |
| 5. Files | Drives, sites, lists, Planner, To Do | 2 |
| 6. Connected organization | A write in one workload shows in the others, such as a new team that also has a site and a mailbox. Change notifications for every workload. | 3, 4, 5 |
| 7. Governance | Policies, audit and sign-in logs, privileged roles, reviews | 2, 6 |
| 8. Prepared data | The rows of Section 4.1 with that level | 1 |

Until item 6, a team has no site, drive, or mailbox, and a request for one returns `NotEmulated`. The dependency argues for building mail and files before Teams. Teams still comes first, because its bots need the token endpoint that the emulator already has, and most of its calls need no file or mailbox.

Items 3 to 8 each start with a design section that has its own evidence, as Section 3 of `docs/design/roadmap.md` requires. The connector for bots uses hosts and tokens outside Graph, so its section also decides its addresses.

## 5. Structure

### 5.1. Crates

| Crate | Owns | Never does |
| --- | --- | --- |
| `fakedoor-graph` | Derived tables, authorization of Graph calls, query options, Graph errors, the stores of later workloads | HTTP, `async`, reading a clock, drawing entropy |
| `fakedoor-core` | Directory objects, token checks, the change log | Knowing a Graph path or a Graph error |
| `fakedoor-server` | Routes for `/v1.0`, headers, body limits, delays | Deciding about a permission or a query |

`fakedoor-graph` depends on the core, and the server on both. The core depends on neither.

Injected faults are the exception to what the core never knows, because it checks and applies them for every endpoint. For them, it holds the path `/$batch` and which status has a usual error. `fakedoor-graph` still writes the text of each error.

Sign-in, consent, and grants need the list of Graph permissions. The core therefore defines the type of a permission, and the server passes the list from `fakedoor-graph` to the core when it constructs the emulator, together with the path templates that a fault can name. A copy of the list in the core is rejected, because two copies could differ.

### 5.2. State

The control API, SCIM provisioning, and Graph change a directory object through the same functions of the core. Each invariant therefore holds in one place, such as a unique `userPrincipalName` or the rule that a granted scope cannot be removed. Every such function also writes the change log.

A request holds the lock of the tenant while it checks the token and while it copies pointers to the objects that it needs. An object never changes, because a write stores a new one, so the pointers show the directory at one time. The request filters, sorts, and writes them without the lock, so a slow query never holds up a sign-in.

The server answers Graph on threads of their own, at most one for each processor, and further requests wait for a place (a design choice). The check of the token and of the limits of the server comes before the wait. After the delay of a fault, the emulator checks the token again and gives the whole request that time, also each item of a batch. Each item of a batch takes a place of its own, so a request waits for the items that run and not for whole batches.

A request that has its place runs to its end, also if its client leaves, because it can have used up a fault. This holds while there is room for requests that go on without their client (Section 13 of `docs/design/architecture.md`). A request that still waits ends with its client and leaves no entry in the log.

A request can finish on its tenant after the tenant is deleted, because the check of the token found it. The next item of a batch then gets the error for a token of an unknown tenant.

The store of a later workload has these properties. Item 3 builds the first one, because items 1 and 2 have nothing to keep in it.

- It belongs to one tenant, and the server deletes it together with the tenant.
- It has its own lock. A request reads the directory first, releases that lock, and then takes the lock of the store, so that no thread holds both.
- It refers to users and groups by object ID, and treats an unknown ID as a deleted object.
- It has its own limits on objects and bytes, which the design section of the workload sets.

### 5.3. Requests

The endpoints for tokens take a form and find the tenant in the path. Graph differs in both, so it has its own request and reply types:

| Part | Contents |
| --- | --- |
| Request | Method, decoded path segments, raw query, body as bytes, content type, `Authorization`, `ConsistencyLevel`, `Prefer`, `If-Match`, `client-request-id`, client address, current real time |
| Body | JSON up to the limit of Section 13.3. A workload with files gets a stream with a limit of its own. |
| Reply | Status, a list of headers from a closed set, and a body of JSON, text, or bytes |
| Tenant | The claim `tid` of the token, as UserInfo finds it today |

`Authorization` is a secret under SECRET-1 of the coding standard, and so is the raw query, because a page token or a misplaced access token can be in it.

## 6. Published Descriptions

### 6.1. Sources

| File | Repository | Licence | Supplies |
| --- | --- | --- | --- |
| `schemas/v1.0-Prod.csdl`, 3.6 MB | [META] | MIT, Copyright (c) 2018 Microsoft Graph | Property names and types, nullability, base types, keys, navigation |
| `permissions/new/permissions.json`, 3.3 MB | [DEVX] | MIT, Copyright (c) 2020 Microsoft Graph | The permissions of each path and method, and whether an administrator has to consent |
| `permissions/permissions-descriptions.json` | [DEVX] | The same | The GUID and the texts of most permissions |
| `permissions/new/provisioningInfo.json` | [DEVX] | The same | The GUID of permissions that the file above lacks |

MIT is compatible with the GNU GPL, and the statement of the GNU project about GPLv3 also holds for AGPLv3 (D? GNU). The derived tables can therefore ship with the emulator if both notices do.

### 6.2. Derivation

The recipe `just graph-tables` works in these steps:

1. Download the four files at a pinned commit of each repository, and refuse one whose SHA-256 differs from the recorded value.
2. Read a list of the modelled types and paths, which is written by hand.
3. Write one table of the listed types, one each of the delegated and the application permissions, and one of the listed operations with their permissions, as sorted JSON.
4. Write `origin.json` with the addresses, commits, and checksums, and copy both licence files beside it.

The tables go to `crates/fakedoor-graph/tables/`, and the binary embeds them. The image carries both notices with its other licence texts, because no Cargo tool sees them.

For a type that is modelled, the table also holds the names of the properties and navigations that are not modelled, and of the actions and functions that the CSDL binds to the type, such as `sendMail`. It holds the names of all top-level resources too. The emulator can then tell a feature that it lacks from a path that Graph does not have.

The recipe reads the marks `least=` and `AlsoRequires=` in `permissions.json`, which name the least privileged permission and the required pairs. It also brings the paths there into one form, because they differ in case and in the names of their parameters. The permissions of an operation still cannot all be copied from its row:

| Case | Rule | Evidence |
| --- | --- | --- |
| A path that ends in `/$ref`, which the file mostly lists without it | The row without `/$ref` applies | A |
| `/$count` at the end, and a cast to one type | The permissions of the list apply, except for deleted items (last row) | A |
| No row: `PATCH /me`, `POST` of `members/$ref`, the reads and the `DELETE` of deleted items | Written by hand from the reference page. `PATCH /me` is like `PATCH /users/{id}`. | D, on the page of each operation. For `PATCH /me` A. |
| `/$batch` | A valid token is enough. Each item needs the permissions of its own operation. | A |
| A row that differs from the reference page: the member functions of Section 10.6, `directReports`, `/organization/{id}`, `POST` of owners, `POST` and `DELETE` of app role assignments, and permissions for Intune that no page lists | Replaced by hand from the reference page | D, on the page of each operation |
| `DELETE /groups/{id}/members/{id}`, whose row describes the form with `/$ref` | Written by hand (Section 10.5) | D GMEMDEL |
| Deleted items, `restore`, `POST` of `members/$ref`, and `DELETE /groups/{id}/members/{id}` | The permissions depend on the type of the object | D RDEL, RRESTORE, GMEMADD, GMEMDEL |

Where `permissions.json` and the reference page of an operation disagree, the stricter documented rule wins. A permission that only the file lists is left out, and a pair that the page asks for is needed. A permission that only the page lists is added.

There are two exceptions. A permission that only the file lists is kept if its description, or a note on another page, supports the operation. These are the permissions for agents, `User.ReadWrite.CrossCloud`, `User.DeleteRestore.All`, `User.ReadBasic.All`, `Group.ReadBasic.All`, `GroupMember.ReadBasic.All`, `HardDeletionSetting.ReadWrite.Enable`, and `User.Read` on some operations of users. The list records each one with its reason and source. The recipe does not read the pages, so only a review can find a missing record.

Where a page names only the least privileged permission, those that include it are added too and marked as inferred (A), such as `Application.ReadWrite.All` for `Application.ReadWrite.OwnedBy`. The list written by hand records the source of each such row.

The recipe fails in these cases:

- An operation other than `/$batch` gets no permissions.
- Permissions that only read would allow a write.
- A limit of Section 8.2 has no source, or names a permission that is unknown or unused.
- A permission without a limit is not on the list of those that a person accepted as unlimited.
- The name of a permission says that it is for some objects only, and the list does not say for which.
- An entry of the list has no effect, or appears twice.

A GUID can come from `permissions-descriptions.json`, from an entry of `provisioningInfo.json` that is enabled and not hidden, and from the permissions reference (PERMREF), whose values the list written by hand holds where they are needed. If they differ, the recipe uses the value on which two of the three agree, and otherwise none. Resource-specific permissions are left out.

`just check-graph-tables` repeats the derivation and compares the result. It needs the network, so it runs in CI and is not part of `just check`. The files change about every week (D? META), and an update is a deliberate commit that shows the difference.

### 6.3. Written by Hand

The published files do not hold these facts, so this document and the later ones specify them with evidence:

- The properties that a response has without `$select`
- The filter operators of each property. The annotated CSDL has filter restrictions for one type only (D? META).
- Required properties, properties that a client cannot write, and side effects
- Error codes and messages
- What a permission covers, if that is less than its operation (Section 8.2)
- The types that a relationship returns
- Corrections to a derived row, each with its reason and source. One of them adds `createdDateTime` of a service principal, which the CSDL lacks and the service returns (O? AZSP).

### 6.4. Material That Is Not Used

| Material | Reason |
| --- | --- |
| Text or tables of the documentation repository [DOCS] | `LICENSE` names CC BY 4.0, and `LICENSE.md` a licence that forbids commercial use and changes. Facts are restated here and linked. |
| Data returned by a real tenant | The terms of the Microsoft APIs forbid building databases from it (D? TERMS). The tables come only from the files of Section 6.1 and from lists written by hand. |
| Code or files of other emulators | Some have no licence, and none is needed |

## 7. Addresses

| | Mode A | Mode B |
| --- | --- | --- |
| Graph address `{graph}` | `{base}` | `https://graph.microsoft.com` |
| New setting | None | `--graph-base-url https://graph.microsoft.com` |
| DNS | None | `graph.microsoft.com` also resolves to the emulator |
| Certificate | As today | Names both hosts. A generated one does so by itself, and a supplied one has to. |
| Client | Sets the base address of its Graph library to `{base}/v1.0` | No change |

- `--graph-base-url` defaults to `{base}` in both modes. A setup of mode B from before this design therefore keeps working, and never returns a link to a host that it has not aliased.
- Both names reach the same listener. The path alone selects the route, because no path of the login host starts with `/v1.0`, so the emulator still ignores the `Host` header.
- Every link in a response starts with `{graph}`: `@odata.context`, `@odata.nextLink`, `@odata.deltaLink`, `@odata.id`, and `Location`.
- In a request body, an `@odata.id` or `@odata.bind` can start with `{graph}` or with `https://graph.microsoft.com`, because applications often hold the real address as a constant. Only its path is read.
- The scope and the audience stay `https://graph.microsoft.com` in both modes, because a client asks for them by this name.
- In discovery, `msgraph_host` names the host of `{graph}`, with its port if it has one, and `userinfo_endpoint` starts with it. Section 4.1 of `docs/design/protocol.md` records the hosts of the real document.
- The paths `/v1.0`, `/beta`, and `/v2` are reserved and cannot be the domain of a tenant. `/beta` and `/v2` return `NotEmulated`.
- A path below `/v1.0` that the emulator cannot read also returns `NotEmulated`. It has an empty segment, a slash at its end, or an invalid percent-encoding, or it is the version alone (a design choice).
- A segment below a type that the derived tables do not hold returns `NotEmulated` too, because the emulator cannot tell whether Graph has it.
- Status 405 answers every method but GET, POST, PATCH, PUT, and DELETE. It also answers PATCH, PUT, and DELETE of a collection, POST to one object, any method but GET at `/$count`, and any method but POST at `/$batch` (A). A collection or an object can be a related one, such as `/users/{id}/memberOf` and `/users/{id}/manager`.
- `/v1.0/{tid}/...` is accepted like `/v1.0/...`, because Grafana and the JWT plugin of Vault call Graph in this form (A: O? GRAFANA, VAULT show the request and not the answer). A tenant that differs from the one in the token returns `NotEmulated`.

In mode A, a client of `msgraph-sdk` 1.68.0 for Python needs two settings, as `contract/python/test_graph.py` shows. `base_url` of the request adapter is `{base}/v1.0`. `allowed_hosts` of the authentication provider holds the host of `{base}` without its port, because the library sends an empty token to every other host. In mode B it needs neither.

## 8. Authorization

### 8.1. Token

The checks run in this order, and the first failure answers. The order is A. Section 9.5 has the bodies.

1. The header has a bearer token that is a JWT.
2. A published key of the tenant in `tid` signed it.
3. `aud` is `https://graph.microsoft.com` or `00000003-0000-0000-c000-000000000000` (O? Q17 for the GUID).
4. `iss` is the version 1.0 issuer of the tenant.
5. The emulated time lies between `nbf` and `exp`.
6. The client has a service principal in the tenant, enabled or disabled. An agent identity counts as one if its blueprint is not deleted.
7. The user of a delegated token exists and is enabled. It is the user in `oid`, or without that claim the one whose `sub` for Microsoft Graph the token has (A). If not, the answer is that of an invalid token (A, as at UserInfo).
8. The path and the method name a modelled operation. If Graph has the operation and the emulator does not model it, the answer is `NotEmulated`. If Graph does not have it, the answer is the error for an unknown path or method. Neither depends on the permissions in the token.
9. The permissions allow the operation (Section 8.2).
10. The user may do it (Section 8.4), or the client owns the object (Section 8.5).

The signature of a token can be valid while a claim that a step reads is missing or malformed. The answer then names the claim, because it is never the signature that such a test has to correct.

Steps 1 to 7 give 401, so a request without a valid token gets 401 at every path, also below `/beta`. Steps 9 and 10 can depend on the query, the body, and the type of the target, so they run in this order (A):

1. A token without any permission that is listed for the operation gets 403. This does not apply to `/$batch`, or to an app-only token that reads one application or service principal, which the third check decides. An app-only token at `/me` gets its 400 before this check.
2. The emulator parses the query options and the body, and looks up the objects that the path and the body name. Each failure gives its own error.
3. The limits of Section 8.2, the permissions that depend on the type of the target, and step 10 are checked, and give 403.

One case comes before the lookup. A token that covers only its own user gets 403 for every other key, whether that user exists or not, so the answer does not reveal who exists (A).

A service principal with `accountEnabled` set to `false` gets no new token (D DISABLE). Graph accepts a token that was issued before, until it expires (A: DEACTIVATE says so for a deactivated app registration, which is the nearest evidence).

The authorize endpoint shows the errors below on a page, and the token endpoint returns them in every grant. Both check this directly after the existence of the service principal (A).

| Disabled service principal | Error | Evidence |
| --- | --- | --- |
| Of the client | AADSTS7000112, `unauthorized_client`, HTTP 400, `The application is disabled.` | D ERRCODES for the code and the text. That it applies to a service principal, the `error` value, and the status are A. |
| Of the requested API | AADSTS500014, `invalid_resource`, HTTP 400, `The service principal for resource '{identifier}' is disabled.` | D ERRCODES for the code and the text. The rest is A. |

Revoking the sessions of a user also leaves an access token valid until it expires, as `docs/design/protocol.md` says for UserInfo. A challenge of continuous access evaluation belongs to its own item in the roadmap.

### 8.2. Permissions

A token with `scp` is delegated, and its scopes are compared with the delegated permissions of the operation. Any other token is app-only, and its `roles` are compared with the application permissions (D ATREF for the claims).

One listed permission is enough, unless the operation needs two together, such as `AppRoleAssignment.ReadWrite.All` with `Application.Read.All` (D RASSIGN). Some permissions cover less than the operations that list them. `crates/fakedoor-graph/modelled.toml` holds every such limit with its source, and this table names those that can surprise:

| Permission | Covers | Evidence |
| --- | --- | --- |
| `User.Read` | Only the user of the token, also at `/users/{id}`, by object ID or `userPrincipalName`. Of `/organization` and `/organization/{id}` only `id`, `displayName`, and `verifiedDomains`, and the others are `null`. Of the groups and owned objects of the user, only the type and `id`. | D UGET, PERMO, RORG |
| `User.ReadWrite` | Reads and changes only the user of the token. Of the modelled properties, it changes only `mobilePhone`. | D PERMREF |
| `User.ReadWrite.All`, `User.ReadUpdate.All`, `Directory.ReadWrite.All`, `AgentIdUser.ReadWrite.All`, `AgentIdUser.ReadWrite.IdentityParentedBy`, `User.ReadWrite.CrossCloud` | In an update of a user, every modelled property except `passwordProfile`. A create still takes `passwordProfile`. | D PERMREF for `User.ReadWrite.All`, and for `Directory.ReadWrite.All` in a delegated token. The rest is A. |
| `User.ReadBasic.All` | Of another user only `displayName`, `givenName`, `id`, `mail`, `securityIdentifier`, `surname`, and `userPrincipalName`. The others are `null`. | D PERMREF. That they are `null` is A. |
| `User-Phone.ReadWrite.All` | `businessPhones`, `mobilePhone` | D RUPDATE |
| `User-Mail.ReadWrite.All` | `otherMails` | D RUPDATE |
| `User-PasswordProfile.ReadWrite.All` | `passwordProfile` | D RUPDATE |
| `User.EnableDisableAccount.All` | `accountEnabled`, together with `User.Read.All` | D RUPDATE |
| `Group-PreferredDataLocation.ReadWrite.All` | `preferredDataLocation` of a group | D PERMREF |
| `User.ManageIdentities.All`, `Group.ManageProtection.All`, `Group-NestingSupport.ReadWrite.All`, `HardDeletionSetting.ReadWrite.Enable` | Properties that the emulator does not hold, so they allow no modelled write | D RUPDATE, GUPDATE, PERMREF |
| `Application.ReadWrite.OwnedBy` | Section 8.5 | - |

- A call for another object, or a write of another property, gives 403. A write of several properties needs permissions that cover all of them (A).
- A valid filter that names a property that the token cannot see finds no object, whatever its value and the rest of the filter are. The answer is 200 with an empty list and a count of 0, and the log gets a note (D FILTERQ: such objects "are omitted from the response"). A search or an order on such a property gives 403, because no page describes it (A). Both rules keep the result from revealing the hidden value, and a structure that is hidden hides the properties inside it. They also hold for a list of related objects if the token cannot read every type that the list, or its cast, can hold. Only the types that the emulator holds count.
- The two `AgentIdUser` permissions reach only the users that belong to an agent, the second only those of agents whose blueprint is the calling application. `AgentIdentity.ReadWrite.All` reaches only agent identities, and `User.ReadWrite.CrossCloud` only users from another cloud, of which the emulator holds none (D PERMREF. That the blueprint is the calling application is A).
- An app-only token cannot read `manager` or `ownedObjects` of a user, and only `User.RevokeSessions.All` lets it call `revokeSignInSessions` (D, on the page of each operation).
- An app-only create of a group with `Group.Create` that names others as owners or members also needs `User.Read.All` for users, `Application.Read.All` for service principals, or `Directory.Read.All` for both (D GPOST).
- Groups to which a role can be assigned, and groups with hidden members, would need `RoleManagement.ReadWrite.Directory` and `Member.Read.Hidden` too (D GPOST, GMEM). The emulator holds neither kind.
- An app-only token can read its own service principal and application without any permission (D RSPGET).
- Known deviation: `Group.ReadBasic.All`, `GroupMember.ReadBasic.All`, `GroupMember.Read.All`, and `GroupMember.ReadWrite.All` show every property of a group. The real ones show basic properties and memberships only, which Microsoft does not list (D PERMREF). The derived table does not name these properties and counts none as covered, so the authorization has to make this exception itself.
- Known deviation: Microsoft says that the lists can leave out permissions with higher privileges (D PERMO). The emulator can therefore refuse a token that the real service accepts. The refusal names the operation in the request log.
- A permission for which the derived table names no property of an object allows no read of it, apart from the four above (A). A permission that leaves out `id` hides it as well (A).
- Known deviation: `Group-NestingSupport.ReadWrite.All` also allows no read. The page of the group list names it as the least privileged choice (D RGROUPL), but the update page ties it to one property (D GUPDATE).
- A related object of a type that the token cannot read keeps `@odata.type` and `id`, and its other properties are `null`. The status stays 200 (D PERMO). A type is readable if the token could read one such object by its ID (A).

### 8.3. Granting

A test can grant every permission in the table that has a GUID, also for workloads that are not modelled. Some have none (Section 6.2). A grant, an assignment, or a sign-in with one of these fails with an error that names it. At sign-in, this is the unmodelled response.

| Kind | Through | Shape |
| --- | --- | --- |
| Delegated | `oauth2PermissionGrants` in the control API or the seed | The name in `scope`, and the service principal of Graph in `resourceId` |
| Application | `appRoleAssignments` in the control API or the seed | The GUID of the permission in `appRoleId`, and the same `resourceId` |
| Either | Graph itself, in the second version | The same objects |
| Either | Admin consent, a later item of the roadmap | Creates the same objects from `requiredResourceAccess` |

- The application of Microsoft Graph gets `appRoles` and `oauth2PermissionScopes` from the table. `GET /servicePrincipals(appId='00000003-0000-0000-c000-000000000000')` returns them, which is how a deployment tool finds the GUID of a name.
- `requiredResourceAccess` also accepts entries of the type `Role` for Microsoft Graph. They have no effect until an assignment exists.
- The consent page offers a delegated permission only if a user can consent to it. For one that needs an administrator, the authorize endpoint gives the unmodelled response, which says that the test has to create the grant. The item for admin consent replaces that response.
- The field `requiresAdminConsent` of `permissions.json` decides whether a permission needs an administrator.
- A token can therefore hold a permission such as `Mail.Read` before item 4 adds mail, and a call to mail then returns `NotEmulated`. Section 9.1 states the exception to EMU-2 that this needs.
- A name that Microsoft Graph does not have gives AADSTS70011 at sign-in, like an unknown scope name of any other API (A, as Section 6.5 of `docs/design/protocol.md` records for the code).

### 8.4. Rights of the User

A delegated call can do only what both the client and the user may do (D PERMO). The emulator reads the roles of the user from the directory and not from the token, whose content is private to Graph.

Every member can read the directory, create groups, register applications, and manage what they own (D USERPERM). Guests cannot list users or groups (D USERPERM), and arrive with their own item in the roadmap. The settings of a tenant that restrict its members are not modelled.

| Write | Role or relation that allows it | Evidence |
| --- | --- | --- |
| Create a user | User Administrator | D TASKROLE |
| Change the manager of a user, or a property that the next row does not name | User, Authentication, or Privileged Authentication Administrator, or Directory Writers | D TASKROLE, ROLES |
| Delete or restore a user, also permanently, or change `accountEnabled`, `businessPhones`, `mobilePhone`, `otherMails`, `passwordProfile`, or `userPrincipalName` | User, Authentication, or Privileged Authentication Administrator, if the next table allows the target | D PRIVROLE. For the permanent delete D RBACDEL. |
| Change their own `mobilePhone` | The user | D USERPERM |
| Revoke the sessions of a user | The user, or Helpdesk, User, Authentication, or Privileged Authentication Administrator, if the next table allows the target | D USERPERM, PRIVROLE |
| Change the members of a group | Owner, Directory Writers, Groups Administrator, Identity Governance Administrator, User Administrator | D GMEMADD |
| Change a group | Owner, Groups Administrator, User Administrator, Directory Writers | D TASKROLE, ROLES |
| Delete or restore a group | Owner, Groups Administrator, User Administrator | D TASKROLE, ROLES, USERPERM |
| Delete a group permanently | Groups Administrator | D ROLES. RBACDEL names more roles, without separating this from a restore. |
| Change the owners of a group | Owner, Groups Administrator. For owners that are users also User Administrator and Directory Writers. | D GOWNDEL, RGOWNPOST |
| Change an application or a service principal | Owner, Application Administrator, Cloud Application Administrator. Hybrid Identity Administrator for `displayName` and `description`. | D RBACAPP and ROLES for the roles, D USERPERM for the owner. Which properties are basic is A. |
| Delete an application or a service principal | Owner, Application Administrator, Cloud Application Administrator, Hybrid Identity Administrator | D ROLES, USERPERM |
| Restore an application or a service principal | The same three roles, and the owner of an application | D RBACDEL, USERPERM. No source lets the owner restore a service principal. |
| Delete an application or a service principal permanently | The same three roles, and an owner of an application who is an Application Developer | D RBACDEL, ROLES |
| Create, change, or delete a grant (second version) | Application Administrator, Cloud Application Administrator, Privileged Role Administrator | D TASKROLE for consent by the first two. The rest is A. |
| Create or delete an app role assignment of a user or a group (second version) | Owner of the service principal in `resourceId`, Application Administrator, Cloud Application Administrator, User Administrator | D TASKROLE |
| Create or delete an app role assignment of a service principal (second version) | Application Administrator, Cloud Application Administrator, Privileged Role Administrator. For a permission of Microsoft Graph only the last one. | D TASKROLE for consent. That the last one covers other APIs is A. |
| Any write above | Global Administrator, for every target | D PRIVROLE for users, A for the rest |

| Role | Targets, besides users without a role (D PRIVROLE) |
| --- | --- |
| Helpdesk Administrator | Helpdesk Administrator |
| Authentication Administrator | Authentication Administrator |
| User Administrator | User, Groups, and Helpdesk Administrator |
| Privileged Authentication Administrator | Every user |

- A target with several roles needs a role that covers all of them (A).
- For a target that User Administrator does not cover, a delegated delete also needs the permission `Directory.AccessAsUser.All` (D UDEL). Which roles Microsoft counts as privileged there is A.
- A delegated write of another property to the user's own profile, without a role, returns `NotEmulated` if a permission in the token covers the property, and otherwise 403. The page about default permissions names only the phone number, the password, and the photo (D USERPERM), and the password has a path of its own.
- An app-only call has no such limit, with one exception: `User.ReadWrite.All` alone cannot delete a user with a privileged administrator role (D UDEL). It gives 403.

`{t}/roleAssignments` in the control API, where `{t}` stands for `/tenants/{tid}`, assigns a built-in role to a user, with `principalId` and `roleDefinitionId`. Its operations are POST, GET, and DELETE, and the seed has the same key. It accepts the roles in the tables above, always for the whole tenant.

Known deviation: until the roadmap item for directory roles, an assigned role appears neither in `wids` or `groups` of a token nor in `memberOf`.

### 8.5. Ownership by a Client

`Application.ReadWrite.OwnedBy` allows an app-only call to create applications and service principals, and to change those that the client owns. It cannot add an owner to an application, also not together with `Directory.Read.All`, because a note on that page asks for `Application.ReadWrite.All`. For a service principal, the two together are enough (D, on the page of each operation). The service principal of the client becomes the owner of what it creates with this permission (A: the permission would otherwise have no use). A change of any other object gives 403. The client can read every application and service principal, also those that it does not own (D RSPGET).

A user who creates an application in a delegated call becomes its owner (D USERPERM). The same holds for a group if the user has no directory role, also when `owners@odata.bind` names others (D USERPERM, KNOWN). A user with a role does not become the owner of a security group (D GPOST, which speaks of an administrator. That any role counts is A).

## 9. Common Behaviour

### 9.1. Query Options

| Option | Rule | Evidence |
| --- | --- | --- |
| `$select` | Returns the named properties and no others. `id` appears only when it is named, except in delta (Section 12.2). | D UGET. The rule for `id` is A, from its examples. |
| `$filter` | Sections 9.2 and 9.3 | D ADVQ |
| `$search` | Needs `ConsistencyLevel: eventual`, but not `$count` | D SEARCH |
| `$orderby` | Section 9.2 | D ADVQ |
| `$top` | Page size: 100 by default, and 1 to 999. For service principals 1 to 100. | D PAGING for the default of users, O? Q10 for the range, D SPLIST. A for every other list. |
| `$count=true` | Adds `@odata.count` to the first page. Without the header it is ignored, and the log gets a note. | D ADVQ, PAGING |
| `/$count` | Needs the header. Returns the number as `text/plain; charset=utf-8`. | D ADVQ, O? G16 |
| `$expand` | One relationship, one level, at most 20 objects, and no link to more. Not in an advanced query. | D KNOWN. "One relationship" is A. |
| `$skip` | Error 400 | O? G19 |
| `$skiptoken` | Section 9.6 | D PAGING |
| `$deltatoken` | Section 12.2. `NotEmulated` until item 2 adds delta. | D DELTA |
| `$format` | `json` changes nothing. Any other value gives `NotEmulated`. | D QPARAM |
| `$apply`, `$compute`, and any other name with `$` | `NotEmulated` | None. No source was read. |
| The name of an option above without `$` | `NotEmulated`, because v1.0 accepts it for some APIs that the page does not name | D QPARAM |
| Any other name | Error 400 | O? G20 |

- Option names, property names, and path segments are compared with case (A).
- In a path, `graph.{type}` means `microsoft.graph.{type}`, and a function without parameters can end in `()`, as in `/users/delta()` (A: Microsoft's libraries send both forms, SDKPY, SDKGO).
- One object takes only `$select`, `$expand`, and `$format`, and `/$count` only `$filter`, `$search`, and `$format`. Another option there gives `NotEmulated`.
- `$orderby` with several properties, and `*` or a path in `$select` or `$expand`, give `NotEmulated`.
- The value `eventual` of the header `ConsistencyLevel` is compared with case, and any other value counts as absent (A).
- A plus sign in the query string stands for a space (D QPARAM, from an example).
- An option that appears twice gives 400 (A).
- `$orderby`, `$filter`, and `$search` on a list of grants or assignments accept only what Section 9.3 lists.
- The organization takes only `$select` and `$format`. Another option there, except `$skip`, gives `NotEmulated`.
- The list of notes in the request log is closed. Its entries so far are `countIgnored` and `filterOnHiddenProperty` (Section 8.2).

Two rules of the coding standard do not fit Graph. The change that builds item 1 amends both:

- EMU-6 covers unrecognized parameters of OAuth endpoints, where RFC 6749 says to ignore them. Graph refuses them instead, so EMU-6 is limited to OAuth endpoints.
- EMU-2 says that a scope which is not modelled never results in a token. It gets an exception for the permissions of Microsoft Graph, because the call that needs such a permission returns `NotEmulated`. Section 8.2 lists the few permissions for modelled operations that are not followed exactly.

### 9.2. Filters

| Form | Rule | Evidence |
| --- | --- | --- |
| `eq`, `in` | Allowed by default where Section 9.3 says so. By default, `in` takes at most 15 values, and a text for `eq` has at most 120 characters. In an advanced query, the address has at most 2,048 characters instead. | D ADVQ, KNOWN |
| `startsWith` | Allowed by default where Section 9.3 says so | D ADVQ |
| `ne`, `not`, and `eq null` | Need an advanced query | D ADVQ |
| `endsWith` | Needs an advanced query, and works on `mail`, `otherMails`, and `userPrincipalName` | D ADVQ |
| `ge`, `le` | On the times in Section 9.3 | D ADVQ |
| `and`, `or`, parentheses | Allowed | A: OData |
| `any` with one variable, for a collection | Has the operators of the property | A: OData |
| `all` | Error 400 | D ADVQ says that it is not supported |
| `contains` | Error 400 | O? Q7 |
| Any other function or operator that OData defines | `NotEmulated` | None |

- Text is compared without case (A).
- The limit of 2,048 characters holds for every filter in an advanced query (D KNOWN for `eq` and `in`, A for the other operators). Known deviation: the emulator counts only the query string, without `$skiptoken`, so an address that exceeds the limit through its host and path is accepted.
- `$filter` with `$orderby` always needs an advanced query (D ADVQ).
- `$filter` on a relationship needs an advanced query (D ADVQ), except on app role assignments (Section 16). So do `$search`, `$orderby`, and a cast there (D GMEM, UTMO for members and memberships, A for the rest).
- `$orderby` takes `displayName` and `userPrincipalName` of users and `displayName` of groups by default. In an advanced query it also takes `createdDateTime` and `deletedDateTime` of all four types, and `displayName` of applications and service principals (D ADVQ).
- `asc` and `desc` can also be written in uppercase (A). `null` sorts first, and objects with the same value follow the order of `id` (A).
- `startsWith` and `endsWith` on `null` are neither true nor false, so neither the function nor its negation finds the object (A: OData). `ge` and `le` with `null` are false (A: OData).
- Without `$orderby`, a list is in the order of its object IDs. This is a design choice that makes tests repeatable, because the order of the real service has no source.

These rules apply to `$search` (D SEARCH, where no other mark stands):

- It consists of clauses of the form `"property:text"`. `AND` and `OR`, in uppercase, and parentheses stand outside the quotes. A backslash escapes a quote or a backslash in the text.
- `displayName` and `description` are split into tokens at spaces and symbols, between letters and digits, and at a change from lower to upper case. A symbol is a token too, and the words that it joins also form one, so `hello.world` gives `hello`, `.`, `world`, and `helloworld`.
- The tokens of the text match in any order and without case. Each one matches the start of a token (A: no page states it, but an example in GMEM finds Joseph Price with the letters "Pr").
- Any other property works like `startsWith`.
- For the members of a group, only `displayName` and `description` can be searched (D GMEM), and for memberships only `displayName` (D UTMO).
- With `$filter`, an object has to match both.
- An ampersand that is encoded once, as `%26`, gives 400 (D KNOWN, a defect of v1.0). The header `Prefer: legacySearch` with any `$search` returns `NotEmulated`, because no source describes how the older search differs otherwise.

### 9.3. Filter Support by Property

The table holds the modelled properties (D ADVQ).

| Type | By default, `eq` and `startsWith` | By default, `eq` | Advanced query, `eq` and `startsWith` | Advanced query, `eq` |
| --- | --- | --- | --- | --- |
| User | `city`, `country`, `department`, `displayName`, `givenName`, `jobTitle`, `mail`, `mailNickname`, `otherMails`, `surname`, `usageLocation`, `userPrincipalName` | `accountEnabled`, `employeeId`, `state`, `userType` | `businessPhones`, `companyName`, `mobilePhone`, `officeLocation`, `postalCode`, `streetAddress` | `preferredLanguage` |
| Group | `displayName`, `mail`, `mailNickname` | `groupTypes`, `mailEnabled`, `securityEnabled` | `description` | - |
| Application | `displayName`, `identifierUris` | `appId`, `signInAudience` | `web/redirectUris`, `spa/redirectUris`, `publicClient/redirectUris` | `requiredResourceAccess/resourceAppId` |
| Service principal | `displayName`, `servicePrincipalNames` | `accountEnabled`, `appId`, `servicePrincipalType` | - | `appOwnerOrganizationId`, `appRoleAssignmentRequired` |

- `createdDateTime` takes `ge` and `le` by default for users and applications, and in an advanced query for groups (D ADVQ). Section 16 records a conflict about groups.
- `eq null` works for `createdDateTime` of these three types, and for the properties in the table except collections, `userPrincipalName`, `accountEnabled`, `appId`, `signInAudience`, `mailEnabled`, `securityEnabled`, `servicePrincipalType`, `appOwnerOrganizationId`, and `appRoleAssignmentRequired` (D ADVQ).
- `id` takes `eq` and `in` by default on all four types (A: the table of the documentation does not list it).
- Grants take `eq` on `clientId`, `consentType`, `principalId`, and `resourceId` (D RGRANTR).
- App role assignments take `eq` on `id`, `resourceId`, and `principalDisplayName`, and `startsWith` on the last one (D RASSIGNR). The GUID in `resourceId` has no quotes (D? RASSIGNL).
- A list of directory objects of several types takes `displayName` and `id` in a filter, and `displayName` in `$orderby` in an advanced query (A). A filter on another property gives `NotEmulated`.
- The organization takes no filter (D RORG).

ADVQ names more properties, which the emulator does not hold. `fakedoor-graph` lists them by hand, and a filter on one of them returns `NotEmulated`. Any other property cannot be filtered.

### 9.4. Features That Are Not Modelled

The body has the Graph format, with a code that Microsoft does not use:

```json
{"error": {"code": "NotEmulated", "message": "fakedoor does not emulate the query option '$apply'.", "innerError": {"date": "2026-12-29T10:00:00", "request-id": "{guid}", "client-request-id": "{guid}"}}}
```

The status is 400. The message names the path, option, operator, function, or property, and never a value. The path is printed because it is in the request log too.

Whoever adds a request to the modelled set checks each option and property that Graph is known to act on there. An option without support returns this error, and is never accepted in silence.

### 9.5. Errors

An error has `code`, `message`, and `innerError` with `date`, `request-id`, and `client-request-id`, and sometimes `details` (D ERRORS). `date` is the emulated time without a zone, such as `2026-12-29T10:00:00` (D ERRORS for the form).

`{guid}` in a message stands for the identifier in the request. "Text of the emulator" means that no source gives the message. It then starts with `fakedoor: `, so that nobody takes it for a captured one.

| Case | Status | Code | Message | Evidence |
| --- | --- | --- | --- | --- |
| No token, or an empty one | 401 | `InvalidAuthenticationToken` | `Access token is empty.` | O? G21 for the empty one, A for none |
| Not a JWT | 401 | The same | `IDX14100: JWT is not well formed, there are no dots (.).` | O? Q12, cut off after this text. The status is A. |
| Wrong signature | 401 | The same | `Signature is invalid.` | O? Q13. The status is A. |
| Wrong audience | 401 | The same | `Access token validation failure. Invalid audience.` | O? Q11 |
| Wrong issuer, a tenant that does not exist, a claim that is missing or malformed, or a user who is disabled or deleted | 401 | The same | Text of the emulator | A |
| Expired, or not valid yet | 401 | The same | `Lifetime validation failed, the token is expired.` | O? G22. For a token before its `nbf` A. |
| Client without a service principal | 401 | `Authorization_IdentityNotFound` | `The identity of the calling application could not be established.` | O? Q14 |
| Missing permission, missing right of the user, or a search or an order on a property that the token cannot see | 403 | `Authorization_RequestDenied` | `Insufficient privileges to complete the operation.` | D DENIED. For the user, the search, and the order A. |
| Unknown object | 404 | `Request_ResourceNotFound` | `Resource '{guid}' does not exist or one of its queried reference-property objects are not present.` | O? AZ404 |
| Path that Graph does not have | 400 | `BadRequest` | `Resource not found for the segment '{segment}'.` | O? Q15. The status is A. |
| Method that Graph does not have there | 405 | `Request_BadRequest` | `Specified HTTP method is not allowed for the request target.` | D BATCH for the body, from an example of another case (Section 16). A for this one. |
| App-only token at `/me` | 400 | `BadRequest` | Text of the emulator | A |
| Malformed object ID | 400 | `Request_BadRequest` | `Invalid object identifier '{value}'.` | O? Q9 |
| Body that is no JSON | 400 | `BadRequest` | `Unable to read JSON request payload. Please ensure Content-Type header is set and payload is of valid JSON format.` | O? F2, from a calendar call |
| Missing required property | 400 | `Request_BadRequest` | `A value is required for property '{name}' of resource '{type}'.` | O? G1, Q1 |
| Invalid value | 400 | `Request_BadRequest` | `Invalid value specified for property '{name}' of resource '{type}'.` The `details` hold `InvalidValue` with the same text and the `target`. | O? G2 |
| `mailNickname` of the wrong length | 400 | `Request_BadRequest` | As above. The `details` hold `InvalidLength` with `The mailNickname should be between 1 and 64 characters.` | O? Q1 |
| No password | 400 | `Request_BadRequest` | `A password must be specified to create a new user.` | O? F1. The status and code are A. |
| Unknown property in a write | 400 | `Request_BadRequest` | `Invalid property '{name}'.` | O? G3 |
| Property that cannot be written | 400 | `Request_BadRequest` | `Property '{name}' is read-only and cannot be set.` | O? G4. The status and code are A. |
| Duplicate property value, also in a restore | 400 | `Request_BadRequest` | `Another object with the same value for property {name} already exists.` The `details` hold `ObjectConflict` for the property and `ConflictingObjects` with `{type}_{guid}`. | O? Q4 for the body with `mailNickname`, Q16 for the message with `userPrincipalName`. The rest is A. |
| Member or owner who is one already | 400 | `Request_BadRequest` | `One or more added object references already exist for the following modified properties: '{relationship}'.` | O? G9, G10 |
| User without a role who names themselves in `owners@odata.bind` of a new group | 400 | `Request_BadRequest` | `Request contains a property with duplicate values.` | D KNOWN. The code is A. |
| New member, owner, or group that the replication lag still hides, when a link is added (Section 12.3) | 400 | `Request_BadRequest` | `The source resource object or one of the objects being referenced don't exist.` | D GMEMADD for the status and the text. The code is A. |
| Removal of an object that is no member or owner | 404 | `Request_ResourceNotFound` | As for an unknown object | O? G12, one tenant |
| Removal of the last owner | 400 | `Request_BadRequest` | `The group must have at least one owner, hence this owner cannot be removed.` | D GOWNDEL for the rule, O? G13 for the text |
| More than 20 links in a create or an update | 400 | `Request_BadRequest` | `Exceeded changed links limit (20)` | O? G14 for a create, A for an update |
| More than 1,000 IDs in `getByIds` | 400 | `Request_BadRequest` | `Number of included identifiers cannot exceed '1000'` | O? G15. The code is A. |
| More than 20 IDs in `checkMemberGroups` or `checkMemberObjects` | 400 | `Request_BadRequest` | Text of the emulator | D CMG, CMO for the limit, A for the error |
| Service principal for an unknown `appId` | 400 | `Request_BadRequest` | `The appId '{guid}' of the service principal does not reference a valid application object.` The `details` hold `NoBackingApplicationObject`. | O? Q2 |
| Service principal that exists, in a create or a restore | 409 | `Request_MultipleObjectsWithSameKeyValue` | `The service principal cannot be created, updated, or restored because the service principal name {guid} is already in use.` | O? G8 |
| Grant that exists | 409 | `Request_MultipleObjectsWithSameKeyValue` | `Permission entry already exists.` | O? G7 |
| Unknown app role | 400 | `Request_BadRequest` | `Permission being assigned was not found on application` | O? G5, wrapped by a library. The status and code are A. |
| App role assignment that exists | 400 | `Request_BadRequest` | `Permission being assigned already exists on the object` | O? G6, wrapped by a library. The status and code are A. |
| Unknown principal of an assignment | 400 | `Request_BadRequest` | `Principal was not found or was not a valid user.` | O? Q3. The status and code are A. |
| `$search` without the header | 400 | `Request_UnsupportedQuery` | `Request with $search query parameter only works through MSGraph with a special request header: 'ConsistencyLevel: eventual'` | D ADVQ |
| `endsWith` outside an advanced query | 400 | `Request_UnsupportedQuery` | `Operator 'endsWith' is not supported because the required parameters might be missing. Try adding $count=true query parameter and ConsistencyLevel:eventual header. Refer to https://aka.ms/graph-docs/advanced-queries for more information` | D ADVQ |
| Property that needs an advanced query, or cannot be filtered | 400 | `Request_UnsupportedQuery` | `Unsupported or invalid query filter clause specified for property '{name}' of resource '{type}'.` The type starts with a capital letter, such as `Group`. | D ADVQ, O? Q5 |
| `ne` or `not` outside an advanced query | 400 | `Request_UnsupportedQuery` | `Unsupported property filter clause operator 'NotEqualsMatch'.` | O? Q6 for `ne`, A for `not` |
| `eq null`, a cast, or `$search` on a relationship, outside an advanced query | 400 | `Request_UnsupportedQuery` | Text of the emulator | Section 9.2 for the rule, A for the error |
| `contains` | 400 | `Request_UnsupportedQuery` | `Unsupported property filter clause operator 'Contains'.` | O? Q7. The code is A. |
| `all` | 400 | `Request_UnsupportedQuery` | Text of the emulator | D ADVQ for the lack of support, A for the error |
| More than 15 values in `in` outside an advanced query | 400 | `Request_UnsupportedQuery` | Text of the emulator | D KNOWN for the limit, A for the error |
| Text of more than 120 characters for `eq` outside an advanced query | 400 | `Request_UnsupportedQuery` | Text of the emulator | D KNOWN for the limit, A for the error |
| Query string of more than 2,048 characters in an advanced query with `$filter` | 400 | `Request_UnsupportedQuery` | Text of the emulator | D KNOWN for the limit, A for the error |
| `$filter` with `$orderby`, or an order that needs an advanced query | 400 | `Request_UnsupportedQuery` | `Sorting not supported for current query.` | O? BLOGQ for the first, A for the second |
| `/$count` without the header | 400 | `Request_UnsupportedQuery` | `Raw count (/$count) is not supported because the 'ConsistencyLevel:eventual' header is missing.` | O? G16 |
| Filter with a syntax error | 400 | `BadRequest` | `Invalid filter clause` | O? Q8 |
| Unknown property in `$select` | 400 | `BadRequest` | `Parsing OData Select and Expand failed: Could not find a property named '{name}' on type 'microsoft.graph.{type}'.` | A: G27 shows the start of this text for another type |
| Name that starts with `extension_`, as a directory extension has it, in `$select` or `$filter` | 400 | `NotEmulated` | The text of Section 9.4 | A design choice, because Graph can have such a property and the emulator does not show it |
| `$top` outside its range | 400 | `Request_BadRequest` | `Invalid page size specified: '{value}'. Must be between 1 and 999 inclusive.` | O? Q10. The code, and the text for service principals with 100, are A. |
| `$top` that is no number | 400 | `Request_BadRequest` | `Invalid value '{value}' for $top query option found. The $top query option requires a non-negative integer value.` | O? G17. The code is A. |
| `$skip` | 400 | `Request_BadRequest` | `'$skip' is not supported by the service.` | O? G19 |
| Unknown query parameter | 400 | `Request_BadRequest` | `Unrecognized query argument specified: '{name}'.` | O? G20 |
| Encoded ampersand in `$search` | 400 | `Request_BadRequest` | `Unrecognized query argument specified: ''.` | D KNOWN for the status and the text. The code is A. |
| Parameter without a value, or with a name that the request log may not show because it could be a secret | 400 | `Request_BadRequest` | Text of the emulator, without the name | A |
| Query option that appears twice | 400 | `Request_BadRequest` | Text of the emulator | A |
| Option that delta refuses: `$expand`, `$top`, `$orderby`, or a `$filter` on anything but up to 50 values of `id` | 400 | `Request_BadRequest` | Text of the emulator | D DELTA, RUDELTA, RGDELTA for the lack of support, A for the error |
| Other refusals that Sections 9.1, 9.2, 10.3, 10.6, and 10.7 describe without a text of the service | 400 | `Request_BadRequest` | Text of the emulator | The cited section for the rule, A for the error |
| Page or delta token that the emulator did not issue | 400 | `Request_BadRequest` | Text of the emulator | A |
| Expired page token | 400 | `Directory_ExpiredPageToken` | `The specified page token value has expired and can no longer be included in your request.` | O? G18 |
| Expired delta token | 410 | `syncStateNotFound` | Text of the emulator, with `Location` | D DELTA names 410 with the header, and the code for another status. Joining them is A. Section 16 records the conflict. |
| Repeated ID in a batch | 400 | `BadRequest` | `Request Id {id} has to be unique in a batch.` | O? G23 |
| Dependency on a later or an unknown item of a batch, or outside the patterns of Section 11 | 400 | `BadRequest` | `Invalid dependency for request Id {id}` | O? G24 for the start of the text and a later item. The rest is A. |
| More than 20 items in a batch | 400 | `BadRequest` | `Number of requests inside batch exceeds the limit.` | O? G25, an old and weak report. The status and code are A. |
| Item whose dependency failed | 424 | `FailedDependency` | Text of the emulator | D BATCH for the status, A for the body |
| Injected 429 | 429 | `TooManyRequests` | `Please retry again later.` | D THROTTLE |
| Limit of the emulator (Section 13.3) | 400, 408, 413, 414, or 503 | `EmulatorLimit` | Names the limit | None. A code of the emulator. |

A message repeats a value only where the table shows one, and at most its first 256 bytes. An error about an access token or a password never repeats any part of it, as SECRET-2 of the coding standard requires.

### 9.6. Paging

- A list that continues has `@odata.nextLink` with the original options and `$skiptoken` (D PAGING).
- The token is opaque. It holds the position after the last object, encrypted and authenticated with a key of the tenant, so that the emulator recognizes a token that it did not issue and a link shows no value that the response leaves out. It uses no memory.
- A token works only for its own list, type, and cast, with the same `$filter`, `$search`, and `$orderby` (A). Otherwise, the error is that of a token that the emulator did not issue.
- Known deviation: a page token can add about 1,500 characters to a link, so the next link of a very long filter or search can exceed the limit for path and query.
- A page can miss an object that is created during the paging, because no copy of the list is kept.
- A link is always a valid address. The `url` of an item of a batch can have characters that an address cannot, such as a space, and the link has them percent-encoded (a design choice).
- The link does not carry `ConsistencyLevel`, so the client sends the header again (D PAGING). Without it, the request is judged as if it were new (A).
- No source gives the lifetime of a page token. It never expires by itself, and a fault produces the expiry error.

### 9.7. Response Format

| Element | Value | Evidence |
| --- | --- | --- |
| Content type of a success | `application/json;odata.metadata=minimal;odata.streaming=true;IEEE754Compatible=false;charset=utf-8` | O? AZGROUP |
| Content type of an error | `application/json` | O? AZ404, G22 |
| `OData-Version` | `4.0`, with a body of a success | O? AZGROUP |
| `Cache-Control` | `no-cache` | O? AZGROUP |
| `request-id` | A new GUID, equal to the one in the body of an error | O? G22 |
| `client-request-id` | The GUID that the client sent, or else `request-id` | A: captures show both equal and different values |
| `x-ms-ags-diagnostic` | The captured fields, with `fakedoor` as the data centre. Known deviation. | O? G22 |
| `x-ms-resource-unit` | Always `1`. Known deviation, because the real value depends on the request. | O? AZGROUP |
| `Strict-Transport-Security` | `max-age=31536000`, with the exception for `localhost` in Section 3.2 of `docs/design/protocol.md` | O? AZGROUP |
| `Location` after a create | `{graph}/v2/{tid}/directoryObjects/{id}/Microsoft.DirectoryServices.{type}` | O? AZGROUP for a group, A for the others |
| `WWW-Authenticate` with 401 | `Bearer realm="", authorization_uri="{base}/common/oauth2/authorize", client_id="00000003-0000-0000-c000-000000000000"`. Known deviation: the real host is replaced, so that no client is sent to it. | O? G22 |
| `Access-Control-Allow-Origin` | `*`, on every answer | O? G28, G29. For every answer A. |
| `Access-Control-Expose-Headers` | `ETag, Location, Preference-Applied, Content-Range, request-id, client-request-id, ReadWriteConsistencyToken`. A page of another site therefore cannot read `Retry-After`. | O? G28 for the list, G30 for the lack of `Retry-After` |
| Success without content | 204, with no content type and no `OData-Version` | O? AZGROUP |

A preflight request is OPTIONS with `Origin` and `Access-Control-Request-Method`. It needs no token, because a browser sends none, and it gets the same answer at every Graph path (A). Any other OPTIONS gives 405.

| Element of the answer to a preflight request | Value | Evidence |
| --- | --- | --- |
| Status | 200 without a body | O? G28 |
| `Access-Control-Allow-Methods` | `DELETE, GET, MERGE, OPTIONS, POST, PUT, PATCH` | O? G28 |
| `Access-Control-Allow-Headers` | The names that `Access-Control-Request-Headers` asks for | A: G28 shows `authorization, accept` and not the request |
| `Access-Control-Max-Age` | `86400` | O? G28 |

Microsoft documents a call from a page of another site for the files of OneDrive, with the header `Authorization` at `https://graph.microsoft.com` (D CORSOD). No page states it for the rest of Graph.

The headers of the token service, such as `x-ms-ests-server`, are absent.

| Annotation | Value | Evidence |
| --- | --- | --- |
| Context of a list | `{graph}/v1.0/$metadata#users`, and the same with the name of each other list | D ULIST |
| Context of one object | `{graph}/v1.0/$metadata#users/$entity` | D UGET. For `/me` A. |
| Context with `$select` | `{graph}/v1.0/$metadata#users(displayName,id)/$entity` | D UGET |
| Context of members and memberships | `{graph}/v1.0/$metadata#directoryObjects`, with `@odata.type` in each item, such as `#microsoft.graph.user` | D GMEM |
| Context of a list of IDs | `{graph}/v1.0/$metadata#Collection(Edm.String)` | D GMG |

`$metadata` itself returns `NotEmulated`. The response has no `@microsoft.graph.tips`, which the service can add (D QPARAM).

## 10. Directory

### 10.1. Operations

"1" is the first version and "2" the second. Section 9.1 adds `/$count`, and Section 10.5 adds the casts to one type and the `DELETE` of a member without `/$ref`. Everything else that Graph has on these resources returns `NotEmulated`.

Reading comes first for everything, because most applications only read. Writing applications, service principals, grants, and assignments comes second, because tools that manage tenants need it.

| Path below `/v1.0` | GET | POST | PATCH | DELETE |
| --- | --- | --- | --- | --- |
| `/users`, `/users/{id}` | 1 | 1 | 1 | 1 |
| `/me` | 1 | - | 1 | - |
| `/users/{id}/manager`, `/directReports` | 1 | - | - | - |
| `/users/{id}/manager/$ref` | - | `PUT`: 1 | - | 1 |
| `/me/revokeSignInSessions`, `/users/{id}/revokeSignInSessions` | - | 1 | - | - |
| `/groups`, `/groups/{id}` | 1 | 1 | 1 | 1 |
| `/groups/{id}/members`, `/owners` | 1 | - | - | - |
| `/groups/{id}/members/$ref`, `/owners/$ref` | - | 1 | - | 1, as `/{id}/$ref` |
| `/groups/{id}/transitiveMembers` | 1 | - | - | - |
| `memberOf` and `transitiveMemberOf` of `/me`, a user, a group, or a service principal | 1 | - | - | - |
| `ownedObjects` of `/me` or a user | 1 | - | - | - |
| The functions in Section 10.6 | - | 1 | - | - |
| `/applications`, `/applications/{id}` | 1 | 2 | 2 | 2 |
| `/applications/{id}/addPassword`, `removePassword` | - | 2 | - | - |
| `/applications/{id}/owners`, `/servicePrincipals/{id}/owners`, and their `$ref` | 1 | 2 | - | 2 |
| `/servicePrincipals`, `/servicePrincipals/{id}` | 1 | 2 | 2 | 2 |
| `appRoleAssignments` of a user, a group, or a service principal | 1 | 2 | - | 2 |
| `/servicePrincipals/{id}/appRoleAssignedTo` | 1 | 2 | - | 2 |
| `/oauth2PermissionGrants`, `/oauth2PermissionGrants/{id}` | 1 | 2 | 2 | 2 |
| `/directoryObjects/{id}` | 1 | - | - | - |
| `/directory/deletedItems`, with a type, and `/{id}` | 1 | `restore`: 1 | - | 1 |
| `/organization`, `/organization/{id}` | 1 | - | - | - |
| `/$batch` | - | 1 | - | - |
| `/users/delta`, `/groups/delta` | 1 | - | - | - |
| `/applications/delta`, `/servicePrincipals/delta` | 2 | - | - | - |

- A create gives 201 with the object, and an update or a delete 204 (D UPOST, RUPDATE). `addPassword` gives 200 with `secretText`, which no later response shows, and the secret lives for 2 years if the request sets no end (D ADDPW). `removePassword` gives 204 (O? AZCRED).
- The requests for `manager/$ref` give 204 (D RMANAGER). `revokeSignInSessions` gives 200 with `value` set to `true` and the context `{graph}/v1.0/$metadata#Edm.Boolean` (D RREVOKE).
- `addKey` needs a signed proof (D? RADDKEY) and is not in either version. A certificate comes from the control API.
- Creating or updating with the key `uniqueName` or with `Prefer: create-if-missing` returns `NotEmulated`.
- Administrative units, devices, directory roles, contacts, and licences return `NotEmulated`.

### 10.2. Properties

The model gets these properties in the first version. The control API and the seed accept them under the same names, except for `createdDateTime`, `deletedDateTime`, and `hint`, which are read-only. The emulator sets them, but the seed of a bundle gives `createdDateTime` relative to its reference date (`docs/design/sample-data.md`, Section 4.4).

An update through the control API accepts a read-only property if its value is unchanged, as for `id` today, and refuses a changed one. A test can therefore read an object, change it, and send it back.

A create accepts an object that was read, so that a test can copy it to another tenant or into a seed file. Every object that it names has to exist in the new tenant, so a test creates managers first and sends `owners` in a later update where two objects need each other. A seed file resolves the order itself. The ID of a deleted manager or of a deleted `autoApproveUser` has to be left out. It takes a valid `createdDateTime` and ignores it, and takes `null` for `deletedDateTime`. It refuses any other `deletedDateTime`, because the copy would not be deleted. The `createdDateTime` of an app role assignment follows the same rule. The copy of a credential needs its `secretText` or its `key`, which no read shows, and its start cannot be later than the clock of the new tenant.

`owners` is a list of object IDs, and a create or an update there can set it for a group, an application, or a service principal.

| Object | New properties |
| --- | --- |
| User | `companyName`, `createdDateTime`, `deletedDateTime`, `officeLocation`, `otherMails`, `usageLocation` |
| Group | `createdDateTime`, `deletedDateTime`, `description`, `mailNickname`, `owners` |
| Application | `createdDateTime`, `deletedDateTime`, `owners`, and for each credential `displayName` and `startDateTime`, and for each secret also `hint` |
| Service principal | `accountEnabled`, `createdDateTime`, `deletedDateTime`, `owners`. Its other properties come from the application. |
| App role assignment | `createdDateTime`. The display names and `principalType` come from the objects. |
| Tenant | `displayName`, by default the first domain, or `fakedoor` without one |

The control API and the seed check the new properties:

- `companyName` has at most 64 characters. `otherMails` has at most 250 entries with 1 to 250 characters each, and no accents (D RUSER), so the emulator accepts ASCII only (A).
- `usageLocation` is a country code of two letters (D RUSER). The emulator accepts capital letters and does not look the code up (A). The reference calls the property not nullable (D RUSER), but the emulator accepts `null`, which clears it, as for every other optional property (A).
- `mailNickname` of a group has at most 64 ASCII characters, and none of ``@()\[]";:<>,`` or a space (D RGROUP). The same value can occur twice, because only Microsoft 365 groups need a unique one (D RGROUP).
- `hint` shows the first three characters of a secret (D RPWCRED). A certificate has none (D RKEYCRED). A secret of up to three characters has the hint `null`, because the hint would reveal it (A).
- The `displayName` of a certificate is cut after 90 characters (D RKEYCRED).
- A request can send `hint` only with the right value, but beside a `secretText` it has no effect (A). A client that replaces a secret can thus send back the rest of what it read.
- `startDateTime` of a secret and of a certificate is by default the time of the request by the emulated clock (A). A later time is refused, because no source in this design says how a token request fails before the start. The check of a client assertion therefore reads no `startDateTime`.
- A credential that stays keeps its start, and a request can repeat only that value (A). It stays if the request names its `keyId` without `secretText`, or if the request holds the same certificate or its thumbprint.
- An owner is a user or a service principal that exists. An unknown one, one that occurs twice, and a group are errors (A).

Without `$select`, a response has the default set:

| Type | Default set | Evidence |
| --- | --- | --- |
| User | `businessPhones`, `displayName`, `givenName`, `id`, `jobTitle`, `mail`, `mobilePhone`, `officeLocation`, `preferredLanguage`, `surname`, `userPrincipalName` | D UGET |
| Group | `classification`, `createdDateTime`, `description`, `displayName`, `expirationDateTime`, `groupTypes`, `id`, `isAssignableToRole`, `mail`, `mailEnabled`, `mailNickname`, `membershipRule`, `membershipRuleProcessingState`, `onPremisesDomainName`, `onPremisesLastSyncDateTime`, `onPremisesNetBiosName`, `onPremisesProvisioningErrors`, `onPremisesSamAccountName`, `onPremisesSecurityIdentifier`, `onPremisesSyncEnabled`, `preferredDataLocation`, `preferredLanguage`, `proxyAddresses`, `renewedDateTime`, `resourceProvisioningOptions`, `securityEnabled`, `securityIdentifier`, `theme`, `visibility` | D? RGROUP |
| Application | `id`, `deletedDateTime`, `appId`, `applicationTemplateId`, `disabledByMicrosoftStatus`, `createdDateTime`, `displayName`, `description`, `groupMembershipClaims`, `identifierUris`, `isDeviceOnlyAuthSupported`, `isFallbackPublicClient`, `nativeAuthenticationApisEnabled`, `notes`, `publisherDomain`, `serviceManagementReference`, `signInAudience`, `tags`, `tokenEncryptionKeyId`, `uniqueName`, `samlMetadataUrl`, `defaultRedirectUri`, `certification`, `optionalClaims`, `servicePrincipalLockConfiguration`, `requestSignatureVerification`, `addIns`, `api`, `appRoles`, `info`, `keyCredentials`, `parentalControlSettings`, `passwordCredentials`, `publicClient`, `requiredResourceAccess`, `verifiedPublisher`, `web`, `spa` | O? AZAPP, from 2024 |
| Service principal | `id`, `deletedDateTime`, `accountEnabled`, `alternativeNames`, `appDisplayName`, `appDescription`, `appId`, `applicationTemplateId`, `appOwnerOrganizationId`, `appRoleAssignmentRequired`, `createdDateTime`, `description`, `disabledByMicrosoftStatus`, `displayName`, `homepage`, `loginUrl`, `logoutUrl`, `notes`, `notificationEmailAddresses`, `preferredSingleSignOnMode`, `preferredTokenSigningKeyThumbprint`, `replyUrls`, `servicePrincipalNames`, `servicePrincipalType`, `signInAudience`, `tags`, `tokenEncryptionKeyId`, `samlSingleSignOnSettings`, `verifiedPublisher`, `addIns`, `appRoles`, `info`, `keyCredentials`, `oauth2PermissionScopes`, `passwordCredentials`, `resourceSpecificApplicationPermissions` | O? AZSP, from 2022, so it may be out of date |
| Organization | Every modelled property | A |

The lists of the group, the application, and the service principal are long because the service returns empty properties too. The last two are in the order of the capture.

- A default property that the emulator does not hold has the value of an object on which nobody has set it: `null`, an empty array, or the captured constant. For a cloud-only object this is the true value (A: O? AZAPP and D GUPSERT show it for two types).
- `mail` of a group is one of these properties and is always `null`, because a security group has no mailbox (A). Item 3 adds an address with the `Unified` groups.
- `$select` of a property that Graph has and the emulator neither holds nor returns by default gives `NotEmulated`.
- A write of any property that Graph has and the emulator does not hold gives `NotEmulated`, also with the value that a response already shows. The one exception is `null` for a default property that is `null`, which changes nothing. `@odata.type` in a write is accepted and ignored (A: client libraries send it).
- `null` in an update clears a property (A).
- Properties that exist only in the emulator, such as `autoApproveUser` and `amr`, never appear in Graph. A group that the control API creates without `mailNickname` shows `null`, because the documentation gives no derived value.
- Known deviation: a group that the control API creates with `mailEnabled` set to `true` shows this value, although its `mail` is `null`.
- Known deviation: `key` in `keyCredentials` is always `null`. Graph returns it for one object with `$select=keyCredentials` (D RKEYCRED).

### 10.3. Keys

| Object | Keys | Evidence |
| --- | --- | --- |
| User | `/users/{id}`, `/users/{userPrincipalName}`, `/users('{userPrincipalName}')` | D UGET |
| Group | `/groups/{id}` | D GMEM |
| Application | `/applications/{id}`, `/applications(appId='{appId}')` | D APPGET |
| Service principal | `/servicePrincipals/{id}`, `/servicePrincipals(appId='{appId}')` | D SPOWN |
| Any | `/directoryObjects/{id}` | D DOGET |

`{id}` is the object ID, whereas the control API identifies an application by its `appId`. A `userPrincipalName` that starts with `$` works only in the form with quotes and gives 400 in the other (D UGET, with a text of the emulator).

Known deviation: the `id` of a grant or an app role assignment is a GUID. The examples of Graph show base64url texts of 43 characters (D RGRANTR, RASSIGNR).

### 10.4. Creates

| Object | Required | Evidence |
| --- | --- | --- |
| User | `accountEnabled`, `displayName`, `mailNickname`, `passwordProfile`, `userPrincipalName` | D UPOST |
| Group | `displayName` up to 256 characters, `mailEnabled`, `mailNickname` up to 64 characters, `securityEnabled` | D GPOST |
| Application | `displayName` | D? RAPPPOST |
| Service principal | `appId`. `passwordCredentials` cannot be set. | D? RSPPOST |
| Grant | `clientId`, `consentType`, `resourceId`, `scope`, and `principalId` for `Principal` | D? RGRANT, which may not mark `resourceId` and `scope` as required. The emulator needs both (A). |
| App role assignment | `principalId`, `resourceId`, `appRoleId` | D RASSIGN |

- `userPrincipalName` allows letters, digits, and `' . - _ ! # ^ ~` around the `@` (D UPOST). Its domain has to be a verified domain of the tenant (D UPOST), and otherwise the error is that of an invalid value (A). The control API stays more permissive.
- `mailNickname` allows ASCII except `@ () \ [] " ; : <> ,` and the space (D GUPSERT).
- `userPrincipalName` and each entry of `identifierUris` are unique in the tenant. A repeated `mailNickname` is accepted (A: O? Q4 shows a refusal for a group, but not for which kind of group).
- **The password in `passwordProfile` is discarded after the check that it is present.** It is a secret, and no sign-in of the emulator uses a password. Known deviation: a weak password is accepted, because no source read for this design gives the rules.
- A group is a security group. `Unified` and `DynamicMembership` in `groupTypes`, `securityEnabled` with `false`, and `mailEnabled` with `true` return `NotEmulated`. Item 3 adds `Unified`, because a team needs it.
- `owners@odata.bind` and `members@odata.bind` are accepted on a create, with at most 20 links together (D GPOST for the number, A for "together").

### 10.5. Membership

| Request | Rule | Evidence |
| --- | --- | --- |
| `POST /groups/{id}/members/$ref` | The body has one `@odata.id`. The answer is 204. | D GMEMADD |
| `PATCH /groups/{id}` with `members@odata.bind` | Adds up to 20 members, all or none. The answer is 204. | D GMEMADD |
| `DELETE /groups/{id}/members/{id}/$ref` | Removes the member. The answer is 204. | D GMEMDEL |
| `DELETE /groups/{id}/members/{id}`, without `/$ref` | **Deletes the member object itself.** This needs a permission to change the members and one to delete that type of object, such as `GroupMember.ReadWrite.All` with `User.ReadWrite.All`. Otherwise 403. | D GMEMDEL |
| `GET /groups/{id}/members` | Never returns a service principal | D KNOWN, GMEM |
| `GET .../microsoft.graph.group` and other casts to one type | Needs an advanced query. The context names the type for members, and stays `directoryObjects` for a service principal's `memberOf`. | D GMEM, UTMO |

- Users and groups can be members. Adding a service principal returns `NotEmulated` in the first version, and the second adds it with the writes for service principals. `$expand=members` then shows it (D KNOWN).
- Owners are users and service principals (A).
- Nested groups can form a circle. A transitive list holds each object once, and the group itself if the circle leads back to it (A).
- The transitive lists have no limit of 200 groups, which applies only to the claim `groups` (A).

### 10.6. Functions

| Function | Paths | Body | Result |
| --- | --- | --- | --- |
| `getMemberGroups` | `/me`, `/users/{id}`, `/groups/{id}`, `/servicePrincipals/{id}`, `/directoryObjects/{id}` | `securityEnabledOnly` | The IDs of all groups, also through nesting (D GMG) |
| `getMemberObjects` | The same | The same | The same IDs. Known deviation: directory roles are missing (A: the service includes them). |
| `checkMemberGroups` | The same | `groupIds`, at most 20 | The IDs among them (D CMG) |
| `checkMemberObjects` | The same | `ids`, at most 20 | The IDs among them (D CMO) |
| `getByIds` | `/directoryObjects` | `ids`, at most 1,000, and `types` | The objects with `@odata.type`. An unknown ID is left out. (D BYIDS, A for the unknown ID) |

- Each one answers with 200. `securityEnabledOnly` with `true` works for users and service principals only (D GMG), and gives 400 with a text of the emulator for a group (A).
- A malformed ID fails the whole of `checkMemberGroups` (D CMG).
- The limit of 11,000 IDs in the answer of `getMemberGroups` (D GMG) cannot be reached with the default limit of directory objects.

### 10.7. Deleted Objects

A `DELETE` through Graph is soft:

- Users, groups, applications, and service principals go to the deleted items (D RDEL) for 30 days (D RRESTORE, RESTGRP), measured with the emulated clock. This includes security groups (D RDEL, RESTGRP), which show `securityEnabled` as `false` while they are deleted (D RDEL). For them the service has this as a preview in public clouds only (D RESTGRP), and the emulator always does it.
- `GET /directory/deletedItems/microsoft.graph.{type}` lists one type. The type is required (D RDEL), and a request without it returns 400 with a text of the emulator (A).
- `POST /directory/deletedItems/{id}/restore` gives 200 with the object, and a `DELETE` gives 204 (D RRESTORE, D RPURGE). An app-only token cannot delete a group permanently (D RPURGE), and gets 403 (A).
- The body of `restore` can hold `newUserPrincipalName`, which a restored user then has (D RRESTORE). The emulator checks it as in a create (A). `autoReconcileProxyConflict` with `true` returns `NotEmulated`.
- Deleting an application also deletes its service principal (D APPOBJ). Restoring the application does not restore it (D RRESTORE, Section 16), so a client restores it separately. Without its application this fails (D RESTREG), with 400 and a text of the emulator (A).

While an object is deleted (A, except where the table says otherwise):

| Part | State |
| --- | --- |
| Members, owners, assignments, grants | Hidden. They come back with a restore, as `docs/design/architecture.md` says for users. An update of `owners` does not end a hidden one, because the client cannot know it. |
| Manager who is deleted | Graph shows no manager for the users who report to them. The control API still shows the ID, so that a test sees what a restore brings back. |
| App role that is assigned, scope that is granted | Cannot be removed from the application, also if a deleted object holds the assignment or the grant |
| Object ID, `appId`, `identifierUris` | Reserved, so a create that uses one fails as a duplicate |
| `userPrincipalName` | Free. A restore fails with the error for a duplicate property value if another user has taken it, unless the request sets `newUserPrincipalName`. |
| Service principal of an application that still exists | A new one can be created. A restore of the old one then gives the 409 of Section 9.5. |
| Sign-in and tokens | The endpoints of `docs/design/protocol.md` treat a deleted application as one that does not exist, and a token shows no deleted group. Agent identities of a deleted blueprint get no token. |
| Codes and refresh tokens of a deleted application | Kept, but refused. They work again after a restore, unless they have expired. |
| Provisioning | The job of a deleted application is kept and does not run, and so is that of an application whose only service principal is deleted. A deleted group counts as deleted at the target. |

The permanent delete, by a client or after 30 days, ends all of these and frees the identifiers. That of an application also ends its deleted service principals, which would otherwise belong to the next application with the same `appId` (A).

`DELETE` through the control API stays permanent for a group, an application, and a service principal, as today, also for one that Graph has deleted softly. Its path names a service principal by `appId`, so it ends the one that exists, and without one all that are deleted. A user stays in the deleted items there too. The deleted items of the control API hold all four types.

### 10.8. Group Overage

A token of a user in more than 200 groups has a link in place of `groups`, which names `graph.windows.net` (`docs/design/protocol.md`, Section 10.6). Microsoft tells applications to rely only on the presence of that claim, and to build the address of Microsoft Graph themselves (D ATREF, ZTGROUPS). These requests of common clients work after this design:

| Request | Client | Evidence |
| --- | --- | --- |
| `GET /v1.0/me/transitiveMemberOf?$select=id&$top=100` | oauth2-proxy | O? OA2P |
| `POST /v1.0/{tid}/users/{oid}/getMemberObjects` | Grafana, Vault | O? GRAFANA, VAULT |
| `POST /v1.0/users/{userPrincipalName}/getMemberGroups`, then `getByIds` | Guard | O? GUARD |
| `POST /v1.0/me/getMemberGroups` | Dex, Argo CD | O? DEX, ARGO |

`/{tenant}/users/{id}/getMemberObjects`, to which an aliased `graph.windows.net` leads, keeps the unmodelled response of the OAuth endpoints. Its text also names the request to Microsoft Graph that replaces it.

### 10.9. Organization

`GET /organization` returns a list with one object, whose `id` is the tenant (D RORG). `verifiedDomains` holds the domains of the tenant, and the first is the default one.

`tenantType` is `AAD` (A). An organization cannot be changed through Graph in either version.

## 11. Batches

`POST /v1.0/$batch` takes up to 20 requests and answers with 200 (D BATCH).

- Each item has an `id`, a `method`, a `url` relative to `/v1.0` with or without a leading slash, and optional `headers`, `body`, and `dependsOn` (D BATCH). A body needs a content type (D BATCH).
- The items run one after the other in the order of the list. The answers have the same order, although the service promises none (D BATCH). A test must not rely on it.
- An `id` is compared without case (D BATCH). It has at most 256 bytes, because every answer repeats it, and a longer one is an error in the form of the batch (A).
- Any other member of the batch or of an item gives `NotEmulated` for the whole batch and is named in the error (A). A misspelled `dependsOn` would otherwise run its item without a word. Only an empty `depends_on` is accepted, because `msgraph-core` 1.5.2 for Python writes it into every item (A).
- Dependencies follow one of three patterns: no item has one, each item depends on the one before it, or all items that have one name the same single item (D KNOWN). The named item has to come first (A, from O? G24). If it fails, the dependent item gives 424 (D BATCH).
- Each item has its own `ConsistencyLevel` (D ADVQ), and uses the token of the outer request (A). An item with an `Authorization` header returns `NotEmulated`.
- An error in the form of the batch fails the whole request with 400 (D BATCH). An error in an item appears only in its answer. A batch without an item, an item with a body that names no content type, a member of the wrong type, and a `method` that is no method of HTTP count as errors in the form (A). For a wrong type, the text names the item by its index and the member.
- A query option of the batch itself, and `/$count` in an item, return `NotEmulated`. The path and query of an item have the limit of 8 KiB too.
- A batch inside a batch returns `NotEmulated` for that item.
- `msgraph-core` 1.5.2 for Python reads the status and the headers of an item, but not a body that is a JSON object. The contract test therefore checks only the former.

## 12. Change Tracking

### 12.1. Change Log

Provisioning today stamps the changes of users and groups, and finds changes of members by comparison. Delta needs more, so the core gets one change log for each tenant.

An entry has a sequence number, the emulated time, the object with its type, and one of these changes: created, updated, deleted, restored, deleted permanently, member added, member removed, owner added, or owner removed. An update also names the changed properties, among them `manager`, and a member or owner entry names the member or owner. Changes through the control API and through Graph are recorded alike. An update that gives no property a new value has no entry.

A permanent delete ends the memberships and the ownerships of the object without an entry for each. The loss of a manager or of `autoApproveUser` that follows from it is an update of the other object, also if that one is deleted.

The log has an identifier, which is new for each creation of a tenant, also with the same ID and the same seed. A delta token can carry it, so that a token from an earlier tenant is recognized. A number above the last change is no valid start.

The log holds no property values, so it stores no old data. Provisioning can keep its own watermark on the same sequence.

### 12.2. Delta

| Rule | Evidence |
| --- | --- |
| The first round returns every object, with `@odata.nextLink` between pages and `@odata.deltaLink` on the last one. A page never has both. | D DELTA |
| The delta link returns the objects that have changed since, in their present state, and a new link | D DELTA |
| `$deltatoken=latest` returns only a delta link | D DELTA |
| A deleted user has its `id` and `@removed` with the reason `changed` while a restore is possible, and `deleted` after that | D DELTAU. For applications and service principals A. |
| A deleted security group has the reason `deleted` at once | D DELTAG. Section 16 records the conflict. |
| `members@delta` lists added members with `@odata.type` and `id`, and removed ones also with `@removed` and the reason `deleted` | D DELTAG |
| A member who left because the object was deleted is not reported | D DELTAG |
| `$select` and `$filter` of the first request apply to every later round | D DELTA |
| With `$select`, a response always has `id`, and a change to a property that is not selected does not return the object | D DELTA, RUDELTA, RGDELTA |
| `$select` also takes `manager` of users, and `members` and `owners` of groups. A change to one that it leaves out does not return the object. | D DELTA, RGDELTA for the names. The second sentence is A. |
| `$filter` takes only `id`, for at most 50 objects | D RUDELTA, RGDELTA |
| `$expand`, `$top`, and `$orderby` are refused (Section 9.5) | D DELTA |
| A token is valid for 7 days of emulated time | D DELTA |

- The initial round reports all members of a group in `members@delta` (A). A page has at most 100 objects, which is a design choice.
- Changes of `owners` and `manager` appear in `owners@delta` and `manager@delta`, in the form of `members@delta` (A).
- The delta link carries the sequence number from the start of its round, so a change to a page that was already sent appears in the next round. It also never passes the creation of the oldest object that the replication lag hides, so that this object is not lost.
- A restored object is reported like a new one (D DELTA), and a group with all its members and owners (A).
- The service can repeat a change (D DELTA). The emulator does so only as a result of the two points above, so a test may not show whether its application tolerates repetitions. Known deviation.
- `Prefer: return=minimal`, and `$select` or `$filter` beside a token, return `NotEmulated`.
- A token holds the sequence number, `$select`, and `$filter`, so a link has no other option. It is protected like a page token. When the change log has dropped entries that a token needs, the token counts as expired.

### 12.3. Replication Lag

The service writes to one replica and reads from another, so a new object can be missing for a moment, with no published bound (D? BLOGC). The tenant property `graphReplicationLagSeconds` imitates this for new objects. Its default is 0, and its maximum is 300.

- Until that emulated time has passed, lists leave the object out, and a request whose path names it gives 404 as for an unknown object (A).
- Adding a member or an owner gives 400 when the group or the referenced object is that new (D GMEMADD for a member of a new group, A for the rest). Section 9.5 has the text, and Section 16 the conflict with a report of 404.
- Changes and deletions act at once, because the emulator keeps no old values. Sign-in and the control API have no lag.

A test ends the lag by moving the clock.

## 13. Control

### 13.1. Faults

`endpoint` in the match of a fault gets the value `graph`. For it, two more criteria exist: `method`, and `path`, which is a path template such as `/users/{id}`. The control API rejects `resource` and `grantType` with this endpoint. It also rejects a path that is no template of the derived tables, with `/$count` after a collection, because such a fault would never apply. Only a fault that names `graph` matches a request to Graph, so a fault without `endpoint` keeps matching what it matches today.

| Outcome | Effect at Graph |
| --- | --- |
| `status`, with `code`, `message`, and `retryAfter` | An error in the Graph format. By default, 401 has the code and the text for an expired token in Section 9.5, 403 those for a missing permission, 404 those for an unknown object with the ID `00000000-0000-0000-0000-000000000000`, and 429 its own. Any other status needs `code`. |
| `status` 429 | Also `Retry-After`, 1 by default. The sample in the documentation has 10 (D THROTTLE). |
| `status` 400 or 410 for an expired page or delta token | The test also sets `code`, and can choose any form that Section 16 lists |
| `delayMs`, `dropConnection` | As at the other endpoints |
| `aadsts` | The control API rejects it, because Graph has no such codes |

Each item of a batch counts as a request for `status`. The batch itself meets such a fault only if the fault names the path `/$batch`. A delay or a dropped connection matches only the batch itself, as the path `/$batch`. A request without a valid token, one that a limit of the server refuses, and a preflight request use up no fault. A wrong method or a path that is not emulated does use one up.

A client library may repeat a request after 429 or 5xx by itself, so a test of the visible failure needs a `count` above its number of retries.

### 13.2. Request Log

An entry for Graph has the common fields and these:

| Field | Contents |
| --- | --- |
| `operation` | The method and the path template, such as `GET /users/{id}`. For a refusal by permission, it is the operation that lacked one. It is absent for a method that Graph never uses and for a path without a template. |
| `graphErrorCode` | The code of the error |
| `roles` | The application permissions in the token, up to 10. Delegated ones are in `scopes`. |
| `notes` | The notes of Section 9.1 |
| `batch` | The `request-id` of the batch, in the entry of an item |

The names of the options in Section 9.1 are recorded, although they contain `$`. The log never holds a value of an option, a body, or a token. A request whose token names no existing tenant goes only to the process log, and so does a preflight request.

### 13.3. Limits

These defaults have not been measured. Only the limits for the body and for directory objects are startup options. A program that embeds the server can also set the limit for the answers.

| Limit | Default | When it is reached |
| --- | --- | --- |
| JSON body of a Graph request | 1 MiB | HTTP 413 |
| Answers above 64 KiB that are not sent yet, together | 256 MiB. A batch counts the texts of its items, each answer from the time when its item ends, and its whole body, for which it copies the answers. | HTTP 503, or the status 503 for the item of a batch. A batch that has no room for that error either gets 503 as a whole. |
| Directory objects, and memberships | The limits of `docs/design/architecture.md`. Owners count as memberships, and deleted objects count as objects. | HTTP 400 |
| Entries in the change log | 100,000 | The oldest is dropped, and older delta tokens expire |
| Assignments of directory roles | 1,000 | The control API returns an error |
| Terms in a filter, and different words in a search | 100 each. A search clause on a property that is not split into tokens counts as one word. | HTTP 400 |
| Nested parentheses in a filter or a search | 20 | HTTP 400 |

A refusal because of a limit comes after the check of the token, so a request without a valid token gets 401. The other limits in Section 13 of `docs/design/architecture.md` apply too: 408 for a slow body, 414 for a path and query above 8 KiB, and 503 when all bodies above 64 KiB need too much memory. When the emulator refuses a Graph request because of a limit, the body has the code `EmulatorLimit`. Only the answers that the HTTP library sends by itself have none:

- 431 for a header
- 414 from 65,535 bytes
- 400 for a request that is no valid HTTP, such as a path with a raw `"`, a raw `<`, or a byte outside ASCII, and a malformed or repeated `Content-Length`

The answers that wait to be sent have a limit, because a client that reads nothing would otherwise make the emulator keep any number of them. An answer that finds no memory fails at once and does not wait, since the answers before it can take up to the time limit of a client that does not read. The error says whether other answers take the memory, or whether the answer is larger than the whole limit, so that no later try can succeed.

The process takes more memory than the limit, because an answer also needs some while it is built. In one measurement, 64 clients that each read batches of 20 lists with 999 users brought it to about 540 MB. This is an example and not an upper limit.

### 13.4. Clock

Graph uses the emulated clock of the tenant for the expiry of a token, every time in an object, the deleted items, delta tokens, and the replication lag. A client that compares `createdDateTime` with its own clock sees the offset.

### 13.5. Isolation

The tenant comes from a token with a valid signature, so no request reaches an object of another tenant. An object ID of another tenant gives the same 404 as an unknown one. Page and delta tokens carry a code of their tenant and are refused in another.

## 14. Tests

| Test | What it proves |
| --- | --- |
| Contract tests with Microsoft's Graph library for Python, and with the one for Go | The libraries accept the responses, follow pages, send batches, and read errors |
| The same in mode A and in mode B, without a network | Links lead back to the emulator in both |
| The clients' requests in Section 10.8, sent as plain HTTP | The group overage can be resolved |
| One pass over the derived table of operations | Each modelled operation has a route, one accepted call for each kind of token with its least permission, and one refused call without any. `/$batch` needs no permission, so it has no refused call. |
| `User.Read` with an existing and an unknown other user in the path, a permission for one property outside that property, a search and an order on a hidden property, and the bare `DELETE` of a member without the permission to delete it | Each gives 403 (Sections 8.1, 8.2, and 10.5) |
| A filter that names a hidden property, with an operator and with its negation | The list is empty for every value, and the log has the note (Section 8.2) |
| A service principal that is disabled after it got a token | It gets no new token, and Graph accepts the earlier one (Section 8.1) |
| One pass over the derived table of types | Each modelled property can be selected and has the type that the CSDL gives |
| One test for each row of Section 9.5, checked by a script like `just check-error-catalogue` | Every error has the stated status, code, and text |
| Corrupt and truncated filters, page tokens, and batches | No input causes a panic (TEST-6) |
| Two tenants with the same object IDs | Section 13.5 |

- The pass over the operations tests the wiring. It does not try every permission, because such a test would only repeat the table.
- The contract tests assert results that the real service also gives, so the owner can run them against a test tenant. Tests of faults, lag, and the clock are marked emulator-only.
- The licences of both libraries are checked under DEP-5 before they are added. The library for Go covers all of Graph, and its build time has not been measured. If it slows CI too much, the test uses only its core package.

## 15. Changes to Other Parts

This design replaces these parts of `docs/design/architecture.md` and `docs/design/protocol.md`, whose introductions name the sections, and amends two rules of `docs/rust-coding-standards.md`. The change that builds each part updates the statements there, which apply as written until then.

| Part | Change |
| --- | --- |
| Crates | A fourth crate. The server passes its list of permissions to the core (Section 5.1). |
| Disabled service principal | Gets no new token, with AADSTS7000112 or AADSTS500014 (Section 8.1). This adds to Sections 5.3, 6.2, 7, and 11 of `docs/design/protocol.md`. |
| Base URL and certificate | A second public address and name in mode B |
| Discovery | `msgraph_host` and `userinfo_endpoint` name the Graph address |
| Scopes | The permissions in the derived table replace the list of five. A name that Graph does not have gives AADSTS70011 and no longer the unmodelled response. |
| Consent | The consent page leaves out a permission that needs an administrator, and the authorize endpoint gives the unmodelled response for it (Section 8.3) |
| `requiredResourceAccess` | Entries of the type `Role` for Microsoft Graph |
| Control API | `{t}/roleAssignments`, the new properties and `owners` of Section 10.2, the tenant property `graphReplicationLagSeconds`, deleted items for four types, and unchanged read-only properties in an update |
| Seed file | The key `roleAssignments`, and the same new properties |
| Soft delete | Graph deletes groups, applications, and service principals softly. The control API keeps its permanent `DELETE` for them (Section 10.7). |
| Faults, and request log | Sections 13.1 and 13.2 of this document. A fault without `endpoint` does not match Graph. |
| Limits | The new limits of Section 13.3, and a body for a 408, 413, 414, or 503 at a Graph path. Owners count as memberships, and deleted objects as directory objects. |
| EMU-2 of the coding standard | An exception for the permissions of Microsoft Graph (Section 9.1) |
| EMU-6 of the coding standard | Limited to OAuth endpoints (Section 9.1) |
| Path `/v1.0` | No longer the unmodelled response of the OAuth endpoints. `/beta` answers with `NotEmulated` in the Graph format. |
| Path `/v2` | Reserved as well, so no tenant can have the domain `v2` |

## 16. Resolved Conflicts

| Conflict | Decision | Reason |
| --- | --- | --- |
| Wrong audience: 403 (AUTHERR) or 401 (Q11) | 401 | A recent capture ranks above documentation, and no capture shows 403 |
| `/$count` without the header: `Request_BadRequest` with `$count is not currently supported.` (ADVQ, a body from 2021) or `Request_UnsupportedQuery` (G16, 2026) | The second | The newer capture, although it is one report |
| Expired delta token: 410 with `Location` (DELTA), 400 with `syncStateNotFound` (BLOGD, 2020), or 400 with `Request_UnsupportedQuery` and `DeltaLink older than 30 days is not supported.` (G26, 2026) | 410 | The newest report names a token over 30 days old, so it does not contradict 410 after 7 days. A fault gives the other forms. |
| Lifetime of a delta token: 7 days (DELTA) or 30 (G26) | 7 days | A client that copes with 7 also copes with 30 |
| `$select` inside `$expand`: not supported (KNOWN) or used in an example (RGROUPL) | `NotEmulated` | A client that needs it learns that the answer is unknown |
| Duplicate objects: 400 for property values (Q4) or 409 for grants and service principals (G7, G8) | Both, by resource | The captures agree for each resource |
| Largest page of service principals: 100 (SPLIST) or 999 as elsewhere | 100 | The page of the resource says so |
| Removing an object that is no member: 404, or 400 within seconds of its removal (both G12) | 404 | The second case comes from replication |
| Link to an object that was just created: 400 (GMEMADD) or 404 (G11) | 400 | The documented text names both the group and the referenced object. The report of 404 is relayed and has no date. |
| `innerError` or `innererror` (both ERRORS) | `innerError` | Every capture has it |
| A filter on app role assignments: every relationship needs an advanced query (ADVQ), or the properties work by default (RASSIGNR) | By default | The page of the resource says so |
| `createdDateTime` of a group: the table asks for an advanced query, and an example shows the same filter as an error (both ADVQ) | Advanced query | The example is for `/beta` |
| A cast on a directory type: not supported (KNOWN), or used in examples (GMEM, UTMO) | Supported in an advanced query | The page of the operation says so |
| Reason of a deleted security group in delta: `deleted` at once (DELTAG), although it can be restored (RDEL) | `deleted` | The page about delta says so |
| Restoring an application: its service principal stays deleted (RRESTORE), or comes back through the admin centre (RESTAPP) | It stays deleted | RRESTORE describes the API |
| Method that is not allowed: the only example (BATCH) is a path that exists only in `/beta` | The same body for every such method | No other source shows one |
| Administrator consent for three mailbox permissions: `permissions.json` or the permissions reference (PERMREF) | `permissions.json` | It is newer, and stricter |
| GUID of a permission: `permissions-descriptions.json`, `provisioningInfo.json` without its hidden entries, or PERMREF | The value on which two agree, or none | A wrong GUID would look right |
| Permissions of an operation: `permissions.json` or the reference page | The page, and the stricter of the two where both speak, with the exceptions of Section 6.2 | A test must not pass with a permission that no page names |

## 17. Open Questions

### 17.1. For the Owner

| Question | Proposal |
| --- | --- |
| Do Planner, To Do, online meetings, and presence justify their work? They have no confirmed demand. | Yes, but last within their items |

### 17.2. To Confirm Against a Tenant

`docs/design/roadmap.md` orders these behaviours. Until an observation of a real tenant decides, the emulator behaves as the cited section says, and no O? record becomes firm.

| Section | Question |
| --- | --- |
| 8.1 | Which status and body does a token get that has a wrong audience, a wrong signature, or a wrong issuer, that is missing, or that is no JWT? In what order do the checks run, and does an unknown path come before a missing permission? What does an app-only token get at `/me`? |
| 8.1 | Which codes does a disabled service principal give, for the client and for the API? Does Graph accept a token that was issued before? |
| 8.2 | Does `User.Read` with the key of another user give 403 also when that user does not exist? Does a property that `User.ReadBasic.All` hides give `null` or an error? Which properties do `Group.ReadBasic.All` and `GroupMember.ReadBasic.All` hide? Does a filter that names a hidden property leave out every object, as the page says? What does a search or an order on one give? Can an app-only token with `Directory.ReadWrite.All` change `passwordProfile`? Which permissions work that the lists leave out? |
| 8.4, 8.5 | What does a member get who changes another property of their own profile? Can a Privileged Role Administrator create every grant? Does any role keep the creator of a group from becoming its owner? |
| 9.1 | Are names, and the value of `ConsistencyLevel`, compared with case? Is `id` returned when `$select` does not name it? What does an unknown property in `$select` give? |
| 9.2, 9.3 | Can `id` be filtered? What does an advanced query above 2,048 characters give? What does `not` give outside an advanced query? In what order is a list without `$orderby`? Does `$search` match the start of a token everywhere? |
| 9.5 | The exact body of every row with A or O?. The most used are the duplicate `userPrincipalName`, the duplicate app role assignment, the unknown app role, `$top` out of range, and more than 20 items in a batch. |
| 9.6 | What does a next link give without `ConsistencyLevel`? How long does a page token last, and what does a changed one give? |
| 9.7 | Do all answers have the headers for a page of another site, also errors? Which headers does a preflight request allow, and does an unknown path answer it? |
| 9.7 | What is the context of `/me`? How do `request-id` and `client-request-id` relate? |
| 10.4 | Which passwords are weak? For which objects is `mailNickname` unique? What does a domain of another tenant give in `userPrincipalName`? |
| 10.5, 10.6 | What are the page sizes of owners and memberships? Do `memberOf` and `getMemberObjects` contain directory roles? |
| 10.7 | Which identifiers stay reserved while an object is deleted? What does a restore bring back, and what does one give that conflicts? |
| 11 | What are the bodies of an item with 424, and of a batch with an unknown dependency? |
| 12.2 | What does an expired delta token give, and after how many days? When does `members@delta` appear? What is reported for a restored group? |
| 12.3 | How long does replication take? Does a link to a new object give 400 or 404? |

## 18. Security Considerations

Section 17 of `docs/design/architecture.md` holds the threat model: everyone who can reach the emulator is trusted. Graph adds these points.

**The signing keys are public. Anyone who reaches the emulator can forge a token with every permission, so its Graph protects nothing. No real data belongs in it.**

| Threat | Treatment | Residual risk |
| --- | --- | --- |
| In mode B, a missing or wrong alias sends requests to the real `graph.microsoft.com`. Unlike a sign-in, such a request can carry a write. | The real service refuses a token of the emulator, because its keys do not sign for a real tenant. The test network has no outside access, and the contract tests of mode B first check that both names lead to the emulator. | A client that holds a real token, from a cache or another configuration, can change a real tenant. The emulator never sees that request. |
| A client with a real token reaches the emulator by mistake. | The token fails its signature check. SECRET-1 and SECRET-2 apply to the header, the raw query, and the error text. | The token was sent over the network, so its owner should revoke it. |
| A body holds a real password or an application secret. | A password is discarded, and no log holds a body. | An application secret that a test sets is kept in memory, as today. |
| Copied data of real people is used as test data. | `docs/design/sample-data.md` covers invented data. | The emulator cannot recognize real data. |
| A filter, a batch, or a large list uses much time or memory. | The limits of Section 13.3, also on the answers that wait to be sent, a filter language without regular expressions, and the threads and the copies of Section 5.2. | Slow queries hold up other requests to Graph, of every tenant. |
| A crafted page or delta token reaches the parser. | The authentication code is checked before the content is read. | None known |
| A changed upstream file gives wrong permissions. | Pinned commits, checksums, and a committed table that a person reviews. | An error in Microsoft's file is copied. |

A change notification will send requests to an address that a client chooses. Item 6 therefore needs its own threat analysis, because today only the control API sets such a target.

The XML and JSON of Microsoft are read by the recipe and never by the emulator. `fakedoor-graph` has no build script and adds no network access.

## 19. Operational Considerations

`fakedoor-graph` has no Cargo feature, so Graph is always present. It supports the platforms of the other crates. It has no state outside the process, and a restart loses every change.

| Failure | Behaviour | Recovery |
| --- | --- | --- |
| A supplied certificate lacks the host of the Graph address | The start fails and names the host | Supply a certificate for both names |
| The Graph library of a client reaches the real service in mode A | The emulator logs nothing, and the real service answers 401 | Set the base address of the library to `{base}/v1.0` |
| A library sends no token in mode A | 401 with `Access token is empty.` | Allow the host of the emulator in the setting of the library |
| Links lead to the login host in mode B | A client that checks the host of a link refuses it | Set `--graph-base-url` |
| 403 for an operation that works in production | The request log names the operation | Grant a listed permission, or report the missing one |
| `NotEmulated` | The message names the feature | Remove the feature from the test, or ask for it |
| A test loses its delta token | 410 | Start a new round, as the application has to do in production |

## 20. References

All sources were read on 2026-12-29, and many of them again on 2026-12-30. A date after an address is that of the page or post, and an address without one has no recorded date.

- [META] Microsoft, `msgraph-metadata`, <https://github.com/microsoftgraph/msgraph-metadata>. Raw CSDL, annotated CSDL, its transform `transforms/csdl/preprocess_csdl.xsl`, and `LICENSE`.
- [DEVX] Microsoft, `microsoft-graph-devx-content`, <https://github.com/microsoftgraph/microsoft-graph-devx-content>. Permission files and `LICENSE`.
- [DOCS] Microsoft, `microsoft-graph-docs-contrib`, <https://github.com/microsoftgraph/microsoft-graph-docs-contrib>. `LICENSE`, and `LICENSE.md` (2020-06-25).
- Below `https://learn.microsoft.com/en-us/graph/`: ADVQ `aad-advanced-queries` (2026-03-07), AUTHERR `resolve-auth-errors` (2025-08-06), BATCH `json-batching` (2025-02-26), DELTA `delta-query-overview` (2026-05-14), DELTAG `delta-query-groups` (2026-05-14), DELTAU `delta-query-users` (2026-05-14), ERRORS `errors` (2025-08-06), FILTERQ `filter-query-parameter` (2026-03-07), KNOWN `known-issues` (2026-04-11), OVERVIEW `overview` (2026-04-16), PAGING `paging` (2025-08-06), PERMO `permissions-overview` (2026-09-04), PERMREF `permissions-reference`, QPARAM `query-parameters` (2026-03-07), SEARCH `search-query-parameter` (2026-03-07), THROTTLE `throttling` (2025-08-06).
- Below `https://learn.microsoft.com/en-us/graph/api/`, each with `?view=graph-rest-1.0`, users and groups: FINDTIMES `user-findmeetingtimes` (2026-06-19), GMEM `group-list-members` (2026-03-07), GMEMADD `group-post-members` (2026-06-19), GMEMDEL `group-delete-members` (2025-07-23), GOWNDEL `group-delete-owners` (2025-07-23), GPOST `group-post-groups` (2026-06-26), GUPDATE `group-update` (2026-08-01), GUPSERT `group-upsert` (2026-06-26), UDEL `user-delete`, UGET `user-get` (2025-07-23), ULIST `user-list` (2026-05-14), UPOST `user-post-users` (2026-07-04), UTMO `user-list-transitivememberof` (2025-07-23).
- In the same place, other objects: ADDPW `application-addpassword` (2025-09-04), APPGET `application-get` (2026-04-17), BYIDS `directoryobject-getbyids` (2026-04-07), CHMSG `channel-post-messages` (2026-05-16), CMG `directoryobject-checkmembergroups` (2026-06-12), CMO `directoryobject-checkmemberobjects` (2025-07-23), DOGET `directoryobject-get` (2026-04-07), GMG `directoryobject-getmembergroups` (2026-04-07), SPLIST `serviceprincipal-list` (2026-03-14), SPOWN `serviceprincipal-list-owners` (2025-09-04).
- Source of the reference pages, below `https://raw.githubusercontent.com/microsoftgraph/microsoft-graph-docs-contrib/main/api-reference/v1.0/`: RADDKEY `api/application-addkey.md`, RAPPPOST `api/application-post-applications.md`, RASSIGN `api/serviceprincipal-post-approleassignedto.md` and `api/serviceprincipal-post-approleassignments.md`, RASSIGNL `api/serviceprincipal-list-approleassignedto.md`, RASSIGNR `resources/approleassignment.md`, RBACAPP `includes/rbac-for-apis/rbac-application-apis-write.md`, RBACDEL `includes/rbac-for-apis/rbac-directory-deleted-items-apis.md`, RDEL `api/directory-deleteditems-list.md`, RGDELTA `api/group-delta.md`, RGOWNPOST `api/group-post-owners.md`, RGRANT `api/oauth2permissiongrant-post.md`, RGRANTR `resources/oauth2permissiongrant.md`, RGROUP `resources/group.md` (2026-05-26), RGROUPL `api/group-list.md`, RKEYCRED `resources/keycredential.md`, RMANAGER `api/user-post-manager.md` and `api/user-delete-manager.md`, RORG `api/organization-list.md` and `api/organization-get.md`, RPURGE `api/directory-deleteditems-delete.md`, RPWCRED `resources/passwordcredential.md`, RRESTORE `api/directory-deleteditems-restore.md`, RREVOKE `api/user-revokesigninsessions.md`, RSPGET `api/serviceprincipal-get.md`, RSPPOST `api/serviceprincipal-post-serviceprincipals.md`, RUDELTA `api/user-delta.md`, RUPDATE `api/user-update.md`, `api/group-update.md`, `api/application-update.md`, `api/serviceprincipal-update.md`, and `api/oauth2permissiongrant-update.md`, RUSER `resources/user.md`.
- Source of the Entra pages, below `https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/`: APPOBJ `identity-platform/app-objects-and-service-principals.md`, DISABLE `identity/enterprise-apps/disable-user-sign-in-portal.md`, ERRCODES `identity-platform/reference-error-codes.md`, RESTAPP `identity/enterprise-apps/restore-application.md`, RESTGRP `identity/users/groups-restore-deleted.md`, RESTREG `identity-platform/howto-restore-app.md`, ROLES `identity/role-based-access-control/permissions-reference.md` with one included file for each role.
- Elsewhere below `https://learn.microsoft.com/en-us/`: ARM `azure/azure-resource-manager/management/overview` (2026-11-20), ATREF `entra/identity-platform/access-token-claims-reference` (2026-12-18), CONNECTORS `microsoftteams/platform/webhooks-and-connectors/how-to/connectors-using` (2026-12-14), CORSOD `onedrive/developer/rest-api/concepts/working-with-cors?view=odsp-graph-online` (2026-05-14), DEACTIVATE `entra/identity/enterprise-apps/deactivate-app-registration` (2026-10-15), DENIED `troubleshoot/entra/entra-id/app-integration/troubleshoot-authorization-requestdenied-graph-api` (2026-01-15), PRIVROLE `entra/identity/role-based-access-control/privileged-roles-permissions` (2026-09-03), TASKROLE `entra/identity/role-based-access-control/delegate-by-task` (2026-09-03), TERMS `legal/microsoft-apis/terms-of-use` (October 2025), USERPERM `entra/fundamentals/users-default-permissions` (2026-12-18), ZTGROUPS `security/zero-trust/develop/configure-tokens-group-claims-app-roles` (2026-02-19).
- Blogs of Microsoft: BLOGC <https://devblogs.microsoft.com/identity/designing-for-eventual-consistency-for-microsoft-entra/> (2026-03-24), BLOGD <https://devblogs.microsoft.com/microsoft365dev/duration-of-change-tracking-tokens-for-identity-and-education-resources/> (2020-07-03), BLOGQ <https://devblogs.microsoft.com/microsoft365dev/build-advanced-queries-with-count-filter-search-and-orderby/> (2020-05-19).
- GNU: The list of licences <https://www.gnu.org/licenses/license-list.en.html>, and the questions about the GPL <https://www.gnu.org/licenses/gpl-faq.html>, both undated.
- Recordings of the Azure CLI, below `https://raw.githubusercontent.com/Azure/azure-cli/dev/src/azure-cli/azure/cli/command_modules/role/tests/latest/recordings/`: AZ404 `test_app_resolution.yaml` (2022-05-07), AZAPP `test_app_create_idempotent.yaml` (2024-11-04), AZCRED `test_app_credential.yaml`, AZGROUP `test_group_scenario.yaml` (2022-05-07), AZSP `test_service_principal_scenario.yaml` (2022-06-09).
- Below `https://github.com/`: G1 `microsoftgraph/msgraph-sdk-powershell/issues/3212` (2025-03-06), G2 `microsoftgraph/msgraph-sdk-javascript/issues/1523` (2023-11-07), G3 `microsoftgraph/msgraph-sdk-powershell/issues/3230` (2025-03-21), G4 `microsoftgraph/msgraph-sdk-dotnet/issues/1992` (2023-06-28), G5 `hashicorp/terraform-provider-azuread/issues/736` (2022-02-14), G6 `hashicorp/terraform-provider-azuread/issues/763` (2022-03), G7 `hashicorp/terraform-provider-azuread/issues/681` (2021-11-26), G8 `Azure/reliable-web-app-pattern-java/issues/174`, G9 `pnp/pnpframework/pull/139` (2021-01-27), G10 `goauthentik/authentik/issues/26817` (2026-10-10), G11 `pulumi/pulumi-azuread/issues/2014`, G12 `Mjolner-ServiceNow/Rights-Management-App-Runbooks/pull/150` (2026-10-13), G13 `microsoftgraph/msgraph-metadata/issues/653`, G14 `hashicorp/terraform-provider-azuread/issues/453` (2021-06-07).
- In the same place: G15 `microsoftgraph/msgraph-sdk-dotnet/issues/2483` (2024-05-13), G16 `brekkylab/backlot/issues/1927` (2026-12-15), G17 `brekkylab/backlot/pull/2020` (2026-12), G18 `microsoftgraph/msgraph-sdk-serviceissues/issues/41` (2020-05-06), G19 `microsoftgraph/msgraph-sdk-python/issues/176` (2023-04-24), G20 `brekkylab/backlot/issues/1931` (2026-12), G21 `microsoftgraph/msgraph-sdk-java/issues/1207` (2022-09-30), G22 `dotnet/dev-proxy/issues/696` (2024-05-09), G23 `microsoftgraph/msgraph-sdk-java/issues/559` (2020-11-13), G24 `microsoftgraph/msgraph-sdk-java/issues/2109` (2024-08-08), G25 `microsoftgraph/microsoftgraph-postman-collections/issues/9` (2019-04-25), G26 `pnp/Microsoft365-Analytics-Insights/issues/664` (2026), G27 `microsoftgraph/msgraph-sdk-powershell/issues/2550` (2024), G28 `microsoftgraph/microsoft-graph-explorer/issues/360` (2019-09-25), G29 `microsoftgraph/msgraph-sdk-javascript/issues/119` (2018-09-26), G30 `microsoftgraph/msgraph-sdk-design/issues/76` (2022-06-30).
- Microsoft's Graph libraries, on their default branches below `https://github.com/`: SDKGO `microsoftgraph/msgraph-sdk-go`, `users/delta_request_builder.go`. SDKPY `microsoftgraph/msgraph-sdk-python`, `msgraph/generated/groups/item/members/graph_user/graph_user_request_builder.py` and `msgraph/generated/users/delta/delta_request_builder.py`.
- Clients, in the same place: ARGO `argoproj/argo-cd`, `docs/operator-manual/user-management/microsoft.md`. DEX `dexidp/dex`, `connector/microsoft/microsoft.go`. GRAFANA `grafana/grafana`, `pkg/login/social/connectors/azuread_oauth.go`. GUARD `kubeguard/guard`, `auth/providers/azure/graph/graph.go`. OA2P `oauth2-proxy/oauth2-proxy`, `providers/ms_entra_id.go`. VAULT `hashicorp/vault-plugin-auth-jwt`, `provider_azure.go`.
- Below `https://learn.microsoft.com/en-us/answers/`: Q1 `questions/1093193` (2022-11-17), Q2 `questions/5883620` (2026-05-07), Q3 `questions/5604360` (2025-10-31), Q4 `questions/1184441` (2023-02-26), Q5 `questions/280408` (2021-02-19), Q6 `questions/1320205` (2023-06-27) and `a/537575` (2021-09-01), Q7 `questions/574615` (2021-10-01), Q8 `questions/476275` (2021-07-14), Q9 `questions/1923640` (2024-08-23), Q10 `questions/1129204` (2022-12-15), Q11 `questions/5821449` (2026-03-14), Q12 `questions/1382499` (2023-09-27), Q13 `questions/5841715` (2026-03-28), Q14 `questions/762939` (2022-03-08), Q15 `questions/611291` (2021-11-01), Q16 `questions/988969` (2022-08-31), Q17 `a/1845905` (2024-10).
- Other forums: F1 <https://techcommunity.microsoft.com/discussions/officegraph/unable-to-create-azure-ad-user-using-graph-api/3091736> (about 2022), F2 <https://forum.bubble.io/t/microsoft-graph-api-calendar/233919> (2022-11-23).
