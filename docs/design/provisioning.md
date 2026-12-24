# Outbound SCIM Provisioning

| Field | Value |
| --- | --- |
| Status | Approved |
| Date | 2026-12-24 |
| Applies to | `fakedoor-core` and `fakedoor-server` |

## Abstract

The emulator acts as the outbound provisioning client of Entra ID and sends users and groups to an application over System for Cross-domain Identity Management (SCIM) 2.0. A test changes the emulated directory, asks for a run through the control API, and receives the finished result in the response.

## 1. Introduction

The SCIM requests of Entra ID depart from the standard [RFC7644] in ways that a standard SCIM client does not show to a test. Section 3 of `docs/design/architecture.md` lists the owner decisions, and everything else here is a proposal.

`docs/design/architecture.md` also covers tenants, the clock, the control API in general, and fault injection. Inbound provisioning, SCIM roles, gallery connectors, and the Microsoft Graph synchronization API are out of scope.

## 2. Terminology

`docs/design/architecture.md` defines the term control API. This document adds:

- job: The provisioning configuration and state of one application in one tenant.
- target: The SCIM service under test. A target id is the `id` that it gave to a resource.
- link: The stored pair of a directory object and its target id.
- dialect: The form of the PATCH bodies, either default or flagged. `aadOptscim062020` selects the flagged one.
- run: One test connection, initial cycle, incremental cycle, or on-demand provisioning.
- probe: A lookup of a random GUID, which tests the credentials.

## 3. Evidence

D means documented, O observed, and A assumed. Each mark names its source by the keys of Section 18, and `O R1:12` is line 12 of recording R1.

### 3.1. What the Recordings Prove

R1, R2, and R3 hold traffic from one Entra ID Free tenant on 2026-11-20. Their author states that R1 and R2 used on-demand provisioning, that R3 holds scheduled cycles, and that the tenant could assign users only [AUTHOR].

| Subject | Proven | Not proven |
| --- | --- | --- |
| Lookup | `userName eq "..."` before a create and before a `userName` change (R1:4, R1:11, R3:13) | The encoding on the wire, because the recorder rebuilt queries |
| Probe | A lookup of a name that no later line uses, at the start of runs (R1:6, R3:1, R3:11, R3:15) | That the name is a GUID, because values are replaced |
| Bodies | Operation case, order, paths, and value types for users in both dialects | A flagged change of one attribute other than `active` |
| Life cycle | Disable, enable, soft delete, and permanent delete, each after a GET by target id | Restore after a soft delete |
| Responses | A 404 on a linked id, then a lookup and a POST (R3:2, R3:4, R3:5) | Handling of 400, 401, 409, 429, 5xx, and timeouts |
| Headers, groups | Nothing. Headers were dropped, and no path contains `/Groups` | All header and group behaviour |

### 3.2. Conflicts and Decisions

| Subject | Sources | Decision and reason |
| --- | --- | --- |
| Disable value | `false` in [S1], `"False"` in [S2] and R1:16 | `"False"` in the default dialect, because the capture and the comparison page agree |
| Manager form | Array at `manager` in [S1], string at the enterprise path in R1:13 and R2:13 | The string, because both dialects were captured |
| Flag with on-demand runs | Does not work per [S2], works in R2 | It works, because a capture outranks documentation |
| Absent attribute, flagged | `add` in [S2], `replace` on filtered paths in R2:12 | `replace` for filtered paths and `add` for simple ones, because each source covers a different case |
| `externalId`, flagged | Not in the merged value in [S2], included in R2:12 | Included, because it was captured |
| Source of `externalId` for users | `mailNickname` in an example of [S1]. R1:12 and R2:12 change it, so it was not the immutable `objectId` | `mailNickname`, because the example names it and the recordings rule out `objectId` |
| `roles` on create | `[]` in [S1], absent in R1 to R3 | Never sent, because no capture has it |
| Member removal | With `$ref` in [S1], `value` only in [S2] | `value` only, because [S2] compares the dialects |
| Members per PATCH | One per [F2], several in the validator [S11] | One by default, because [F2] describes the client and [S11] tests the target |
| Response 429 | `Retry-After` honoured per [F4], ignored per [F3] | A failure with no retry in the run, because neither report is a capture |

## 4. Job Configuration

An application has at most one job. A setting that Entra ID has and that is not modelled returns HTTP 400 with an error that names it. Scoping filters and the accidental deletion threshold are two such settings.

| Field | Default | Meaning | Evidence |
| --- | --- | --- | --- |
| `tenantUrl` | Required | Such as `https://app.example/scim/v2?aadOptscim062020` | D S2 for the flag, A for its place in the query |
| `secretToken` | Required | Bearer token, never returned | D S1 |
| `scope` | `assigned` | `assigned` or `all` | D S3, S5 |
| `matching` | `userName` and `displayName` | One matching attribute for users and one for groups | O R1:4 for users, D S1 for groups |
| `provisionGroups` | `true` | `false` turns off all `/Groups` requests | D S1 |
| `mappings` | Section 5 | Ordered attribute mappings | D S1 |
| `skipOutOfScopeDeletions` | `false` | `true` sends nothing when an object leaves the scope | D S7 |
| `membersPerPatch` | 1 | Batch size of member changes, 1 to 100. The default rests on one forum answer | A, F2 |
| `requestTimeoutMs` | 30000 | 100 to 120000, in real time | A, no source |

- `AzureAdScimPatch2017` in the query selects the default dialect (D S2). Both flags together, or any other parameter, are an error with HTTP 400 that names the parameter.
- The flag is not sent to the target (A, because R2 and R3 show no flag but the recorder rebuilt queries).
- Entra ID requires HTTPS (D S1). The emulator also accepts `http`, a deviation for local targets. User information and fragments are errors.
- A change of `tenantUrl` needs a new `secretToken` in the same request, because Entra ID clears the token (A, AUTHOR).
- Entra ID can also send a token that it issues, or use client credentials (D S1). Neither is modelled, so a job without `secretToken` returns HTTP 400 with an error that names this missing support.
- Scope `assigned` covers direct app role assignments and immediate members of assigned groups. Nested groups give no scope (D S3).

## 5. Attribute Mappings

Position in this table is the order of PATCH operations. It agrees with R1 to R3, and positions that they do not fix are assumed. `{ent}` stands for `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User`.

| SCIM path for users | Source | Evidence |
| --- | --- | --- |
| `active` | True when the account is enabled and not soft-deleted | D S1, S3 |
| `displayName`, `title` | `displayName`, `jobTitle` | O R1:5 for the paths, A for the sources |
| `emails[type eq "work"].value` | `mail` | D S1 |
| `userName` | `userPrincipalName` | D S1 |
| `name.givenName`, `name.familyName` | `givenName`, `surname` | D S1 |
| `name.formatted` | `givenName`, a space, and `surname`. Absent when both are empty | O R1:8 for the absence, A for the expression |
| `addresses[type eq "work"]` with `streetAddress`, `locality`, `region`, `postalCode`, `country` | `streetAddress`, `city`, `state`, `postalCode`, `country` | O R1:12 for `locality`, A for the rest |
| `phoneNumbers[type eq "work"].value`, then `mobile` | First of `businessPhones`, `mobilePhone` | O R1:12 for the paths, A for the sources |
| `externalId` | `mailNickname` | O R1:12 for the path, D S1 for the source |
| `{ent}:employeeNumber`, `{ent}:department` | `employeeId`, `department` | O R1:5 for the paths, A for the sources |
| `{ent}:manager` | Target id of the manager | O R1:13 for the path, D S1 and A AUTHOR for the value |

Each job can replace its mappings. In a mapping, `objectId` is Microsoft's name [S1] for the property `id` of a user or group. The common customization maps it to `externalId` for users, which gives the target a key that survives a rename:

```json
{"path":"externalId","source":"objectId"}
```

Groups map `displayName`, `members`, and `externalId` from `objectId` (D S1). A source is one directory attribute, an ordered list of attributes, a constant, or the join of `name.formatted`. Any other expression returns HTTP 400, because the expression language is not modelled.

The first non-empty value of a list wins, which is the equivalent of the `Coalesce` expression of Entra ID (A). This mapping takes `userName` from `mail`, and from `userPrincipalName` for a user without `mail`:

```json
{"path":"userName","source":["mail","userPrincipalName"]}
```

## 6. Requests

| Purpose | Request, before encoding | Evidence |
| --- | --- | --- |
| Look up a user | `GET /Users?filter=userName eq "{value}"` | O R1:4 |
| Read, update, delete a user | `GET`, `PATCH`, `DELETE` on `/Users/{id}` | O R1:10, R1:12, R3:17 |
| Look up a group | `GET /Groups?excludedAttributes=members&filter=displayName eq "{value}"` | D S1 |
| Read a group | `GET /Groups/{id}?excludedAttributes=members` | D S1 |
| Update, delete a group | `PATCH`, `DELETE` on `/Groups/{id}` | D S1 |
| Create | `POST /Users`, `POST /Groups` | O R1:5, D S1 |

- The path is appended to that of `tenantUrl`, less one trailing slash. A target id is encoded as one path segment.
- Filter bytes outside the unreserved set are percent-encoded, so a space is `%20` and a plus sign is `%2B` (A). R1 shows `+` for a space after the recorder rebuilt the query, and `%20` decodes correctly under both rules.
- A quotation mark or backslash in a value is escaped as in JSON (A, RFC7644).
- `Authorization: Bearer {secretToken}` is on every request, and `Content-Type: application/scim+json` on POST and PATCH (D S1). `Accept: application/scim+json` is sent (A, RFC7644), and `User-Agent` is not (A, F5).

## 7. Request Bodies

### 7.1. Create

Top-level keys are `schemas`, `externalId`, `userName`, `active`, then the others alphabetically, with the enterprise object last (O R1:5, R3:5). This is the shape with invented values:

```json
{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
 "externalId":"ada","userName":"ada@contoso.example","active":true,
 "displayName":"Ada Example","meta":{"resourceType":"User"},
 "name":{"formatted":"Ada Example","familyName":"Example","givenName":"Ada"},"title":"Engineer",
 "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Research","employeeNumber":"1001"}}
```

- `active` is a JSON boolean in both dialects (O R1:5, R2:5). `manager` is never in the POST (O R3:5, R3:9).
- An attribute without a value is left out, and so is an empty enterprise object, but both schemas stay listed (O R1:8).
- A work address has the keys `primary` (false), `type`, `country`, `formatted`, `locality`, `postalCode`, `region`, and `streetAddress`, with `null` for each empty one. Phone entries have `primary`, `type`, and `value`, with mobile before work and `primary` true for work only (O R3:5 for the flagged dialect, A for the default).
- A work email has `type`, `value`, and `primary` true (A, S1).
- A group POST has `schemas`, `externalId`, `displayName`, and `meta` with `resourceType` `Group`, and no members. Its schemas are `urn:ietf:params:scim:schemas:core:2.0:Group` and `http://schemas.microsoft.com/2006/11/ResourceManagement/ADSCIM/2.0/Group` (D S1).

### 7.2. PATCH Operations

A body has `schemas` with `urn:ietf:params:scim:api:messages:2.0:PatchOp`, then `Operations`. The table shows the elements of `Operations`, and the evidence is for the default and then the flagged dialect.

| Case | Default dialect | Flagged dialect | Evidence |
| --- | --- | --- | --- |
| Disable | `{"op":"Replace","path":"active","value":"False"}` | `{"op":"replace","path":"active","value":false}` | O R1:16, O R2:16 |
| Enable | `{"op":"Replace","path":"active","value":"True"}` | `{"op":"replace","path":"active","value":true}` | O R1:19, O R2:19 |
| Change one simple attribute | `{"op":"Replace","path":"title","value":"Lead"}` | `{"op":"replace","path":"title","value":"Lead"}` | D S1, A from R2:16 |
| Change several | One `Replace` each | `{"op":"replace","value":{"title":"Lead","name.familyName":"Sample"}}` | O R1:12, O R2:12 |
| Add a simple attribute | `{"op":"Add","path":"title","value":"Lead"}` | `{"op":"add","path":"title","value":"Lead"}` | D S2, D S2 |
| Add a filtered attribute | `{"op":"Add","path":"phoneNumbers[type eq \"work\"].value","value":"+1 555 0100"}` | The same with `replace` | O R1:12, O R2:12 |
| Change a filtered attribute | The same with `Replace` | The same with `replace` | D S1, D S2 |
| Set the manager | `{"op":"Add","path":"{ent}:manager","value":"{id}"}` | The same with `add` | O R1:13, O R2:13 |
| Clear the manager | `{"op":"Replace","path":"{ent}:manager","value":""}` | The same with `replace` | A from R3:8, O R3:8 |
| Soft delete | `Replace` of `active`, then of `userName` | `{"op":"replace","value":{"active":false,"userName":"{new}"}}` | A from R3:14, O R3:14 |
| Rename a group | `{"op":"Replace","path":"displayName","value":"Team"}` | The same with `replace` | D S1, A from S2 |
| Add a member | `{"op":"Add","path":"members","value":[{"$ref":null,"value":"{id}"}]}` | The same with `add` | D S1, A from S1 |
| Remove a member | `{"op":"Remove","path":"members","value":[{"value":"{id}"}]}` | `{"op":"remove","path":"members[value eq \"{id}\"]"}` | D S2, D S2 |

1. Compare each mapped value with the resource that the target returned. With no difference, send no PATCH (O R3:3, a read with no attribute update after it).
2. In the default dialect, emit one operation per difference in mapping order. It is `Add` when the target has no value, and `Replace` otherwise (O R1:12).
3. In the flagged dialect, emit filtered paths, then `add` for each simple attribute that the target lacks, then the changed simple attributes. One change has a `path`, and several are merged without one (O R2:12, R3:14, A for the place of `add`).
4. In a merged value, sub-attributes are dotted keys, and enterprise attributes are keys such as `{ent}:employeeNumber` (O R2:12, D S2).
5. Send the manager in its own PATCH after the other attributes (O R1:12, R1:13).
6. When a source other than the manager becomes empty, send nothing and list the path in `notCleared` (A, AUTHOR).
7. With `membersPerPatch` above 1, extend the `value` array, or emit one flagged `remove` per member (A).

## 8. Runs

The emulator never starts a run by itself. Entra ID runs a cycle about every 40 minutes (D S1).

A test connection sends a user probe and, when groups are provisioned, a group probe (D S1). The group probe filters on the attribute by which the job matches groups (A). The test passes when each response is 200 with a `totalResults` of 0.

The first cycle of a job is initial, and so is the first after a restart or a change of mappings or scope. A restart keeps the links unless the test asks for a full reset (D S3). The steps are:

1. Send one user probe (O R3:1).
2. Process each user in scope, then each linked user that left the scope or was deleted (Section 9).
3. Process each group without its members (Section 10).
4. Process references, managers before members (D S3 for references last, A for the order).
5. Store the watermark (D S3).

An incremental cycle has the same steps for objects that changed after the watermark or failed in their last attempt (D S3). The watermark is a sequence number of the directory, and it advances even when objects failed (A).

Objects are processed one at a time in order of creation, so that results repeat. This is a deviation, because Entra ID read two users before it wrote either (O R3:2 to R3:5).

On-demand provisioning takes one user, or one group with up to five members (D S5). It sends the probe, processes that object with its references, and leaves the watermark alone (A). It accepts a disabled or unassigned user (D S5, A AUTHOR) and returns `not_supported_on_demand` for a deleted or restored one (D S5).

## 9. Users

1. With a link, read the user by target id. On 404, remove the link and continue as if there had been none (O R3:2 to R3:5).
2. Without a link, look up the matching attribute. With no result, create the user. With one, compare against it without a second read (D S3, A for the missing read).
3. Store the `id` as the link (D S3). Several results fail the user with `ambiguous_match` (A).
4. Before a PATCH that changes `userName`, look up the new value (O R1:11, R2:11, R3:13). A result with another `id` fails the user with `ambiguous_match` (A).

| Change in the directory | Requests after the probe | Link | Evidence |
| --- | --- | --- | --- |
| Account disabled or enabled | Read, PATCH `active` | Kept | O R1:15 to R1:19 for the requests, A AUTHOR for the cause |
| Unassigned or out of scope | Read, PATCH `active` false | Kept, marked unmanaged | D S3, A for the mark |
| Assigned again | Read, PATCH `active` true with any differences | Managed again | A from R1:18 and R1:19 |
| Soft delete | Read, lookup of the new `userName`, PATCH of both | Kept | O R3:12 to R3:14 |
| Restore | Read, lookup, PATCH with `active` true and the old `userName` | Kept | D S3 for the enable, A for the rest |
| Permanent delete | Read, DELETE | Removed | O R3:16, R3:17 |
| Deletion of an unmanaged user | None | Removed on permanent delete | D S3, A for the link |
| Disabled before the first run | Lookup, POST with `active` false | Stored | A, no source |

A soft delete changes `userPrincipalName` to the `objectId` without hyphens followed by the old value. R3:14 proves that the name changes, but the form is A. The 30 days until permanent deletion (D S3) pass only when a test moves the emulated clock or deletes the user permanently.

A manager without a link is reported as `deferred`, and the next cycle tries again (A). A cycle reads the user again before the manager PATCH (O R3:6, R3:7), and an on-demand run does not (O R1:12, R1:13). In R3:8 to R3:10 Entra ID cleared a manager and set the same value again for an unknown reason, so the emulator sends only the operation that the change needs.

## 10. Groups

No capture exists. The request shapes are documented, and most of the sequence is assumed.

| Change in the directory | Requests | Evidence |
| --- | --- | --- |
| New in scope | Lookup, POST if absent, then one PATCH per batch of members | D S1, S3 |
| Renamed | Read, PATCH `displayName`, with no lookup of the new name | D S1 for the PATCH, A for the rest |
| Member added or removed | PATCH with the target id of the member | D S1, S2 |
| Deleted | DELETE, with members left in place | D S1 for the request, A for the trigger |
| Unassigned or out of scope | DELETE | A. [S3] names a disable request, but a group has no `active` |

Membership changes are computed against the set last sent, because documented reads exclude members (A). Only linked users are sent, and nested groups are reported as `skipped`. A permanently deleted user leaves the set without a PATCH (A).

## 11. Responses

| Response | Handling | Evidence |
| --- | --- | --- |
| Lookup 200 with a `ListResponse`, or read 200 with a resource | Section 9 | O R1:4, R1:10 |
| Lookup or read 2xx with any other body | The object fails with `invalid_response` | A, S1 requires 200 |
| POST 2xx | The `id` becomes the link. Without one, the object fails with `missing_id` | O R1:5, A for `missing_id` |
| PATCH 2xx | Success, and the body is not read | O R1:12, D S1 for 204 |
| DELETE 2xx or 404 | Success | O R3:17, A for 404 |
| 401 or 403 | The run stops with `unauthorized` | A, S4 names invalid credentials |
| 409 | The object fails with `conflict`, with no new lookup | A |
| Other 4xx, 429, 5xx | The object fails with `http_error`, and the report carries `Retry-After` | A |
| 3xx | The object fails with `redirect_refused`, and no redirect is followed | A, so that the token stays with its host |
| Transport failure: a timeout, a TLS or connection error, or a body over the limit in Section 13 of `docs/design/architecture.md` | `timeout`, `tls_error`, `connection_error`, or `response_too_large`. The run stops in the probe. Later, only the object fails | A |

The first matching row applies, after the read 404 of Section 9. A body over the limit matches only the last row, whatever its status. A failed object skips its later steps, the others go on, and the next cycle tries it again (D S3 for the later retry). Section 5 of `docs/design/roadmap.md` places the simulation of Entra ID's retry intervals and quarantine in phase two.

Each exchange in the report has a `reaction`, so that a test author sees what the emulator did and why. It holds `action`, which is `continued`, `relinked`, `object_failed`, or `run_stopped`, the `code` of the table or `null`, a `reason` in one sentence, and the `evidence`, which is `documented`, `observed`, or `assumed`. A 404 on a read is `relinked`, and a 404 on a DELETE is `continued` with a reason.

## 12. Core and Server

The core plans each request and interprets each response, and the server only does the HTTP. The names are proposals.

1. The server locks the tenant. The core creates a `ProvisioningRun` from a snapshot of the directory and the job, with a probe GUID from the random generator of the tenant. The server then releases the lock.
2. `next()` returns `Step::Send(PlannedRequest)` with method, URL, headers, and body, or `Step::Done(RunReport)`. The `Debug` output of a `PlannedRequest` redacts the token.
3. The server sends the request and calls `consume(outcome)`. The outcome is a status, `Retry-After`, and body, or a kind of transport failure. A call with no request outstanding returns an error.
4. The server locks the tenant briefly to store changed links, then returns to step 2. At `Done` it stores the report and watermark and answers the control request.

One request is outstanding at a time, and no lock is held while the server waits. A second run on the job returns 409 `run_in_progress`, and directory changes during a run wait for the next cycle. If the control client disconnects, the run is dropped, stored links stay, and the watermark does not move.

## 13. Control API

`{job}` stands for `/_fakedoor/v1/tenants/{tid}/applications/{appId}/provisioning`. Section 8 of `docs/design/architecture.md` gives the conventions and the resources through which a test changes users, groups, members, and assignments.

| Request | Purpose |
| --- | --- |
| `PUT`, `GET`, `DELETE` on `{job}` | Write, read, or remove the job. A read shows `secretTokenSet` in place of the token |
| `POST {job}/test-connection`, `POST {job}/cycle` | Test the connection, or run the next cycle |
| `POST {job}/on-demand` | Body `{"userId":"..."}` or `{"groupId":"...","memberIds":["..."]}` |
| `POST {job}/restart` | Clear the watermark, and with `{"resetLinks":true}` the links |
| `GET {job}/runs/{runId}` | One of the stored reports |

A run request answers after the run has finished, so a test needs no polling and no sleep. The status is 200 even when objects failed. This is a planned response:

```json
{"runId":"7","kind":"incremental","dialect":"default","result":"completed_with_failures","stopReason":null,
 "counts":{"created":0,"updated":0,"disabled":0,"deleted":0,"unchanged":0,"skipped":0,"failed":1},
 "objects":[{"type":"user","objectId":"11111111-2222-3333-4444-555555555555","targetId":null,"action":"failed",
   "notCleared":[],"references":[],"error":{"code":"conflict","status":409,"retryAfter":null},"exchanges":[1,2]}],
 "exchanges":[{"index":2,"purpose":"create","method":"POST","path":"/Users","requestBody":{"userName":"..."},"status":409,
   "reaction":{"action":"object_failed","code":"conflict","evidence":"assumed",
     "reason":"the target answered 409, so the user failed and was not looked up again"}}],
 "exchangesTruncated":false}
```

`result` is `completed`, `completed_with_failures`, or `stopped`. `exchanges` lists the requests in order with their exact bodies, and the example shows only the last, with its body shortened. Section 11 defines `reaction`. Section 13 of `docs/design/architecture.md` limits the number of reports and exchanges. The list leaves out the `Authorization` header and all response bodies, because a target can return secrets.

## 14. Test Plan

The recordings go to `contract/recordings/scim/` with their MIT licence and origin. A replay target returns the recorded responses. The test seeds the placeholder values, keeps the default mappings, and compares method, path, decoded filter, and body, including the order of operations and keys.

| Lines | Change before the run, inferred from the requests | Kind |
| --- | --- | --- |
| R1 and R2, 1 to 5 and 6 to 8 | A user is assigned | On demand |
| R1 and R2, 9 to 13 | Rename, new title, city, phones, and manager | On demand |
| R1 and R2, 14 to 16, 17 to 19, and 20 to 22 | First user disabled, then enabled, and second user unassigned | On demand |
| R3, 1 to 10 | Two linked users, one missing at the target, and managers | Initial |
| R3, 11 to 14 and 15 to 17 | Soft delete, then permanent delete | Incremental |

The replay allows only these differences. A probe matches any lookup whose placeholder no other line uses, and the three at the start of R1 and R2 count as one. R3 is compared per user and not across users, and R3:8 and R3:10 are checked in separate runs.

Other tests cover each row of Sections 7.2, 9, 10, and 11 in both dialects, and group tests carry `documented` or `assumed` in their names. They also cover filter escaping as a property test, corrupt and oversized responses, timeouts, a dropped control request, a busy job, and the absence of the token from reports, logs, errors, and `Debug` output.

## 15. Open Questions

| Question | What decides it |
| --- | --- |
| What do real group requests look like, and is membership checked with `id eq ... and members eq ...` [G2]? | A capture from a tenant that can assign groups |
| What are the real headers and filter encoding, and is the flag sent to the target? | A capture of raw requests |
| How does Entra ID react to 409, 429, 5xx, and timeouts within a run? | A capture against a target that returns them |
| Why was a manager cleared and set again in R3:8 to R3:10? | A capture with a log of the directory changes |
| Do new applications already use the flagged dialect, as [S2] announced? | A capture from a new application without the flag |

## 16. Security Considerations

Section 17 of `docs/design/architecture.md` covers a job that points at an internal address. A further residual risk is a job that points at a production service, which would receive the test users.

`secretToken` can be a real secret. It stays in memory, is never returned, and falls under SECRET-1 and SECRET-2 of the coding standard, but over `http` it travels in clear text. Responses are untrusted, so their size is limited. TLS certificates are always verified, against the public roots bundled in the binary and the CAs in the file that the process setting `--outbound-ca-file` names.

## 17. Operational Considerations

Provisioning adds no Cargo feature, build script, or platform limit. A restart of the emulator loses links and reports, so the next run is an initial cycle that finds existing users by lookup. An unresponsive target delays each request by at most `requestTimeoutMs`.

## 18. References

All pages were read on 2026-12-24. `{docs}` stands for `https://learn.microsoft.com/en-us/entra/identity/app-provisioning`, and `{qa}` for `https://learn.microsoft.com/en-us/answers/questions`.

- [AUTHOR] Shanley, L., pull request 25 of `oidc-start` and README of `packages/scim-core`, 2026-11-20, <https://github.com/lpshanley/oidc-start/pull/25>.
- [R1] `entra-default-2026-11.jsonl`, [R2] `entra-aadoptscim062020-2026-11.jsonl`, [R3] `entra-aadoptscim062020-cycle-2026-11.jsonl`, 2026-11-20, MIT licence, in <https://github.com/lpshanley/oidc-start/tree/25139df024a5b23aba2f693dffd65ce75a3b86ad/packages/scim-core/recordings>.
- [S1] Develop a SCIM endpoint, 2026-09-16, `{docs}/use-scim-to-provision-users-and-groups`.
- [S2] SCIM 2.0 compliance, 2026-02-05, `{docs}/application-provisioning-config-problem-scim-compatibility`.
- [S3] How provisioning works, 2026-11-17, `{docs}/how-provisioning-works`.
- [S4] Quarantine status, 2026-02-05, `{docs}/application-provisioning-quarantine-status`.
- [S5] Provision on demand, 2026-10-14, `{docs}/provision-on-demand`.
- [S7] Skip out-of-scope deletions, 2026-04-14, `{docs}/skip-out-of-scope-deletions`.
- [S11] Microsoft, SCIM validation test overview, undated, <https://raw.githubusercontent.com/AzureAD/SCIMReferenceCode/master/Microsoft.SCIM.LogicAppValidationTemplate/StandardLogicApp/SCIM-Validation-Test-Overview.md>.
- Forum posts: [F2] 2023-02, `{qa}/1164652/scim-patch-group-membership-throttling`. [F3] 2020-01, `{qa}/5165/rate-limiting-with-scim-and-azure-active-directory`. [F4] 2025-06, `{qa}/2284725/understanding-scim-client-request-behavior-and-exp`. [F5] 2023-12-05, `{qa}/1457470/entra-id-provisioning-not-sending-user-agent-heade`.
- [G2] Third-party pull request, 2026-12-22, <https://github.com/0sec-labs/0security/pull/1625>.
- [RFC7644] Hunt, P., Ed., "System for Cross-domain Identity Management: Protocol", RFC 7644, September 2015, <https://www.rfc-editor.org/info/rfc7644>.
