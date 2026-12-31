# Outbound SCIM Provisioning

| Field | Value |
| --- | --- |
| Status | Approved |
| Date | 2026-12-30 |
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

An application has at most one job, and `PUT` answers 200 whether it creates or replaces it. A setting that Entra ID has and that is not modelled returns HTTP 400 with an error that names it. Scoping filters and the accidental deletion threshold are two such settings.

| Field | Default | Meaning | Evidence |
| --- | --- | --- | --- |
| `tenantUrl` | Required | Such as `https://app.example/scim/v2?aadOptscim062020` | D S2 for the flag, A for its place in the query |
| `secretToken` | Required | Bearer token in visible ASCII without a space, never returned. It needs a character other than `"` and `\`, which the JSON form of every target id can show | D S1, A for the characters |
| `scope` | `assigned` | `assigned` or `all` | D S3, S5 |
| `matching` | `{"users":"userName","groups":"displayName"}` | The mapped path to match users by, and the one for groups | O R1:4 for users, D S1 for groups |
| `provisionGroups` | `true` | `false` turns off all `/Groups` requests | D S1 |
| `mappings` | Section 5 | Ordered attribute mappings, as the lists `users` and `groups` | D S1 |
| `skipOutOfScopeDeletions` | `false` | `true` sends nothing when an object leaves the scope | D S7 |
| `membersPerPatch` | 1 | Batch size of member changes, 1 to 100. The default rests on one forum answer | A, F2 |
| `requestTimeoutMs` | 30000 | 100 to 120000, in real time | A, no source |

- `AzureAdScimPatch2017` in the query selects the default dialect (D S2). Both flags together, or any other parameter, are an error with HTTP 400. The error names a parameter only when it has a name and a value, because a bare text could be a secret.
- The flag is not sent to the target (A, because R2 and R3 show no flag but the recorder rebuilt queries).
- Entra ID requires HTTPS (D S1). The emulator also accepts `http`, a deviation for local targets. User information and fragments are errors.
- A change of `tenantUrl` needs a new `secretToken` in the same request, because Entra ID clears the token (A, AUTHOR). Any other `PUT` without `secretToken` keeps the token.
- A change of the address in `tenantUrl` also clears the links and the watermark, because target ids belong to one target (A, no source says what Entra ID does). A change of the query alone keeps both. So does another spelling of the same address, such as one with the default port or with capital letters in the host.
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

| Source | JSON |
| --- | --- |
| One attribute | `"mail"` |
| Ordered list | `["mail","userPrincipalName"]` |
| Constant | `{"constant":"Employee"}` |
| Join, only of these two in this order | `{"join":["givenName","surname"]}` |

- `accountEnabled` is the source of `active` only, `manager` of `{ent}:manager` only, and `members` of `members` only. The mapping of `active` is required, because a run disables users with it.
- The paths `id`, `schemas`, and `meta`, the sub-attributes `type` and `primary`, and any extension other than `{ent}` are errors with HTTP 400. Two mappings that write the same attribute return HTTP 409.
- An entry of a list with a `type` is an error with HTTP 400 unless the table above has it, because no source shows the form of other entries in a POST. Groups have no such entries and no enterprise extension.
- Names of attributes and schemas, and the values of `type`, are compared without regard to case, in mappings and in what a target returns (A, because [RFC7643] says so for the names).
- The join leaves out an empty part and its space (A).
- Section 13 of `docs/design/architecture.md` limits the number of mappings and the length of a constant.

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
2. In the default dialect, emit one operation per difference in mapping order. It is `Add` when the target has no value, and `Replace` otherwise (O R1:12). An empty text and `null` at the target count as no value (A).
3. In the flagged dialect, emit filtered paths, then `add` for each simple attribute that the target lacks, then the changed simple attributes. One change has a `path`, and several are merged without one (O R2:12, R3:14, A for the place of `add`).
4. In a merged value, sub-attributes are dotted keys, and enterprise attributes are keys such as `{ent}:employeeNumber` (O R2:12, D S2).
5. Send the manager in its own PATCH after the other attributes (O R1:12, R1:13).
6. Setting the manager is an addition also when it replaces another manager (A). When a source other than the manager becomes empty, send nothing and list the path in `notCleared` (A, AUTHOR).
7. With `membersPerPatch` above 1, extend the `value` array, or emit one flagged `remove` per member (A).

## 8. Runs

The emulator never starts a run by itself. Entra ID runs a cycle about every 40 minutes (D S1).

A test connection sends a user probe and, when groups are provisioned, a group probe (D S1). The group probe filters on the attribute by which the job matches groups (A).

The test passes when each response is 200 with a `totalResults` of 0. No probe reads the resources of the answer (A).

The first cycle of a job is initial, and so is the first after a restart or a change of mappings or scope. A restart keeps the links unless the test asks for a full reset (D S3). The first cycle after `provisionGroups` is turned on is also initial, because earlier cycles left the groups out (A). The steps are:

1. Send one user probe (O R3:1).
2. Process each linked user that left the scope or was deleted, then each user in scope (Section 9). A new user can then take the name of a deleted one (A, no source gives an order).
3. Process the groups without their members, in the same order (Section 10).
4. Process references, managers before members (D S3 for references last, A for the order).
5. Store the watermark (D S3).

An incremental cycle has the same steps for objects that changed after the watermark or failed in their last attempt (D S3). The watermark is a sequence number of the directory, and it advances even when objects failed (A).

A run that stops or is dropped leaves the watermark as it was, and the next cycle also takes each object whose work had started and not ended, its manager included (A).

Within each group of a step, objects are processed one at a time in order of creation, so that results repeat. This is a deviation, because Entra ID read two users before it wrote either (O R3:2 to R3:5).

On-demand provisioning takes one user, or one group with up to five members (D S5). A member who is named twice is sent once, and the order is that of creation (A). It sends the probe, processes that object with its references, and leaves the watermark alone (A).

It accepts a disabled or unassigned user (D S5, A AUTHOR). An unassigned one without a link is reported as `skipped`, and only the probe is sent (A).

A deleted or restored user returns `notSupportedOnDemand` (D S5). The refusal of a restored user ends once a cycle has covered the restore, and a restart does not bring it back (A).

## 9. Users

1. With a link, read the user by target id. On 404, remove the link and continue as if there had been none (O R3:2 to R3:5).
2. Without a link, look up the matching attribute. An object without a value for it fails with `no_matching_value` and sends nothing (A). With no result, create the user. With one, compare against it without a second read (D S3, A for the missing read).
3. Store the `id` as the link (D S3). Several results fail the user with `ambiguous_match` (A). So does a resource that another object holds with a managed link, whether a lookup or a POST returned it (A).
4. Before a PATCH that changes `userName`, look up the new value (O R1:11, R2:11, R3:13). A result with another `id` fails the user with `ambiguous_match` (A). The emulator then keeps the old `userName` and still sends the other changes of that PATCH, so a user who was disabled or deleted is disabled in any case (A).

| Change in the directory | Requests after the probe | Link | Evidence |
| --- | --- | --- | --- |
| Account disabled or enabled | Read, PATCH `active` | Kept | O R1:15 to R1:19 for the requests, A AUTHOR for the cause |
| Unassigned or out of scope | Read, PATCH `active` false | Kept, released | D S3, A for the mark |
| Assigned again | Read, PATCH `active` true with any differences | Managed again | A from R1:18 and R1:19 |
| Soft delete | Read, lookup of the new `userName`, PATCH of both | Kept, retired | O R3:12 to R3:14 |
| Restore | Read, lookup, PATCH with `active` true and the old `userName` | Kept | D S3 for the enable, A for the rest |
| Permanent delete | Read, DELETE | Removed | O R3:16, R3:17 |
| Out of scope with `skipOutOfScopeDeletions` | None, and the report says `skipped` | Kept, released | D S7, A for the mark |
| Deletion of a released user | None | Kept, also after a permanent delete | D S3, A for the link |
| Disabled before the first run | Lookup, POST with `active` false | Stored | A, no source |

A group that is deleted softly counts as deleted: it gets a DELETE, and the groups that hold it lose the member (A). If a cycle has sent the DELETE, the next one after a restore creates the group again.

The job of a deleted application stays, but it cannot be read, changed, or run until a restore (A). The permanent delete ends it.

The same holds while only the service principal of the application is deleted, until its restore or a new service principal (A). A first job cannot be created in that state either, because nobody could read it (A). Its assignments are hidden then, and a cycle would deprovision every assigned user because of a delete that can be undone. After the permanent delete of the service principal the job runs again, and nobody is assigned.

A soft delete of a user changes `userPrincipalName` to the `objectId` without hyphens followed by the old value. R3:14 proves that the name changes, but the form is A. The control API keeps showing the old value.

The 30 days until permanent deletion (D S3) pass only when a test moves the emulated clock or deletes the object permanently.

A linked user who left the scope or was deleted, and whom the target no longer has, is reported as `skipped` and is not created again (A).

Two users who swap their names never succeed, because the lookup of step 4 finds the other user in every cycle. The emulator does not resolve this, and no source says that Entra ID does (A).

When a manager loses the link, each user with this manager is due, also one who is out of scope at the time (A). The emulator then sends the new target id, or clears a manager who is another person now.

A manager without a link is reported as `deferred`, and the next cycle tries again (A).

A manager at the target without a usable id in `value` counts as different, and is replaced or cleared (A). It is replaced only once the right manager has a link, and until then the report says `deferred` and the target keeps what it shows (A). An empty `value` or `null` counts as no manager (A).

A cycle reads the user again before the manager PATCH (O R3:6, R3:7), and an on-demand run does not (O R1:12, R1:13). In R3:8 to R3:10 Entra ID cleared a manager and set the same value again for an unknown reason, so the emulator sends only the operation that the change needs.

### 9.1. States of a Link

All transitions are assumed, except where the tables of this section and of Section 10 cite a source. An object in every state but `none` has the target id of one resource.

- `none`: The object has no resource that the emulator knows.
- `managed`: The object holds the resource, and no other object can take it.
- `released`: The object left the scope, and the target was told once.
- `retired`: The user is deleted softly, and the resource is disabled.

An object is also `due` or not. The next cycle processes an object that is due, and one in scope that is not managed is always due.

| Event | `none` | `managed` | `released` | `retired` |
| --- | --- | --- | --- | --- |
| A run starts work on the object in scope | `none`, due | `managed`, due | `managed`, due | `managed`, due |
| A lookup or a POST returns a resource that is free or gives way | `managed` | Not sent | Not sent | Not sent |
| Every step succeeds | - | `managed`, not due | - | - |
| Clear refusal, or no clear result | `none`, due | `managed`, due | Not sent | Unchanged, due |
| 404 on a read or a DELETE | - | `none` | - | `none` |
| Another object matches the resource | - | Refused | `none` | `none` |
| A group left the scope, and `skipOutOfScopeDeletions` is off | - | DELETE, then `none` | No request | - |
| Any other object left the scope, and the target disabled the user or the run skipped the object | - | `released`, not due | No request | `released`, not due |
| Soft delete, and the target disabled the user, with the new name or without it | - | `retired`, not due | No request | No request |
| Restore into the scope | Due | Due | Due | Due |
| Restore out of scope | No request | As for any object that left the scope | No request | `released`, not due, after one read unless the run skips the user |
| Permanent delete, or deletion of a group | - | DELETE, then `none` | Unchanged | DELETE, then `none` |
| Restart, or a change of scope, mappings, or matching | Unchanged | Unchanged | Unchanged | Unchanged |
| A cycle while `provisionGroups` is off, for a group | Unchanged | Unchanged | Unchanged | - |
| Reset of the links, or a new target address | `none` | `none` | `none` | `none` |
| New token that the target id reveals | - | `none` | `none` | `none` |
| The run stops or is dropped | As the last answer left it | As the last answer left it | As the last answer left it | As the last answer left it |

Work in scope makes a link managed at its start, because a PATCH without a clear result can have enabled the user. A retired user whose new name is taken fails once with `ambiguous_match`, and is tried again only by an initial cycle.

A user who was restored out of scope keeps the name of a deleted user at the target. A later assignment enables the account and gives the earlier name back. A group that was deleted or left the scope while `provisionGroups` was off gets its DELETE once groups are on again.

The link of a released object outlives the object itself, until another object takes the resource or the links are reset.

An object that loses its resource to another one starts without a link, and gets a lookup and a POST if it comes back into scope. A user who has the earlier owner as manager then shows another person, so a cycle clears that manager and reports it as `deferred`. The same holds for any manager at the target who is another person while the right one has no link.

A test that empties the target also resets the links, because the emulator would otherwise change whichever resource now has the old id.

No later cycle repairs what these cases leave at the target:

- A create without a usable answer, after which the object is deleted, leaves the scope, or gets another value to match by
- A released user who is deleted permanently
- A reset of the links, or a new token, for an object that has left the scope or was deleted
- A reset of the links, or a new token that the target id of the group reveals, when a member left the group after the last cycle
- An account that was skipped stays enabled, and a group that was skipped stays in place, also after `skipOutOfScopeDeletions` is turned off

When users match by `externalId`, a new user does not find a released one with the same `userName`, and a target with unique names answers 409 in every cycle.

## 10. Groups

No capture exists. The request shapes are documented, and most of the sequence is assumed.

| Change in the directory | Requests | Evidence |
| --- | --- | --- |
| New in scope | Lookup, POST if absent, then one PATCH per batch of members | D S1, S3 |
| Renamed | Read, PATCH `displayName`, with no lookup of the new name | D S1 for the PATCH, A for the rest |
| Member added or removed | PATCH with the target id of the member | D S1, S2 |
| Deleted | DELETE, with members left in place | D S1 for the request, A for the trigger |
| Unassigned or out of scope | DELETE | A. [S3] names a disable request, but a group has no `active` |

Membership changes are computed against the set last sent, because documented reads exclude members (A). A member who was created again counts as new, because the target id changed (A). Only linked users are sent, and nested groups are reported as `skipped`.

### 10.1. States of a Member

All transitions are assumed. For each group with a link, the emulator keeps what it knows of each target id: `absent`, `present`, or `unclear`.

| Event | Next state |
| --- | --- |
| An addition or a removal is sent | `unclear` |
| The target accepts an addition | `present` |
| The target accepts a removal | `absent` |
| Clear refusal | The state before that PATCH |
| No clear result, or the run is dropped before the answer | `unclear` |
| The user has no resource any more, by a 404 or a DELETE | `absent` |
| Another user takes the resource of the member | Unchanged, and the next PATCH adds or removes the new owner |
| Another group takes the resource of the group | `unclear` for the new group, unless it was `absent` |
| The group loses its link otherwise | `absent` |
| New token that the target id of the member reveals | `absent` |
| Release, soft delete, restore, restart, or a change of settings | Unchanged |

In each cycle the emulator adds every linked member of the directory group who is not `present`, and removes everyone else who is not `absent`. A user who is deleted softly stays a member, and a group does not.

A group that starts without a link treats every member as `absent`, and so members whom only the target has stay there. This happens after a reset of the links, and after a new token that the target id of the group reveals.

A clear refusal is a status of 4xx other than 408 and 429, or a request that was too long to send. One member whom the target always refuses does not hold up the others:

- After a clear refusal of a PATCH with two or more members, the emulator sends each of them again in the same run, one per PATCH. The group fails only if one of these PATCH requests does.
- After a clear refusal or any other status except 429, the remaining PATCH requests of the group follow. After a 429, and without an answer, they wait for the next cycle.
- A member who is `unclear` always gets a PATCH of its own, after all other members to add or to remove.

If the target always answers 429 for one member, or never answers, the members after that one who are `unclear` too are never sent. A member who is `unclear` fails in every cycle at a target that answers 4xx to a second addition or to the removal of a user who is no member. The emulator does not infer the state from such a status.

## 11. Responses

| Response | Handling | Evidence |
| --- | --- | --- |
| Lookup 200 with a `ListResponse`, or read 200 with a resource | Section 9 | O R1:4, R1:10 |
| Test connection, 200 with a `totalResults` above 0 | The run stops with `invalid_response` | D S1 for the condition, A for the code |
| The same for the probe of a cycle or an on-demand run | The run goes on | A, [S1] states the condition only for a test connection |
| Lookup or read 2xx with any other body | The object fails with `invalid_response` | A, S1 requires 200 |
| POST 2xx | The `id` becomes the link. Without a usable one, the object fails with `missing_id` | O R1:5, A for `missing_id` |
| PATCH 2xx | Success, and the body is not read | O R1:12, D S1 for 204 |
| DELETE 2xx or 404 | Success | O R3:17, A for 404 |
| 401 or 403 | The run stops with `unauthorized` | A, S4 names invalid credentials |
| 409 | The object fails with `conflict`, with no new lookup | A |
| Other 4xx, 429, 5xx | The object fails with `http_error`, and the report carries `Retry-After` | A |
| 3xx | The object fails with `redirect_refused`, and no redirect is followed | A, so that the token stays with its host |
| Transport failure, or a request that cannot be sent | A code of the next table. The run stops in the probe. Later, only the object fails | A |

| Code | Cause |
| --- | --- |
| `timeout` | No complete response within `requestTimeoutMs` |
| `tls_error`, `connection_error` | The handshake or the connection failed |
| `invalid_response` | The answer is not valid HTTP, such as that of a target that expects `https` |
| `response_too_large` | The body is over the limit in Section 13 of `docs/design/architecture.md` |
| `request_too_long` | A value makes the URL longer than the HTTP client can send |
| `application_deleted` | The application or its only service principal was deleted during the run, so the run stopped before this request |

The first matching row applies, after the read 404 of Section 9. In the probe, a row that fails an object stops the run instead (A). A body over the limit matches only the last row, whatever its status.

The `reason` of a failed object says when it gets another try.

A failed object skips its later steps, the others go on, and the next cycle tries it again, except as in Section 9.1 (D S3 for the later retry). Section 5 of `docs/design/roadmap.md` places the simulation of Entra ID's retry intervals and quarantine in phase two.

A 404 on the second read before a manager PATCH removes the link and fails the user with `http_error`, and so the next cycle looks the user up (A). R3 shows a new lookup only after the first read of an object.

A target id is usable when it is a non-empty string within the limit in Section 13 of `docs/design/architecture.md`, is neither `.` nor `..`, and does not reveal `secretToken` (A). It reveals the token if it shows it as it is, in the path of the resource, or in JSON, also inside a filter. A read or a lookup with an unusable id fails the object with `invalid_response`.

When a `PUT` changes `secretToken`, all stored reports are dropped, and so are links and members whose id reveals the new token (A). If a link went, the next cycle is initial, and it looks up those objects that are in scope. A user who left the scope or was deleted is no longer disabled or removed at the target.

`retryAfter` holds the header `Retry-After` in one of two forms, and is `null` for any other text and for one that contains `secretToken`. The forms are up to 10 digits, and a date such as `Sun, 06 Nov 1994 08:49:37 GMT`.

Each exchange in the report has a `reaction`, so that a test author sees what the emulator did and why. It has these fields:

- `action`: `continued`, `relinked`, `object_failed`, or `run_stopped`.
- `code`: The code of the tables above, or `null`.
- `reason`: One sentence.
- `evidence`: `documented`, `observed`, or `assumed`.

A 404 on a read is `relinked`, or `object_failed` with `no_matching_value` if the object has no value to look it up by. A 404 on a DELETE is `continued` with a reason.

## 12. Core and Server

The core plans each request and interprets each response, and the server only does the HTTP.

1. The server locks the tenant. The core creates a `ProvisioningRun` from a snapshot of the directory and the job, with a probe GUID from the random generator of the tenant. The server then releases the lock.
2. `next_step()` returns `Step::Send(PlannedRequest)` with method, address, headers, and body, or `Step::Done`. The `Debug` output of a `PlannedRequest` redacts the token.
3. The server sends the request and calls `consume(outcome)`. The outcome is a status, `Retry-After`, and body, or a kind of transport failure. A call with no request outstanding returns an error.
4. Before each request, the server locks the tenant briefly to store changed links and to check that the job still exists. A deleted job, application, or tenant ends the run with HTTP 404, and no further request is sent. If a restore can bring the job back, it keeps the links and a report with the `stopReason` `application_deleted`.
5. At `Done` the server stores the report, and the watermark of a cycle that did not stop, and answers the control request.

One request is outstanding at a time, and no lock is held while the server waits. A second run on the job returns 409 `runInProgress`, and so does a `PUT`, a `DELETE`, or a restart.

Directory changes during a run wait for the next cycle. If the control client disconnects, the run is dropped, stored links stay, and the watermark does not move.

## 13. Control API

`{job}` stands for `/_fakedoor/v1/tenants/{tid}/applications/{appId}/provisioning`. Section 8 of `docs/design/architecture.md` gives the conventions and the resources through which a test changes users, groups, members, and assignments.

| Request | Purpose |
| --- | --- |
| `PUT`, `GET`, `DELETE` on `{job}` | Write, read, or remove the job. A read shows `secretTokenSet` in place of the token |
| `POST {job}/test-connection`, `POST {job}/cycle` | Test the connection, or run the next cycle |
| `POST {job}/on-demand` | Body `{"userId":"..."}` or `{"groupId":"...","memberIds":["..."]}` |
| `POST {job}/restart` | Clear the watermark, and with `{"resetLinks":true}` the links |
| `GET {job}/runs/{runId}` | One of the stored reports |

A run request answers after the run has finished, so a test needs no polling and no sleep. The status is 200 even when objects failed. This is an example response:

```json
{"runId":"7","kind":"incremental","dialect":"default","result":"completed_with_failures","stopReason":null,
 "counts":{"created":0,"updated":0,"disabled":0,"deleted":0,"unchanged":0,"skipped":0,"failed":1},
 "objects":[{"type":"user","objectId":"11111111-2222-3333-4444-555555555555","targetId":null,"action":"failed",
   "notCleared":[],"references":[],"error":{"code":"conflict","status":409,"retryAfter":null},"exchanges":[1,2]}],
 "exchanges":[{"index":2,"purpose":"create","method":"POST","path":"/Users","requestBody":{"userName":"..."},"status":409,"retryAfter":null,
   "reaction":{"action":"object_failed","code":"conflict","evidence":"assumed",
     "reason":"the target answered 409, so the user failed and was not looked up again"}}],
 "exchangesTruncated":false,"requestBodiesTruncated":false}
```

| Field | Values |
| --- | --- |
| `result` | `completed`, `completed_with_failures`, or `stopped` |
| `action` of an object | `created`, `updated`, `disabled`, `deleted`, `unchanged`, `skipped`, or `failed` |
| `attribute` in `references` | `manager` or `members` |
| `objectId` in `references` | The manager or member, or `null` when the manager was cleared |
| `outcome` in `references` | `added`, `removed`, `deferred`, or `skipped` |
| `purpose` of an exchange | `probe`, `lookup`, `read`, `create`, `update`, or `delete` |

`exchanges` lists the requests in order with their exact bodies, and the example shows only the last, with its body shortened. Section 11 defines `reaction` and `retryAfter`.

Section 13 of `docs/design/architecture.md` limits the number of exchanges, the size of their requests, and the number and total size of reports. Over the size, `requestBody` is `null`, `path` ends after 256 characters, and `requestBodiesTruncated` is `true`.

The list leaves out the `Authorization` header and all response bodies, because a target can return secrets.

## 14. Test Plan

The recordings go to `contract/recordings/scim/` with their MIT licence and origin. A replay target returns the recorded responses. The test keeps the default mappings, and compares method, path, decoded filter, and body, including the order of operations and keys.

The test seeds the placeholder values. It gives those of `userName` a domain, because a `userPrincipalName` needs one. It writes those of `displayName` and `name.formatted` as the given name and the surname that they stand for.

| Lines | Change before the run, inferred from the requests | Kind |
| --- | --- | --- |
| R1 and R2, 1 to 5 and 6 to 8 | A user is assigned | On demand |
| R1 and R2, 9 to 13 | Rename, new title, city, phones, and manager | On demand |
| R1 and R2, 14 to 16, 17 to 19, and 20 to 22 | First user disabled, then enabled, and second user unassigned | On demand |
| R3, 1 to 10 | Two linked users, one missing at the target, and managers | Initial |
| R3, 11 to 14 and 15 to 17 | Soft delete, then permanent delete | Incremental |

The replay allows only these differences:

- A probe matches any lookup whose placeholder no other line uses, and the three at the start of R1 and R2 count as one.
- R3 is compared per user and not across users.
- R3:8 and R3:10 are checked in separate runs. In the first, the directory has no manager for the user, and the answers are the recorded ones.
- In the run for R3:10, the manager is removed from the recorded answers for that user, so that the target lacks it.

The last item covers a real difference. If the directory has the manager that the recorded answers show, the emulator sends none of R3:6, R3:8, and R3:10. Section 9 says why it does not repeat the clearing and setting.

Other tests cover each row of Sections 7.2, 9, 10, and 11, and those of Section 7.2 in both dialects. The other rows do not depend on the dialect, apart from the PATCH bodies. Group tests carry `documented` or `assumed` in their names.

The other tests also cover these cases:

- Filter escaping, as a property test
- Corrupt and oversized responses, and timeouts
- A dropped control request, and a busy job
- The absence of the token from reports, logs, errors, and `Debug` output

A simulation makes random changes to the directory and random faults at a target in memory, with fixed seeds. It runs cycles and on-demand runs.

After one healthy cycle, no user in scope shows a manager who is another person. After two healthy cycles the target has to equal the directory, and a further cycle sends only reads.

The simulation leaves out these cases:

- A restored user gets a new name, because another resource can keep the old one taken.
- No create loses its response, because Section 9.1 says that it can leave a resource behind.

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

Provisioning adds no Cargo feature, build script, or platform limit. A restart of the emulator loses links and reports, so the next run is an initial cycle that finds existing users by lookup. An unresponsive target delays each request by at most `requestTimeoutMs`. The lookup of a host name can go on after that in the background, until the resolver of the system gives up.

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
- [RFC7643] Hunt, P., Ed., "System for Cross-domain Identity Management: Core Schema", RFC 7643, September 2015, <https://www.rfc-editor.org/info/rfc7643>.
- [RFC7644] Hunt, P., Ed., "System for Cross-domain Identity Management: Protocol", RFC 7644, September 2015, <https://www.rfc-editor.org/info/rfc7644>.
