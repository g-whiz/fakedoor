# fakedoor

![The salesman of Real Fake Doors raises both arms, with a sandwich in one hand and a small door on his red cap. Doors cover the walls, the floor, and the ceiling around him. Some have windows and panels in the shape of the logos of Microsoft Entra ID, Copilot, Teams, Excel, Outlook, and other Microsoft 365 products.](docs/images/real-fake-doors.png)

> "Hey, are you tired of real doors, cluttering up your house, where you open 'em, and they actually go somewhere?"
>
> The sketch that gave the project its name, from *Rick and Morty*, season 1, episode 8, "Rixty Minutes"

`fakedoor` is an emulator of Microsoft Entra ID, written in Rust, for tests in continuous integration (CI). Your application signs users in and gets tokens from it as it would from Entra ID, without a real tenant, a public network, or a real secret. It is unofficial and not affiliated with Microsoft.

> "What are you worried about?"

**The signing keys are public, so anyone can forge a token. Never let `fakedoor` protect anything real, and never let a system with real data trust its keys.** The control API has no authentication either, so run the emulator only on your own computer or a private test network.

## Project Status

> "still here, still selling fake doors!"

`fakedoor` is a pre-release, version 0.1.0-alpha.1. Sign-in, tokens, and provisioning work. Microsoft Graph does not work yet.

## Quick Start

> "Get in here quick, get out quicker"

You need Docker and curl 7.82 or later. The image is a Linux image for x86-64 and ARM64.

1. Start the emulator, and copy out the certificate of the certificate authority (CA) that it creates at each start:

   ```sh
   docker run --detach --name fakedoor --publish 127.0.0.1:8443:8443 \
     ghcr.io/g-whiz/fakedoor:0.1.0-alpha.1 \
     --base-url https://localhost:8443 --ca-file /ca/ca.pem
   until docker cp fakedoor:/ca/ca.pem .; do sleep 1; done
   ```

   The loop repeats the copy until the emulator has written the file. If it does not end, `docker logs fakedoor` shows why the emulator did not start.

2. Create a tenant with one user and one application:

   ```sh
   curl --cacert ca.pem https://localhost:8443/_fakedoor/v1/tenants --json '{
     "id": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
     "domains": ["doors.test"],
     "users": [{"userPrincipalName": "ada@doors.test", "displayName": "Ada Example"}],
     "applications": [{
       "appId": "11111111-2222-3333-4444-555555555555",
       "displayName": "Door Shop",
       "identifierUris": ["api://door-shop"],
       "web": {"redirectUris": ["https://localhost:3000/callback"]},
       "passwordCredentials": [{"secretText": "wont-open"}]
     }],
     "servicePrincipals": [{"appId": "11111111-2222-3333-4444-555555555555"}]
   }'
   ```

   The response holds the `id` of the tenant and its `authority`, the address that a client library needs.

3. Get an access token for the application itself, with the client credentials grant:

   ```sh
   curl --cacert ca.pem https://localhost:8443/doors.test/oauth2/v2.0/token \
     --data client_id=11111111-2222-3333-4444-555555555555 \
     --data client_secret=wont-open \
     --data grant_type=client_credentials \
     --data scope=api://door-shop/.default
   ```

   The response is JSON with a signed token in `access_token`.

4. Open the sign-in page in a browser, which warns about the certificate unless it trusts `ca.pem`:

   ```text
   https://localhost:8443/doors.test/oauth2/v2.0/authorize?client_id=11111111-2222-3333-4444-555555555555&response_type=code&redirect_uri=https://localhost:3000/callback&scope=openid
   ```

   Pick Ada. There is no password. If the application needs a permission that nobody has granted, a consent page follows. The browser then goes to the redirect URI with an authorization code. Nothing listens there in this example, so the browser shows a connection error with the code in its address bar.

5. Stop the emulator, which deletes all its state:

   ```sh
   docker rm --force fakedoor
   ```

A seed file can create the same tenants at every start. [Section 9 of the architecture](docs/design/architecture.md#9-seed-file) gives its format, and [Section 18.1](docs/design/architecture.md#181-container-image) covers the image in CI.

## Pointing Your Application at It

| | Mode A: its own address | Mode B: in place of Microsoft |
| --- | --- | --- |
| Address | Any, such as `https://localhost:8443` | `https://login.microsoftonline.com`, which the test network resolves to the emulator |
| Change to the client library | Set the authority, and turn off instance discovery | None |
| Main risk | A client that still performs instance discovery contacts Microsoft | Without the DNS alias, the test reaches the real service |
| Example | [mode-a.compose.yaml](container/mode-a.compose.yaml) | [mode-b.compose.yaml](container/mode-b.compose.yaml) |

In both modes, the client has to trust the CA. [Section 7.4 of the architecture](docs/design/architecture.md#74-client-configuration) lists the settings for each Microsoft Authentication Library (MSAL).

By default, both Compose files use a `fakedoor` image that you build yourself with `just image`, and they never pull it. To use the published image, pull it first and name it in the variable `FAKEDOOR_IMAGE`.

## What Works

| Area | What you can test |
| --- | --- |
| Sign-in | The authorization code flow with Proof Key for Code Exchange (PKCE), a login page and a consent page, sessions, and logout. Auto-approve signs a user in without a browser. |
| Tokens | Client credentials, refresh tokens with rotation, ID tokens, and access tokens of version 1.0 and 2.0. Clients authenticate with a secret or a signed assertion. |
| Custom claims | Directory extensions of a user, claims from a claims mapping policy, and `xms_edov`, in ID tokens and access tokens. They are not in the published image yet. |
| Groups | The groups of a user in the token, or the overage claims for a user in more than 200 groups |
| On-Behalf-Of | An API that exchanges the token of a user for a token to another API, also in chains |
| Provisioning | Cycles and on-demand runs that send users and groups to your System for Cross-domain Identity Management (SCIM) service |
| Faults | An error code, an HTTP status, a delay, or a dropped connection for the next matching requests |
| Clock | Moving the time of a tenant forward, so that a code or a refresh token expires without a wait |
| Negative tests | Rotated signing keys, and minted tokens with any claims, such as an expired one |
| Request log | What your application sent, without the secrets |

> "Fill a whole room up with 'em."

One emulator holds many tenants. Each has its own users, clock, faults, and request log, so parallel tests can share one process.

A test arranges all of this through the control API under `/_fakedoor/v1/`. For example, this fault makes the next token request in the tenant fail with HTTP 429 and `Retry-After: 5`:

```sh
curl --cacert ca.pem https://localhost:8443/_fakedoor/v1/tenants/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/faults --json '{
  "match": {"endpoint": "token"},
  "outcome": {"status": 429, "retryAfter": 5}
}'
```

The request after that succeeds again. [Section 8 of the architecture](docs/design/architecture.md#8-control-api) lists every resource, and [Section 11](docs/design/architecture.md#11-fault-injection) lists every fault.

## What Does Not Work Yet

> "Won't open. Won't open. Not this one, not this one. None of 'em open."

Microsoft Graph is being built and is not in the published image. The directory comes first, with users, groups, and applications. Teams, mail, calendars, and files follow.

The v1.0 endpoints come next, before the rest of Microsoft Graph.

These larger items come after Microsoft Graph:

- Sign-in for single-page applications, the device code flow, and the implicit and hybrid flows
- The `common` and `organizations` endpoints, multi-tenant applications, and guests
- Workload identity federation and managed identities
- Security Assertion Markup Language (SAML) sign-in

A request for a feature that is known but not emulated gets HTTP 400 with an error that names the feature, and never a guessed answer. A Conditional Access policy engine is out of scope, but a fault can inject its errors.

The [roadmap](docs/design/roadmap.md#5-phase-two) has the full order, and the [issues](https://github.com/g-whiz/fakedoor/issues) show the status of each feature.

## How Close It Is to Entra ID

The behaviour comes from Microsoft's documentation and from recorded evidence, such as captured traffic. The documents in [docs/design](docs/design) give the source of each behaviour and mark each assumption as one.

`fakedoor` has not been compared with a real tenant yet. The contract tests run MSAL Python and MSAL Go against the emulator in both modes. They show that these libraries work with it, but not where Entra ID would answer differently.

## Building and Contributing

With [just](https://just.systems) and Docker, this command builds the container image `fakedoor` from a clone of the repository:

```sh
just image
```

`just test` runs the Rust tests and needs `cargo-nextest`. `just` alone lists every recipe.

[AGENTS.md](AGENTS.md) holds the rules, the workflow, and the checks for every change. The designs and the standards for code and documentation are in [docs](docs).

## Licence

AGPL-3.0-or-later. The full text is in [LICENSE](LICENSE).
