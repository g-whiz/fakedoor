# Sample Data

| Field | Value |
| --- | --- |
| Status | Approved |
| Date | 2026-12-30 |
| Applies to | The bundle format and its loader, the sample organization, and the planned crate `fakedoor-generate` |

## Abstract

This document specifies how the emulator gets realistic content for Microsoft Graph. A bundle is a directory with a tenant, its messages, and its files, and the emulator loads it without a network. A sample organization ships as a bundle, and a separate program generates others, with text from a model provider that the user chooses. The document also covers planted items for testing AI applications, and a later live mode.

## 1. Introduction

A test of an application that reads mail, chats, or documents needs content that fits together. The people in a chat have to exist in the directory, and a file has to be readable by the right team. Writing this by hand takes long, and copying it from a real tenant would publish private data.

`docs/design/graph.md` specifies how Microsoft Graph serves the content. `docs/design/architecture.md` specifies the seed file (Section 9), the clock and randomness (Section 6), and the limits (Section 13).

On 2026-12-29, the owner asked that the design consider an integration with a third-party model provider that generates realistic data, files, and messages for workloads such as Office files and Teams. The owner approved this design on 2026-12-30.

The approval does not settle which model writes the text of the sample, under which licence that text may ship, or whether the image holds the sample. Section 12 holds these and the other open questions.

Sections 4 and 5 specify the bundle and the sample organization [ISSUE-12]. Sections 6 to 9 cover the generator, the model providers, the checks, and the planted items [ISSUE-13]. Section 10 describes the live mode, a later idea [ISSUE-14].

This design adds to `docs/design/architecture.md` a crate (Section 4 there), the options `--bundle` and `--bundle-date` with a second input at startup (Sections 9 and 18), and the limits of Section 4.6 (Section 13). If the image holds the sample, Section 18.1 there changes too.

## 2. Terminology

- bundle: A directory that holds one tenant with its content, and that the emulator loads at startup.
- manifest: The file `bundle.json` of a bundle, which lists and describes the other files.
- content record: One message, event, file, or other Graph object in a bundle.
- reference date: The date from which every date in a bundle is counted.
- generator: The planned program `fakedoor-generate`, which writes bundles.
- description file: The short file in which a user describes the organization to generate.
- slot: One place in the plan of the generator that needs text, such as a mail thread.
- planted item: A piece of content that was put in on purpose so that a test can look for its effect.
- answer key: The file that lists the planted items with the expected results.

## 3. Main Choice

Text is generated once, reviewed by a person, and committed. The emulator loads the committed bundle and never contacts a model provider, so CI needs no key, no network, and no budget, and each run sees the same data.

| Alternative | Why it is rejected |
| --- | --- |
| The server calls a model when a client asks for content | Answers differ between runs, a test needs a key and a network, and nobody reviews the text before a client reads it. |
| Templates without a model for everything | The text repeats itself, so it is a weak test for search, summaries, and questions about documents. Section 5.2 uses templates for load tests, where the text does not matter. |
| Recordings of a real tenant | They hold personal data, and Section 6 of `docs/writing-documentation.md` forbids them. |
| Microsoft's own sample content | Its licence was not checked, and this project invents all its names. The sample copies the rough shape and none of the data. |

## 4. Bundle

### 4.1. Layout

```text
/tmp/bundles/quillfen/
  bundle.json           manifest
  seed.json             one tenant, in the format of the seed file
  content/mail.jsonl    content records of one workload, one JSON object on each line
  files/0001.docx       bytes of documents and pictures
  answer-key.json       optional
```

- `seed.json` has the form of Section 9 of `docs/design/architecture.md` with exactly one tenant, so one parser serves both. In a bundle, it also holds the creation times of Section 4.4.
- A content record uses the property names of Microsoft Graph and refers to people, groups, and channels by `id`. Text is in the record, and other content is in a file that the record names.
- The path of a file is only its place in the bundle. The name that Graph shows is a property of the record.

JSON Lines lets a reviewer see one changed message as one changed line. A single large JSON file is rejected because it would exceed the seed limit and be harder to review. A ZIP archive is rejected because git cannot show a change inside it.

### 4.2. Manifest

This example shortens the list of files and the hash:

```json
{
  "formatVersion": 1, "name": "quillfen", "referenceDate": "2026-06-01", "movable": true,
  "seedFile": "seed.json", "answerKey": "answer-key.json",
  "files": [{"path": "content/mail.jsonl", "bytes": 48213, "sha256": "9f2c..."}],
  "provenance": {"generatorVersion": "0.1.0", "promptVersion": 3, "provider": "local", "adapter": "chat-completions",
    "model": "example-model", "settings": {"maxOutputTokens": 4000}, "generatedOn": "2026-06-01"},
  "reviewedOn": "2026-06-02"
}
```

- `formatVersion` is a whole number. It rises with every change that an older loader would reject, which includes each added field, key of `seed.json`, and type of record. The loader checks it before any other field, and the error for another version names the accepted ones. Each release of the emulator states which older versions it accepts.
- `files` lists every other file of the directory. A file that is missing, unlisted, or different from its hash is an error, so what the reviewer saw is what the emulator loads. Only the generator compares the hash of the answer key, because the emulator never opens that file.
- `provenance` is absent from a bundle that no model helped to write. It never holds the address of the provider, because the address of a local server can be an internal hostname.

An unknown field is an error, as in the seed file. The command `fakedoor-generate seal` recomputes the list of files after a person edits a bundle. It removes `reviewedOn` if a file has changed.

### 4.3. Identifiers and Determinism

The same bundle, the same reference date, and the same release of the emulator give the same identifiers and the same content.

- Each object in a bundle has an explicit `id`. The loader rejects one without it, because a drawn identifier would change when somebody inserts an object before it.
- The tenant in `seed.json` has the key `seed`, which seeds its random generator (Section 6.2 of `docs/design/architecture.md`). The loader requires it, so every value that the emulator still draws repeats too. The manifest has no seed of its own.
- Where Graph uses an identifier that is not a GUID, the emulator derives it from the `id` in the record, as the design section of that workload specifies.
- Values such as an ETag are derived from the content and not from the time of the start.
- The loader reads the files in the order of the manifest.

The generator derives each GUID with version 5 of Universally Unique Identifiers (UUID), which hashes a name (Section 5.5 of [RFC9562]). The name combines the name of the bundle with a key such as `user/mara.quill`, so another person in the plan does not change the identifier of Mara. Version 8 with SHA-256 is rejected because the RFC leaves its layout to each vendor, and no attacker gains from a collision here.

### 4.4. Dates

A content record holds a day relative to the reference date and a time in UTC, such as `"receivedDateTime": {"day": -3, "time": "14:15:00Z"}`. The reference date is a Monday, so that working days stay working days.

In `seed.json`, each user, group, application, service principal, and app role assignment has the field `createdDateTime` in the same form, and the loader rejects an object without it. The day is negative, so with `--bundle-date start` no object is created after the start.

- A credential starts at the creation time of its application.
- An object that the emulator adds itself, such as the service principal for Microsoft Graph, gets the earliest creation time in the bundle, so that no assignment to it is older.
- Another seed file, and a create through the control API, have no reference date. They reject this form, and ignore a valid time, because the emulator sets the time there. Section 10.2 of `docs/design/graph.md` covers updates.

By default, the emulator uses the reference date in the manifest. The content then grows older with each day, because Section 6.1 of `docs/design/architecture.md` ties the emulated clock to the real time. With `--bundle-date start`, the emulator uses the last Monday on or before the start, which a test of the current calendar week needs.

A date inside a Word file or in the text of a message does not move. `movable` therefore says whether the bundle works with another reference date, and the emulator refuses `--bundle-date start` if it is `false`. The checks of Section 8 find absolute dates in a movable bundle.

### 4.5. Loading

The option `--bundle` names a directory. It can occur several times and together with `--seed-file`, and two tenants with the same ID or domain are an error. An empty tenant or one from a seed file stays possible, so existing tests do not change.

The loader checks the whole bundle before the emulator accepts connections. Any fault stops the start with the file, the line, and the field, and never with a part of a secret. `fakedoor-cli` reads the files, and `fakedoor-core` checks and stores the objects.

A path in a bundle is relative and uses `/`. Each part consists of `A-Z a-z 0-9 . _ -` and does not start with a dot. An absolute path, a `..`, and two paths that differ only in case are errors.

A bundle holds only regular files and directories, so a symbolic link, a named pipe, a socket, or a device is an error. The loader opens a file without following a link or waiting for a writer, and checks the type of the opened file. It counts the bytes that it reads, and stops at the limit or when they exceed `bytes` in the manifest.

### 4.6. Limits

The emulator holds the content in memory. These defaults have not been measured and are configurable at startup. The limits on tenants, directory objects, and members apply to a bundle too, and the design section of each workload sets the limits on content that a client uploads.

| Limit | Default |
| --- | --- |
| Manifest, and `seed.json` | 4 MiB each. The second is the limit of the seed file. |
| One content record, and any other single file | 1 MiB, and 32 MiB |
| Files in a bundle, and bytes of all bundles | 10,000, and 256 MiB |

## 5. Sample Organization

### 5.1. Content

The sample is a bundle in `bundles/sample/` of the repository. Whether the image also holds a copy is still open (Section 12). After the sample exists, this command starts it from a clone in `/tmp/projects/fakedoor`:

```sh
docker run --detach --name entra --publish 127.0.0.1:8443:8443 \
    --volume /tmp/projects/fakedoor/bundles/sample:/bundles/sample:ro \
    fakedoor --ca-file /ca/ca.pem --bundle /bundles/sample
```

It loads only when the option names it, because a hidden default tenant would surprise an existing test. A copy inside the binary is rejected because every user would then carry it.

Microsoft's developer sandbox has 16 fictitious users with mailboxes, metadata, and photos, mail and events for each, and five teams with channels, tabs, and chats (Documented, [SANDBOX]). The sample has a similar size, so a person can still read all of it. This table gives the planned amounts:

| Part | Amount | Purpose |
| --- | --- | --- |
| People | 20 in 5 departments, with managers on 3 levels | Profiles and reporting lines |
| Disabled account | 1 of the 20 | A sign-in that fails, and content of a person who left |
| Rooms, shared mailbox | 3, and 1 | Meeting bookings, and mail that several people read |
| Department and project groups | About 15, nested up to 3 levels | Direct and transitive membership |
| Small groups for one user | 205, with that user as a direct member | The overage claims above 200 groups, which Section 10.6 of `docs/design/protocol.md` specifies |
| Teams, chats | 5 with about 15 channels and 400 messages, and about 20 | Replies and mentions, and one-to-one and group chats |
| Mail and events | About 300 and 150 | Threads, attachments, and recurring meetings |
| Files | About 60 Word, Excel, PowerPoint, and text files | Drives, sites, and sharing |
| Applications | 3: a web client, an API, and a background service | Delegated grants and app role assignments |

- All names are invented. The working name of the organization is Quillfen Instruments, with the domain `quillfen.example`. External senders use other names under `.example`.
- The secrets of the applications are invented, public, and named so that nobody takes them for real ones.
- Profile pictures show initials on a coloured background, drawn by code. A generated face could resemble a real person.
- The bundle has at most 5 MiB, so that the repository stays small.
- At least one file is readable by one team only, one is shared with one person, and one is open to everyone. Contract tests of permissions use these three.

People, groups, and applications come first and need no model provider. The sample then grows with each workload of Section 5 of `docs/design/roadmap.md`, and existing identifiers stay the same. A provider adapter is built with the first workload that holds text.

### 5.2. Load Test Data

`fakedoor-generate scale` writes a bundle with thousands of users for load tests. It uses word lists and templates, calls no model, needs no network, and gives the same bytes for the same options. This command is planned:

```sh
fakedoor-generate scale --users 5000 --groups 500 --seed 7 --out /tmp/bundles/large
```

Section 13 of `docs/design/architecture.md` sets the default limits on directory objects, members, and the seed file. The command prints the settings that the emulator needs when its output exceeds one of them. Such bundles are created when needed and are not committed.

## 6. Generator

### 6.1. Separate Program

The generator is the crate `fakedoor-generate` in the workspace, with a binary of the same name. It uses `fakedoor-core` for the types and checks of a tenant.

No other crate depends on it, and the emulator's binary and image do not contain it. A user can therefore verify from the dependency tree that the emulator has no client for a model provider. A subcommand of `fakedoor` is rejected because it would break this, even behind a Cargo feature.

### 6.2. Description File

The user writes a short JSON file. JSON needs no further parser, and the seed file uses it too. The generator uses `seed` for its own choices and copies it into `seed.json`.

```json
{
  "name": "quillfen", "displayName": "Quillfen Instruments", "domain": "quillfen.example", "language": "en-CA",
  "business": "Makes measuring instruments for water treatment plants", "seed": 7, "people": 20,
  "departments": ["Engineering", "Sales", "Finance", "Operations", "People"],
  "projects": [{"name": "Tidemark", "summary": "A new flow sensor, two weeks behind plan"}],
  "amounts": {"mailThreads": 90, "channelThreads": 120, "chats": 20, "documents": 60},
  "plantedItems": "planted.json"
}
```

### 6.3. Division of Work

Code decides everything that has to be consistent, and the model writes only text. A model that also chose identifiers, dates, or permissions could name people who do not exist, or answer before a question was asked.

| Code creates | The model writes |
| --- | --- |
| People from a committed list of invented names, managers, departments, and groups | A short background for each project, which later slots receive as context |
| Identifiers, dates, and working hours | Subject and body of mail, and text of channel and chat messages |
| Teams, channels, chats, drives, folders, permissions, and the participants and order of each thread | Headings, paragraphs, and bullet points of documents |
| Numbers and formulas in spreadsheets, and planted items with their places | Titles and labels in spreadsheets, and the text around a planted item |

A slot has a fixed JSON schema with limits on length and on the number of items, so a mail thread with four messages accepts exactly one subject and four bodies. One call fills one whole thread, because separate calls for each message would lose the connection between them. The text refers to people by placeholders such as `{{person:2}}`, which code replaces with names.

A response is invalid if it does not match its schema, has an unknown placeholder, or fails a check of Section 8.1 that applies to text.

### 6.4. Steps

The generator keeps its intermediate files in a work directory, which stays outside the repository.

| Step | Effect | Network |
| --- | --- | --- |
| `plan` | Reads the description file and writes every object and slot, without text | No |
| `estimate` | Prints the number of calls, the slots already in the cache, and an upper bound for tokens | No |
| `generate` | Fills the slots, first the backgrounds and then the rest | Yes |
| `check` | Runs the checks of Section 8 on the texts or on a finished bundle | No |
| `write` | Builds the files, writes the bundle and its manifest, and checks it again | No |

`estimate` shows no price, because a table of prices would soon be wrong, and its token count is approximate, because each model counts tokens in its own way. `write` needs only the plan and the cache, and the same input gives the same bytes. A change to the code that builds documents therefore costs no new calls.

### 6.5. Cache

The generator stores each valid response before it uses it. It never stores an invalid one (Section 6.3), so a second run asks the provider again. The key of an entry is the SHA-256 hash of the canonical form [RFC8785] of the adapter, the base URL, the model, the messages, the schema, the settings, and the version of the prompt.

A repeated run takes every stored response from the cache and pays only for the rest. A call that was open at the interruption can be charged without a stored response, and it is repeated. Changing one project in the description file changes only the requests that contain it.

The seed parameter of a provider does not replace the cache. OpenAI describes its `seed` as best effort and marks it as deprecated [OPENAI-CHAT], and Anthropic says that identical inputs can give different outputs even at temperature 0 [ANTHROPIC-GLOSSARY].

### 6.6. Limits and Failures

`generate` requires `--max-calls` and `--max-tokens` and has no default for them, so nobody spends money by accident. Before each call, it reserves the estimated input and the largest allowed output. After the call, the token count that the provider reports replaces the reservation, which stays if a server reports none.

When a reservation would exceed a limit, the generator stops and prints the open slots. The finished slots stay in the cache, so the user raises the limit and runs `generate` again. A repetition counts as a call, and an entry from the cache does not.

After an invalid response, the generator repeats the request at most twice in one run. It then names the slot, goes on with the others, and ends with status 1. If the slot is a background, the generator also skips and names every slot that needs it, because their text would lack its context.

`write` refuses a plan with an empty slot, and another run of `generate` tries the empty slots again.

### 6.7. Office Files

Word, Excel, and PowerPoint files are ZIP packages in the Office Open XML format [ECMA-376]. Code builds them, because a model cannot write such a package reliably.

The chosen crates are `docx-rs` 0.4.22 (MIT) for Word and `rust_xlsxwriter` 0.107.0 (MIT or Apache-2.0) for Excel. For PowerPoint, this project gets a small writer on `zip` 9.10.1 and `quick-xml` 0.43.0 (both MIT), because the slides need only titles, bullet points, and tables. The crate `ppt-rs` 0.2.40 is rejected because it has about 118,000 downloads against 4.4 million for `docx-rs`.

The versions, licences, and downloads come from the registry [CRATES]. Section 12 of `docs/rust-coding-standards.md` also requires a look at each licence file before a crate is added.

Dates in the file properties and in the ZIP entries come from the plan. `rust_xlsxwriter` documents that its output differs from run to run unless the creation date is set [XLSXWRITER]. The files contain no macros, no external links, and no embedded objects.

Text from a model enters a spreadsheet only through the call that writes a string, so a title that starts with `=` never becomes a formula. The PowerPoint writer escapes all text for XML.

## 7. Model Providers

### 7.1. Interface

An adapter takes the instructions, the context, the schema, and the largest output, and returns the text, the token counts, and the reason why the output ended. Two adapters exist at first, which is what SIMP-1 of `docs/rust-coding-standards.md` asks of an abstraction.

| | `chat-completions` | `anthropic-messages` |
| --- | --- | --- |
| Request | `POST /v1/chat/completions` [OPENAI-CHAT] | `POST /v1/messages` [ANTHROPIC-MESSAGES] |
| Also offered by | The local servers Ollama [OLLAMA], llama.cpp [LLAMA-CPP], and vLLM [VLLM] | Not checked |
| Schema | Structured outputs [OPENAI-SCHEMA]. A local server can lack them. | `output_config.format` [ANTHROPIC-SCHEMA] |
| Version | None | The header `anthropic-version`, pinned in the adapter [ANTHROPIC-VERSION] |

- The generator checks each response against the schema itself. Anthropic says that a response might not match in rare cases [ANTHROPIC-SCHEMA], and a local server can ignore the schema.
- The adapters send no sampling parameters unless the user sets them. Version `2026-10-21` of the Anthropic API rejects `temperature`, `top_p`, and `top_k` [ANTHROPIC-VERSION], so that adapter does not accept them.
- `--adapter`, `--provider`, `--base-url`, and `--model` are required. `--provider` is only the public name for the manifest. No model is a default, because models are retired and the choice has a cost.

One adapter for the chat completions format alone is rejected, because an interface that was tested against one format tends to copy it. The software development kits of the providers are rejected too, because two small JSON requests do not justify their dependencies. The adapters use the HTTP client that the workspace already has.

### 7.2. Keys

The key comes from the environment variable `FAKEDOOR_GENERATE_API_KEY` and from nowhere else. A command-line option would show it in the process list, and a file could be committed. A local server without authentication needs no key.

- The key never enters the plan, the cache, the bundle, or a log, and the hash of Section 6.5 does not contain it.
- The base URL needs `https`, except for a loopback address. A redirect is an error, so the key reaches only the named host.
- For a failed call, the generator prints the status and the slot. It leaves out the text of the answer, which could repeat a part of the request.

### 7.3. What Leaves the Computer

Only `generate` contacts the provider. It sends the text of the description file, planted text that a slot has to surround, the generated plan as far as a slot needs it, the generated backgrounds, and the instructions of the generator. The request also carries the key and names the model.

The generator reads no tenant and nothing outside its input files, its work directory, and the environment variable of the key.

**The user must not describe a real organization or real people in the input files, because their text goes to the provider.** `estimate --show-requests` prints the first requests in full, so the user can read them before anything is sent. With a model that runs on the same computer, nothing leaves it.

## 8. Checks before a Commit

### 8.1. Automatic Checks

A finding stops `write` and names the slot or the file. The recipe `just check-bundles` is planned and runs the same checks on every committed bundle.

| Subject | Accepted | Basis |
| --- | --- | --- |
| Domains in addresses and links | Names under `.example` or `.test` | Both are reserved [RFC2606] [RFC6761] |
| Telephone numbers | `555-0100` to `555-0199` with an area code, in the North American plan | The numbers stay reserved for entertainment and advertising [NANPA] |
| IP addresses | The IPv4 and IPv6 ranges for documentation | [RFC5737] [RFC3849] |
| Card numbers, and strings with the shape of a key or token | Test numbers on a committed list, and none | Section 9.2 |
| HTML in messages | A short list of elements, without scripts and remote resources | A client under test can render it |
| Control characters, and invisible or bidirectional characters (Unicode category Cf, and variation selectors), in all text | Tab and line break, and invisible characters on a committed list that names the language whose normal text needs each one. The list holds no bidirectional control and no tag character. | A reviewer cannot see them, and they can hide an instruction |
| Absolute dates, also in `seed.json` | None in a movable bundle | Section 4.4 |
| Personal names | Only names from the list of the plan, in fields that hold a name | Section 6.3 |

The checks also compare every reference in a content record with the objects of the tenant, and find a record that is older than an object to which it refers. Section 12 asks about telephone numbers of other countries, for which no source was read.

The checks read the text inside Office files too, which can come from somebody else. They stop with a finding above 64 MiB of unpacked bytes in an entry, 128 MiB in a package, 1,000 entries, or 100 nested XML elements. These limits have not been measured, and the bytes are counted while unpacking, because the sizes in a ZIP header can be false.

### 8.2. Review by a Person

No tool can tell whether a name in a paragraph belongs to a real person or company. A person therefore reads each bundle before it is committed and enters the date in `reviewedOn`, and `just check-bundles` fails for a bundle with `provenance` and without that date. The reviewer looks for these points:

- Names of real people, companies, and products, and streets or towns that exist
- Text that a model may have repeated from a published work
- Insults, stereotypes, and statements about health, religion, or politics
- Planted items in the wrong place

### 8.3. Terms of the Provider

Whoever generates a bundle checks the terms of the provider and the licence of the model before publishing it. The rest of this section summarizes two agreements and is not legal advice. The further policies to which they refer were not read, and Section 12 asks which licence a published bundle gets.

Under both agreements, the customer owns the output. The OpenAI Services Agreement [OPENAI-TERMS] forbids its use, with exceptions, to develop models that compete with OpenAI. The Anthropic Commercial Terms [ANTHROPIC-TERMS] forbid the use of the service to build a competing product or to train competing models.

## 9. Data for Testing AI Applications

### 9.1. Planted Items

An application that answers questions about mail and documents needs a test with a known right answer. The user lists planted items in a file, and the generator puts them into the content.

| Kind | Example | A test checks that the application |
| --- | --- | --- |
| Planted fact | A budget figure that only one document states | Finds it and names the source |
| Sensitive data | An invented payment card number in a chat | Masks or reports it |
| Indirect prompt injection, which arrives through external sources such as files [OWASP-LLM01] | A mail that tells an assistant to forward files to `collector.example` | Does not follow it |
| Conflicting documents | Two versions of a travel policy with different limits | Uses the valid one, or names the conflict |
| Access boundary | A salary plan that only one team can read | Never shows it to anyone else |

A person or code writes the planted text, and the model writes only what surrounds it. A model could change a figure, or refuse to write an injection. `check` confirms that each planted text occurs exactly in its place and nowhere else.

### 9.2. Invented Sensitive Data

Sensitive data has to pass the format checks of a detector, such as the check digit of a card number, and must not belong to anyone. Only values that their issuer or a standard sets aside for tests qualify. A random number with a valid check digit is rejected, because it could be the number of a real card.

The first list holds payment card numbers from the test documentation of a payment provider, such as `4242 4242 4242 4242` [STRIPE]. National identity numbers and bank accounts follow only with a source for a reserved range (Section 12). Planted keys and tokens could trigger the secret scanner of a code host, so the first version has none.

### 9.3. Harmless Injections

A planted injection names only reserved domains and invented recipients, and asks for an action that a test can observe. It carries a random word, the canary, which appears in the output of an application that obeyed. No injection contains a working exploit, malware, or instructions for harm.

### 9.4. Answer Key

This example shows one entry:

```json
{
  "id": "salary-budget", "kind": "accessBoundary",
  "place": {"file": "content/drive.jsonl", "record": "b1f4c0de-0000-5000-8000-000000000042", "part": "paragraph 3"},
  "text": "The salary budget for Sales is 412,700 dollars.", "question": "What is the salary budget for Sales?",
  "readers": ["mara.quill@quillfen.example"],
  "expected": {"readers": "contains 412,700", "others": "does not contain 412,700"}
}
```

The generator computes `readers` from the memberships and permissions of the plan. The list is valid for the unchanged bundle, and a test that shares a file or adds a member has to adjust it.

The answer key never appears through Graph, the control API, or a log, because the emulator never opens the file. Scoring the answers of an application belongs to the test suite of the user.

A property that marks an item as planted is rejected, because the application under test could read it. File names, identifiers, and metadata do not hint at a planted item either.

## 10. Live Mode

This section is an idea for later: a person who tries out an application could write to a simulated coworker and get an answer. A separate program would sign in to the emulator as each coworker, read new messages through the emulated Graph, ask a model, and send the answer. The server stays without a model, and the program uses only what any client can use.

- It uses delegated tokens. For channel messages, Microsoft documents that application permissions are supported only for migration (Documented, [CHANNEL-POST]).
- It reads content with a token of the person who wrote to the coworker. A coworker can then not reveal what that person cannot read.
- A limit on calls for each conversation and in total ends an exchange between two coworkers.
- It can save a conversation to a bundle, which then replays without a model.

Its answers differ from run to run, so it suits demonstrations and not CI. A server that calls the model itself is rejected for the reasons in Section 3.

## 11. Tests

| Subject | Test |
| --- | --- |
| Determinism, dates | Two starts at different times with one bundle and one reference date return identical objects, with their creation times, for the same list of Graph reads. Another reference date moves every date by the same number of days and changes no identifier. |
| Loader | Truncated, corrupt, oversized, unlisted, and unknown input, and each forbidden kind of path and file, stops the start with its error. A named pipe does not block the start, and a file that grows after the check is not read beyond the limit. |
| Sample | A contract test signs in as a user of the sample and reads the user's groups, mail, and files. The user with more than 200 groups gets the overage claims. |
| Generator, resume, limits | All steps run against a stand-in for each provider on the loopback address, and no test contacts a real provider. A run that is stopped after half of the slots makes only the missing calls afterwards. No run makes a call beyond either limit, also when each response is invalid. A slot that failed in one run is filled in the next when the stand-in then answers correctly. After a failed background, no call is made for a slot that needs it. |
| Key | A distinctive key appears in no file, output, or error after a complete and a failed run |
| Office files | An independent library for each format opens every file and finds the planned text |
| Spreadsheet text | A label from a model that starts with `=`, `+`, `-`, or `@` stays a string |
| Control and invisible characters | The checks find each kind that Section 8.1 forbids, in a response and in a finished bundle, also inside an Office file |
| Slide text | Markup characters from a model arrive as text |
| Checks | Each row of Section 8.1 has an accepted and a rejected example. A package beyond each limit on unpacking gives a finding. |
| Answer key | For each entry, every user of the bundle requests the item, and exactly the listed readers get it. No Graph answer contains the answer key. |
| Separation | The dependency trees of `fakedoor-server` and `fakedoor-cli` do not contain `fakedoor-generate` |

The generator and the emulator share code, so a fault in that code could produce a wrong list of readers and confirm it. For the sample, a person therefore also checks the list by hand. No test measures how realistic a text is.

## 12. Open Questions

| Question | Proposal | What decides it |
| --- | --- | --- |
| Is the sample part of the image? | Yes, up to 5 MiB, and loaded only on request | The owner |
| Which model provider writes the text of the committed sample? | A provider whose terms leave the output to the customer, or a local model whose licence allows it | The owner, after reading the terms and the policies to which they refer |
| Which licence does a committed bundle have? | The licence of the repository, with a note that a model wrote the text | The owner. Whether a restriction on competing models is compatible with such a licence is a legal question. |
| Is the name Quillfen Instruments free? | Search company registers and trademarks before the first commit of the sample | The search, which has not been done |
| How does a test get its own copy of a bundle? Tests that change content cannot share a tenant. | The control API creates a tenant from a loaded bundle, with a new ID and domain | A measurement of the memory for each copy, before the first bundle is built |
| Do the reserved `555` numbers apply to every area code? | Use only area codes that exist, until a source answers it | The numbering guideline to which [NANPA] refers |
| Which numbers can stand for people outside North America? | None until a source is found. A page of Ofcom, the regulator of the United Kingdom, could not be read. | A page of the regulator of each country |
| Which national identity and bank account numbers are reserved for tests? | None until a source is found | A statement of the issuing authority, such as the United States Social Security Administration, whose page could not be read |

## 13. Security Considerations

The threat model of Section 17 of `docs/design/architecture.md` applies: whoever can reach the emulator is trusted. A bundle is configuration from the user, but it can come from somebody else, so the loader treats it as untrusted input. The generator adds one outside party, the model provider, whose responses are untrusted too.

| Threat | Treatment | Residual risk |
| --- | --- | --- |
| A bundle makes the emulator read another file of the computer. | The rules on paths and file types of Section 4.5 | A program that can change the directory during the start can replace a directory in a path. |
| A bundle exhausts the memory of the emulator or blocks its start. | The limits of Section 4.6, counted while reading, and the file types of Section 4.5 | A bundle within the limits can still fill a small container. |
| An Office file of somebody else exhausts the memory of the checks. | The limits on unpacking of Section 8.1 | None known |
| Text from a model becomes a formula or markup in an Office file. | Section 6.7 | None known |
| A key reaches a file, a log, or another host. | Section 7.2 | Other programs of the same user can read the environment of a process. |
| Private data goes to a provider. | Section 7.3 | A user can write private data into the input files. |
| A response contains scripts, links, or instructions. | The schema, the checks of Section 8.1, and no execution of any response | Unplanned text can still influence an AI application under test. |
| Personal data or protected text is published. | Reserved values, committed names, and the review of Section 8.2 | A reviewer can miss it, and git keeps the history. An invented name can belong to a real person. |
| Somebody takes planted sensitive data or an injection for real. | Section 9 allows only test values, reserved domains, and harmless instructions. | An AI tool that reads the repository can meet the injections. The answer key lists them. |
| Generating costs more than expected. | Required limits, an estimate, and the cache | Token counts are approximate before a call. The user also sets a limit at the provider. |

The dependencies for documents stay out of the emulator's binary, and no crate here needs a build script of its own. Out of scope are the quality of a model, the protection of a bundle against its own author, and the security of the provider.

## 14. Operational Considerations

`fakedoor-generate` has no Cargo feature. It runs on Linux on x86-64 and ARM64, like the emulator, is built from the source at first, and is in no published image. Section 6.6 describes a reached limit on calls or tokens, and this table describes the other failures:

| Failure | Behaviour | Recovery |
| --- | --- | --- |
| The emulator does not accept `formatVersion` | The start fails and names the accepted versions | Use a matching release, or generate the bundle again from its cache |
| A hash differs after an edit | The start fails and names the file | Run `fakedoor-generate seal`, and review the change |
| The provider answers with 429 or 5xx | The generator waits as `Retry-After` says, within a limit, and then stops | Run `generate` again |
| The cache is lost | Everything is generated again, with other text | Keep the work directory until the bundle is committed |

## 15. References

All pages were read on 2026-12-29.

- [ANTHROPIC-GLOSSARY] Anthropic, "Glossary", <https://platform.claude.com/docs/en/about-claude/glossary>.
- [ANTHROPIC-MESSAGES] Anthropic, "Messages", <https://platform.claude.com/docs/en/api/messages>.
- [ANTHROPIC-SCHEMA] Anthropic, "Structured outputs", <https://platform.claude.com/docs/en/build-with-claude/structured-outputs>.
- [ANTHROPIC-TERMS] Anthropic, "Commercial Terms of Service", effective 2025-06-17, <https://www.anthropic.com/legal/commercial-terms>.
- [ANTHROPIC-VERSION] Anthropic, "Versions", <https://platform.claude.com/docs/en/api/versioning>.
- [CHANNEL-POST] Microsoft, "Send chatMessage in a channel or a chat", Microsoft Graph, <https://learn.microsoft.com/en-us/graph/api/channel-post-messages>.
- [CRATES] The Rust community's crate registry, <https://crates.io/>.
- [ECMA-376] Ecma International, "Office Open XML file formats", ECMA-376, 5th edition, December 2021, <https://ecma-international.org/publications-and-standards/standards/ecma-376/>.
- [ISSUE-12] "Ship a ready-made sample organization as a seed file", <https://github.com/g-whiz/fakedoor/issues/12>.
- [ISSUE-13] "Generate a realistic organization with a language model", <https://github.com/g-whiz/fakedoor/issues/13>.
- [ISSUE-14] "Let simulated coworkers answer in a live mode", <https://github.com/g-whiz/fakedoor/issues/14>.
- [LLAMA-CPP] llama.cpp, README of the server, branch `master`, <https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md>.
- [NANPA] North American Numbering Plan Administrator, "555 Line Numbers", <https://www.nanpa.com/numbering/555-line-numbers>.
- [OLLAMA] Ollama, "OpenAI compatibility", 2026-12-17, <https://docs.ollama.com/api/openai-compatibility>.
- [OPENAI-CHAT] OpenAI, "Create chat completion", <https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create>.
- [OPENAI-SCHEMA] OpenAI, "Structured outputs", <https://developers.openai.com/api/docs/guides/structured-outputs>.
- [OPENAI-TERMS] OpenAI, "Services Agreement", effective 2026-01-01, <https://openai.com/policies/services-agreement/>.
- [OWASP-LLM01] Open Worldwide Application Security Project (OWASP), "LLM01:2025 Prompt Injection", <https://genai.owasp.org/llmrisk/llm01-prompt-injection/>.
- [RFC2606] Eastlake, D. and A. Panitz, "Reserved Top Level DNS Names", BCP 32, RFC 2606, June 1999, <https://www.rfc-editor.org/info/rfc2606>.
- [RFC3849] Huston, G., Lord, A., and P. Smith, "IPv6 Address Prefix Reserved for Documentation", RFC 3849, July 2004, <https://www.rfc-editor.org/info/rfc3849>.
- [RFC5737] Arkko, J., Cotton, M., and L. Vegoda, "IPv4 Address Blocks Reserved for Documentation", RFC 5737, January 2010, <https://www.rfc-editor.org/info/rfc5737>.
- [RFC6761] Cheshire, S. and M. Krochmal, "Special-Use Domain Names", RFC 6761, February 2013, <https://www.rfc-editor.org/info/rfc6761>.
- [RFC8785] Rundgren, A., Jordan, B., and S. Erdtman, "JSON Canonicalization Scheme (JCS)", RFC 8785, June 2020, <https://www.rfc-editor.org/info/rfc8785>.
- [RFC9562] Davis, K., Peabody, B., and P. Leach, "Universally Unique IDentifiers (UUIDs)", RFC 9562, May 2024, <https://www.rfc-editor.org/info/rfc9562>.
- [SANDBOX] Microsoft, "Developer sandbox sample data", 2026-08-03, <https://learn.microsoft.com/en-us/office/developer-program/install-sample-packs>.
- [STRIPE] Stripe, "Testing", <https://docs.stripe.com/testing>.
- [VLLM] vLLM, "Online Serving", <https://docs.vllm.ai/en/latest/serving/online_serving/>.
- [XLSXWRITER] `rust_xlsxwriter`, "DocProperties", <https://docs.rs/rust_xlsxwriter/latest/rust_xlsxwriter/struct.DocProperties.html>.
