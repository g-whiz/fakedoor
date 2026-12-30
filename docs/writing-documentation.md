# Writing Documentation

| Field | Value |
| --- | --- |
| Status | Living document |
| Date | 2026-12-29 |
| Applies to | Every Markdown document and all API documentation in this repository |

## Abstract

This guide defines how documentation in this repository is written, so that every reader reaches the same understanding of a document. It covers Markdown documents and API documentation written with rustdoc. It sets the structure of each document type, the rules for prose and sources, and which rules a tool checks.

## 1. Introduction

The primary readers of the Markdown documents are coding agents, and the secondary readers are the people who review their work. A person who finds a gap in a document usually asks someone. An agent usually fills the gap with a guess, and the guess becomes a response that the real service would never send.

Documents must therefore be unambiguous, complete, and consistent in their terms. `docs/avoiding-claudelish.md` adds rules on prose habits. Where the two disagree, this guide prevails.

## 2. Requirements Language

### 2.1. Key Words

Best Current Practice (BCP) 14 defines the key words in this section.

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.

A document that uses key words contains the paragraph above, verbatim. An author uses a key word only where a requirement matters for correctness, safety, or interoperability, names the party that it binds, and states the consequence of breaking it. Lowercase "must" and "should" are ordinary English.

### 2.2. Terminology

Each term keeps this meaning in every document:

- agent: A coding agent that reads these documents to plan and implement changes.
- author: Any person or agent that writes or edits a document or API documentation.
- reviewer: Any person or agent that checks a change before it is merged.
- owner: The person who owns the repository.
- owner decision: A statement that the owner made. A document marks it as such, with its date.
- proposal: A statement that the owner has not decided.
- design document: A document under `docs/design/` that specifies a component, a procedure, or a plan.
- judgement rule: A rule that a reviewer checks, because no tool checks it. A rule in this guide that names no tool is a judgement rule.

## 3. Document Structure

### 3.1. Sections by Document Type

A document has these sections in this order. An author omits an optional section that would be empty.

| Section | Design document | Guide or standard |
| --- | --- | --- |
| Title, in title case | Required | Required |
| Metadata table: Status, Date, Applies to | Required | Required |
| Abstract, one paragraph with no citations | Required | Required |
| Introduction | Required | Required |
| Requirements Language | If it uses key words | If it uses key words |
| Terminology | Required | Optional |
| Body, in numbered sections | Required | Required |
| Open Questions | Required | Optional |
| Security Considerations | Required | Optional |
| Operational Considerations | Required for a crate | Optional |
| References | If it cites anything | If it cites anything |

`AGENTS.md` is the instruction file. It has no metadata table or abstract, and its headings are unnumbered and cited by name.

### 3.2. Design Documents

A design document separates owner decisions from proposals. An author MUST NOT present a proposal as decided, because an agent then builds on a choice that the owner never made.

A design document describes a design, never progress. Status, completion dates, and test counts go only into Project Status of `AGENTS.md`, because a copy in a design document goes stale with the next change.

The Security Considerations section states the threat model, what is out of scope, and the residual risk. For a crate it covers untrusted input, secrets, build scripts, and dependencies. The Operational Considerations section of a crate lists every Cargo feature with its default, the supported platforms, and the failure modes with the recovery for each.

### 3.3. Claims About Entra ID

Each statement about how Entra ID behaves carries the evidence record that Section 8 of `docs/rust-coding-standards.md` defines. An author MUST NOT present an assumption as documented or observed, because a user then relies on behaviour that nobody has checked.

Where no source answers a question, the record is "Assumed" if the emulator already has to behave in some way. If nothing is implemented yet, the question goes into Open Questions, with what would decide it.

An author paraphrases Microsoft's documentation and links to it, and does not paste long passages.

## 4. Prose

- Paragraphs have one to three sentences that make one point.
- Lists hold steps, definitions, and parallel items. Rationale is prose, because a list drops the words that connect a reason to its rule.
- Tables hold comparisons across options.
- A section states the rule first and the reason after it.
- Each concept has one name in the whole repository. It is the name in the OAuth 2.0 or OpenID Connect specification, or Microsoft's name for a concept that only Entra ID has.
- An abbreviation is expanded on first use, except for universally known ones such as HTTP and TLS.
- Each fact or requirement is stated in one place and cited elsewhere, because two copies diverge.
- A document under `docs/` uses no humour, idiom, or metaphor. Hard Rule 18 of `AGENTS.md` says where a joke may appear.

## 5. Structure for Citation

Sections are numbered, and a document cites another by section number, never by "see above". An author SHOULD NOT renumber an existing section, because every citation to it then points to the wrong place.

File paths, commands, claim names, error codes, and identifiers are written exactly, in code spans, because agents copy them.

Commands go in fenced code blocks with a language tag. An example of something that does not exist yet says so in its lead-in.

Example paths are generic and rooted at `/tmp`, such as `/tmp/projects`. Example domain names end in `.example` or `.test`, and example identifiers are invented.

Diagrams supplement the prose. When they disagree, the prose is authoritative.

## 6. Public Repository

The repository is public. An author MUST NOT put any of these into a committed file, a commit message, an issue, a pull request, or a comment on one, because that publishes them permanently:

- A personal email address, an internal hostname, a network detail, or a local absolute path.
- The name of an employer, a customer, or another private project.
- A tenant identifier, a client identifier, a user, or a domain of a real tenant, except identifiers that Microsoft publishes, such as the application ID of Microsoft Graph.
- A token, a code, or a response captured from a real tenant, unless every identifier and secret in it is replaced.
- A key other than the test signing keys that Section 9 of `docs/rust-coding-standards.md` describes.

## 7. API Documentation

### 7.1. Audience

The reader knows Rust but may know little about OAuth 2.0, OpenID Connect, or Entra ID. An author defines a protocol term, or links to its definition, on its first use in the documentation of each item.

Documents cite the code, and Hard Rule 15 of `AGENTS.md` forbids the reverse. API documentation also holds no project history, such as a milestone.

### 7.2. Comments in Code

Rust source contains only API documentation, and `check-rust-comments` checks this. A reason that the code cannot show goes into the API documentation of the item.

In the `justfile`, scripts, and configuration files, the only comments are text addressed to a person, such as the help comment of a recipe. Scripts and the `justfile` may also hold tool directives and short comments that give a reason the code does not show.

### 7.3. Shape of an Item's Documentation

The documentation starts with a one-sentence summary, then says when to use the item. The standard sections are `# Examples`, `# Errors`, and `# Panics`, in this order, each at most once. `check-doc-headings` checks the names and the order.

- A parameter with a unit states the unit, such as seconds or bytes.
- An example compiles as a doctest, uses `?`, and has no `unwrap`. A block that cannot run is marked `no_run`, never `ignore`.
- Every mentioned item is an intra-doc link.

Crate-level documentation says what the crate does, where it fits among the other crates, and which Cargo features it has, in a `# Features` section.

## 8. Language

- Spelling is Canadian English, as in colour, behaviour, organize, and licence as a noun.
- Punctuation is ASCII. Prose has no em dashes, en dashes, smart quotes, or semicolons.
- A list of three or more items in a sentence takes the serial comma.
- Headings are in title case.
- Dates use the form 2026-12-24.
- Units have a space and an ASCII symbol, such as 250 ms or 64 KiB. KiB is 1,024 bytes and KB is 1,000 bytes.

`check-prose` checks the punctuation and a list of non-Canadian spellings in every Markdown file and in Rust documentation comments. This command checks one file:

```sh
just check-prose docs/writing-documentation.md
```

## 9. Maintenance

Hard Rule 1 of `AGENTS.md` says when a document is updated. A document has no change log, because git holds its history. The Date field is the date of its last change.

A reviewer checks that:

1. Every document that mentions the changed behaviour is updated.
2. Each new claim about Entra ID has an evidence record.
3. Owner decisions and proposals are told apart.
4. Section citations still point to the intended section.
5. Nothing listed in Section 6 has entered the repository.

## 10. References

- [RFC2119] Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997, <https://www.rfc-editor.org/info/rfc2119>.
- [RFC8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017, <https://www.rfc-editor.org/info/rfc8174>.
