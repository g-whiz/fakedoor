# Rust Coding Standards

| Field | Value |
| --- | --- |
| Status | Living document |
| Date | 2026-12-30 |
| Applies to | All Rust code in this repository |

## Abstract

This standard defines how Rust is written for `fakedoor`. Tools enforce what they can, and this document holds the rules that need judgement. They cover interfaces, errors, concurrency, emulated behaviour, secrets, HTTP, tests, and dependencies.

## 1. Introduction

An agent reads the sections for its change before it writes code. A reviewer checks each change against the rules and cites their identifiers.

| Change | Sections |
| --- | --- |
| Any Rust code | 3, 4, 5, 6, and 13 |
| Shared state, threads, or `async` code | 7 |
| Tenants, grants, tokens, or claims | 8 and 9 |
| Routes, TLS, login page, or control API | 7, 8, 9, and 10 |
| Tests | 11 |
| Manifests | 12 |

`docs/writing-documentation.md` defines API documentation and comments, and it prevails on them where the two documents disagree.

The rules are written as statements. A change that breaks one is not merged until it is fixed or the reviewer accepts a stated reason.

## 2. Terminology

- core: The crate `fakedoor-core`, as the Crates section of `AGENTS.md` describes it.
- emulated clock: The time that the emulator uses for every token and expiry, and that a test can move. The one exception is a client assertion, which is checked against real time because the client dates it with its own clock.
- modelled: Implemented on purpose, with an evidence record as Section 8 defines it.
- request log: The record of the requests that the emulator received, for a person or a test to read.
- secret: A token, an authorization code, an assertion, a client secret, a password, a code verifier of Proof Key for Code Exchange (PKCE), a session cookie, or a private key other than the committed test signing keys.

These terms describe the design. Project Status in `AGENTS.md` says what exists.

## 3. Lints

The root `Cargo.toml` and `clippy.toml` hold the lint configuration, and no document copies it. Each crate inherits it with `[lints] workspace = true`. The checks fail on any warning.

| Rule | Requirement |
| --- | --- |
| LINT-1 | Each lint exception is an `#[expect(lint, reason = "...")]` on the narrowest scope, with a reason in plain words that cites no project document. `#[allow]` is not used. |
| LINT-2 | The lint configuration is not weakened to make a check pass. A change to it explains itself in the commit message. |

When a lint fires, fix the code first. An exception is right only when the code is correct and the lint cannot see why.

## 4. Interfaces and Types

| Rule | Requirement |
| --- | --- |
| API-1 | Conversion methods are named `as_`, `to_`, or `into_` by cost and ownership, and getters have no `get_` prefix. |
| API-2 | One name per concept and one word order. A protocol concept keeps the name that its specification uses. |
| API-3 | `From` only for lossless conversions that cannot fail, and `TryFrom` otherwise. |
| API-4 | Constructors follow the standard names, and `Default` exists only when the default is valid. |
| API-5 | Public types implement the common traits that apply. SECRET-1 limits `Debug`. |
| API-6 | `#[non_exhaustive]` on types that describe errors or hold options, and a lint exception on closed types. |
| API-7 | Fields are private, each item has one path, and there are no glob re-exports. |
| TYPE-1 | Validation happens once, in the constructor of a newtype with a private field. |
| TYPE-2 | Newtypes separate values that share a representation, such as a tenant identifier and a client identifier, or seconds and milliseconds. |
| TYPE-3 | Enums replace meaningful `bool` values. |
| TYPE-4 | Fields that depend on each other are one enum, and derived data is not stored. |
| TYPE-5 | Integers convert with `From` or `TryFrom`. `as` needs a lint exception that states the range. |
| TYPE-6 | No `_` arm on enums of the same crate. |
| TYPE-7 | An index or length from outside the crate is read with `get`, a slice pattern, or an iterator. |
| OWN-1 | Borrow what is read, and take by value what is stored. |
| OWN-2 | Elide lifetimes where possible. |
| OWN-3 | No `.clone()` to satisfy the borrow checker. |

## 5. Errors and Panics

| Rule | Requirement |
| --- | --- |
| ERR-1 | A fallible function returns an error type of its own crate, which implements `std::error::Error`. |
| ERR-2 | No foreign error types in the public interface of a crate. |
| ERR-3 | `Display` text is lowercase and short. |
| ERR-4 | Errors cover everything outside the crate's control. Panics are only for the crate's own bugs. |
| ERR-5 | Outside tests, each `expect` states an invariant, under a lint exception. |

Every request comes from outside, so no request can cause a panic in correct code.

## 6. Unsafe Code

The workspace lint table sets `unsafe_code = "forbid"` for every crate, and no `#[expect]` or `#[allow]` can override it. A task that seems to need unsafe code uses a dependency under Section 12 or another design.

## 7. Concurrency and Async

| Rule | Requirement |
| --- | --- |
| CONC-1 | A lock guard has its own `let` and the shortest scope that covers the work. No lock method is called in the scrutinee of a `match` or `while let`, because that guard lives until the statement ends. A thread that holds a guard does not take the same lock again. |
| CONC-2 | A poisoned lock is handled on purpose. The code recovers the guard with `PoisonError::into_inner` when a panic cannot leave the state invalid, and returns an error otherwise. |
| CONC-3 | A library crate starts no thread or task that its caller cannot see. State belongs to a value and not to a `static`, so that two emulators in one process share nothing. |
| CONC-4 | The core is synchronous. A function is `async` only where it waits for a timer, such as an injected delay, or for something outside the process. |
| CONC-5 | `Send + 'static` bounds appear only where a task is spawned, and traits use native `async fn` unless dynamic dispatch prevents it. |
| CONC-6 | Each public `async fn` documents what is lost when its future is dropped. A drop at any `.await` leaves every handle usable. |
| CONC-7 | No lock guard and no temporarily invalid state is held across an `.await`. |

A client that disconnects can cancel its handler at any `.await`. That is why CONC-6 and CONC-7 apply to every route.

## 8. Emulated Behaviour

A test suite trusts the emulator to act as Entra ID does. A plausible wrong answer is worse than an error, because the suite passes and the fault appears in production.

| Rule | Requirement |
| --- | --- |
| EMU-1 | The core never reads the system clock, random numbers, or the environment. The caller passes them in, so the same inputs give the same output. |
| EMU-2 | A grant, scope, or parameter that Entra ID is known to act on, but that is not modelled, returns an explicit error that names it. It never results in a token, except that a token can hold a permission of Microsoft Graph for an operation that is not modelled. A call of that operation then returns the error. The design document of each endpoint lists what Entra ID acts on there, with the evidence, and a new finding is added to that list first. |
| EMU-3 | A parameter that Entra ID accepts and that the emulator deliberately ignores has its own evidence record. |
| EMU-4 | Each emulated behaviour of Entra ID has an evidence record with its source and one of the kinds in the next table. |
| EMU-5 | An assumed behaviour is never described as documented or observed. The record changes when better evidence arrives. |
| EMU-6 | An OAuth endpoint ignores a parameter that the emulator does not recognize in its response, as Sections 3.1 and 3.2 of [RFC6749] require. Microsoft Graph refuses such a parameter with an error instead. The request log records its name, never its value, as unrecognized, so that a test author can see it. A name is logged only when it has at most 64 characters from `A-Z a-z 0-9 _ . -`, and an equals sign and a value follow it. A value of only equals signs does not count, because base64 text can end in them. Any other name is recorded as invalid, without its text. |

| Evidence | Meaning | Source that the record names |
| --- | --- | --- |
| Documented | Microsoft's documentation states the behaviour | The address of the page and the date on which it was read |
| Observed | A real tenant showed the behaviour | The date, the request, and the relevant part of the response, without identifiers or secrets |
| Assumed | Neither of the above | What the assumption rests on, such as a standard or a client library |

The design document that specifies a behaviour holds its evidence record. Where the documentation and an observation disagree, the record states both and says which one the emulator follows.

## 9. Secrets

A user may point a real client at the emulator by mistake, so a value in a request can be a real secret.

| Rule | Requirement |
| --- | --- |
| SECRET-1 | A type that holds a secret has a hand-written `Debug` implementation that redacts the value. |
| SECRET-2 | No secret reaches a log, the request log, or the text of an error. |
| SECRET-3 | The test signing keys are committed and public by design. They are the only key material in the repository. |
| SECRET-4 | Any other key, such as one for TLS or for a client assertion in a test, is generated when the program or the test runs. |

## 10. HTTP

| Rule | Requirement |
| --- | --- |
| WEB-1 | A handler only translates between HTTP and the core. Each decision about a grant, a token, or a claim is made in the core. |
| WEB-2 | Request bodies, configurable delays, and stored state each have a limit. |
| WEB-3 | A request that exceeds a limit gets an error, and the emulator keeps running. |

Stored state includes tenants, authorization codes, and the request log.

## 11. Tests

| Rule | Requirement |
| --- | --- |
| TEST-1 | Test names describe the behaviour. |
| TEST-2 | Every bug fix comes with a regression test that fails without the fix. |
| TEST-3 | Failure paths are tested, and the test asserts the error that the design document states, whatever its kind of evidence. |
| TEST-4 | Tests do not restate the implementation. Formats have property tests for round trips. |
| TEST-5 | One integration-test binary per crate, with a module per subject. Its root is `crates/fakedoor-<name>/tests/<name>/main.rs`. |
| TEST-6 | A parser of external input is tested with truncated and corrupt input. |
| TEST-7 | Each test creates its own tenant and shares no state with another test. |
| TEST-8 | A test that starts a server binds port 0 and reads the port that the operating system assigned. |
| TEST-9 | No test sleeps. A test of an expiry or a lifetime moves the emulated clock. |
| TEST-10 | No test is retried, neither by the test runner nor in continuous integration (CI). A flaky test is a defect to fix. |
| TEST-11 | A type that holds a secret has a test that its `Debug` output does not contain the value. |

`just test` runs the tests.

## 12. Dependencies

| Rule | Requirement |
| --- | --- |
| DEP-1 | Cargo features are additive and named after what they enable. |
| DEP-2 | Dependencies are few and declared once in the workspace. |
| DEP-3 | The crates build on stable Rust from the `rust-version` in `Cargo.toml`. |
| DEP-4 | `rust-toolchain.toml` pins the exact toolchain, which changes only in a commit of its own. |
| DEP-5 | Every dependency of a crate has a permissive licence, on the allow list in `deny.toml` or in an exception there for that crate, confirmed in its licence file. The packages of the contract tests are never distributed, and each needs a licence that is compatible with AGPL-3.0-or-later. AGPL-3.0-or-later applies only to the crates of this workspace. |
| DEP-6 | A licence joins the allow list or an exception only after a check that it is compatible with AGPL-3.0-or-later. The commit message states the result. |
| DEP-7 | Two versions of one crate in the build are recorded in `deny.toml`, with a reason for each duplicate. |
| DEP-8 | Reused source files keep their licence notice, and the commit names the source and its revision. |

## 13. Simplicity

| Rule | Requirement |
| --- | --- |
| SIMP-1 | Concrete types first. An abstraction needs two implementations that exist now. |
| SIMP-2 | The example of a new interface is written first. |
| SIMP-3 | Plain code over macros, and optimization only after measurement. |

## 14. Extending the Standard

A new rule that no tool can check gets the next free number in its table, with a reason where the reason is not plain. It is added in the same change as the code that first relies on it.

## 15. Security Considerations

The emulator is a test tool. Its signing keys are public, so anyone can forge its tokens, and a system that holds real data must never trust them.

Requests and configuration come from outside. TYPE-7, ERR-4, WEB-2, and TEST-6 keep bad input from becoming a crash or unbounded use of memory. SECRET-1 and SECRET-2 keep a real secret out of CI logs, which many people can often read.

A dependency can contain a defect or a known vulnerability. DEP-2 limits the number of dependencies, and `check-deny` reports published advisories.

## 16. References

- [RFC6749] Hardt, D., Ed., "The OAuth 2.0 Authorization Framework", RFC 6749, October 2012, <https://www.rfc-editor.org/info/rfc6749>.
