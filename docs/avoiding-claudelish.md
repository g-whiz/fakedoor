# Avoiding Claudelish

| Field | Value |
| --- | --- |
| Status | Living document |
| Date | 2026-12-24 |
| Applies to | Every Markdown document and all API documentation in this repository |

## Abstract

Claudelish is the recognizable prose of unedited output from Claude and other large language models. This guide lists its habits with a plain rewrite for each, holds the phrases that a reviewer searches for, and gives a revision procedure for every draft.

## 1. Introduction

An agent writes nearly all the prose in this repository. A reader who meets the habits of unedited model output stops trusting the text, and then skims it or rechecks its facts.

The guide judges the text and never its author. One such habit proves nothing about who wrote a text, and Wikipedia's editors say the same of their own list of signs [WIKI-AI]. A reviewer reports the phrase and its rewrite.

No configured tool checks these rules, so all of them are judgement rules. `check-prose` covers only what Section 8 of `docs/writing-documentation.md` says it checks.

## 2. Rules

An author follows every rule. The examples are illustrations, and the names in them describe no existing behaviour.

| Rule | Requirement | Avoid | Write |
| --- | --- | --- | --- |
| CLD-1 | Use no marker word, promotional adjective, or substitute for "is" or "has" | `The core serves as a powerful engine.` | The core issues the tokens. |
| CLD-2 | Write out the relation that agent shorthand compresses | `Token issuance is gated on consent.` | The core issues a token only after the user has consented. |
| CLD-3 | Make a person, a program, or a component the actor | `The limit refuses a second body.` | The server rejects a body over 64 KiB. |
| CLD-4 | Deny no claim that nobody made | `This is not a mock, it is an emulator.` | The emulator signs tokens that a client library can validate. |
| CLD-5 | Append no participle phrase of commentary | `The build failed, highlighting the need for pins.` | The build failed because the compiler version was not pinned. |
| CLD-6 | List exactly the items that exist, not three for rhythm | `fast, light, and elegant` | starts in 40 ms |
| CLD-7 | State what is unknown plainly, and what is known with its source | `This could potentially differ for guests.` | No source shows which claims a guest user receives. |
| CLD-8 | Open with the content, and end when it ends | `In this section, we will explore the clock.` | A test moves the clock through the control API. |
| CLD-9 | Add no closing section of challenges or outlook | `Future Outlook` | An open question, with what decides it |
| CLD-10 | Open no unordered list item with a label in bold | `- **Isolated:** one tenant per test.` | Each test creates its own tenant. |
| CLD-11 | Use bold only for a warning the reader must not miss, and a heading only over content that a reader would cite | Bold on several phrases of one paragraph | Plain text |
| CLD-12 | Address the reader of the document, with no flattery, chat leftovers, or apology | `Great question!` | Nothing |
| CLD-13 | State significance as what someone can do | `This is a pivotal milestone.` | After this milestone, a test can sign in a user. |
| CLD-14 | Give a source for each claim | `It is widely known that Entra ID rejects this.` | Microsoft's page on the error states that Entra ID rejects this. |
| CLD-15 | Check every identifier, command, number, and link, and delete what cannot be checked | An option that does not exist | The option as the program prints it |

CLD-15 matters most for the protocol. An invented error code or claim name reads as fact, and an agent that copies it puts it into the emulator's responses.

## 3. Phrase List

A reviewer searches each changed file for these phrases, in any case, outside code spans, code blocks, and References sections.

| Group | Phrases |
| --- | --- |
| Marker words | `delve`, `tapestry`, `testament`, `pivotal`, `crucial`, `showcase`, `meticulous`, `intricate`, `realm`, `landscape` |
| Promotional adjectives | `seamless`, `robust`, `powerful`, `groundbreaking`, `vibrant`, `blazing fast` |
| Substitutes for "is" and "has" | `serves as`, `stands as`, `boasts` |
| Shorthand | `load-bearing`, `byte-identical`, `gated on`, `gated behind` |
| Filler | `it's worth noting`, `it is important to note`, `needless to say`, `simply` |
| Hedges | `based on available information`, `could potentially`, `may potentially` |
| Signposts | `let's`, `dive into`, `deep dive`, `here's` |
| Closings | `in conclusion`, `in summary`, `in short`, `despite these challenges`, `future outlook` |
| Chat leftovers | `great question`, `i hope this helps`, `let me know`, `feel free to`, `happy to help` |
| Vague attribution | `experts agree`, `studies show`, `it is widely known` |
| Denial pivots | `not only ... but also`, `it is not ..., it is` |
| Trailing commentary | A comma followed by `highlighting`, `underscoring`, `emphasizing`, or `reinforcing` |

A document that names a phrase puts it in a code span. A quoted title keeps its own words. The word "realm" is allowed where it names the OAuth or HTTP authentication parameter.

## 4. Revision Procedure

An author runs these steps on each draft, and a reviewer repeats steps 2 to 7.

1. Run `just check-prose` on each changed file and fix every finding.
2. Search for the phrases of Section 3 and rewrite each hit.
3. Delete each first sentence that announces the text, and each last sentence that restates it.
4. Replace each abstract actor with the component that acts.
5. Replace each adjective of quality with the measurement or property behind it, or delete it.
6. Check every identifier, command, number, and link against its source.
7. Rewrite a paragraph from its facts when it still holds two or more of these habits. A synonym in the same sentence keeps the shape of the problem.

## 5. References

- [WIKI-AI] Wikipedia, "Wikipedia:Signs of AI writing", read 2026-11-17, <https://en.wikipedia.org/wiki/Wikipedia:Signs_of_AI_writing>.
