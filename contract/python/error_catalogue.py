"""Reads the errors from the source of the emulator, and refuses an entry that it does not understand."""

import json
import re

import rust_lexer

CATALOGUE = "crates/fakedoor-core/src/catalogue.rs"
TEXT = r'"((?:[^"\\]|\\.)*)"'
ENTRY_START = re.compile(r"\bEntry::(?:new|with_uri|with_suberror)\(")
ENTRY = re.compile(
    r"\bEntry::(new|with_uri|with_suberror)\(\s*([0-9_]+),\s*"
    rf"(?:{TEXT}|\[\s*{TEXT},\s*{TEXT},?\s*\]),\s*([0-9]+),\s*{TEXT},?\s*\)"
)
ELSEWHERE_START = re.compile(r"\bKnown::elsewhere\(")
ELSEWHERE = re.compile(rf"\bKnown::elsewhere\(\s*([0-9_]+),\s*(?:None|Some\({TEXT}\)),\s*(true|false),\s*{TEXT},?\s*\)")


class CatalogueError(Exception):
    pass


def _unquoted(text):
    try:
        return json.loads(f'"{text}"')
    except ValueError as error:
        raise CatalogueError(f'{CATALOGUE}: "{text}" has an escape that this checker does not read') from error


def code_entries(text):
    """Returns the code of each error, its error, suberror, HTTP status, and whether it has a URI, and its message."""
    text = rust_lexer.without_comments(text)
    entries = []
    for kind, code, error, first, second, status, message in ENTRY.findall(text):
        suberror = _unquoted(second) if kind == "with_suberror" else None
        values = (_unquoted(first or error), suberror, int(status), kind == "with_uri")
        entries.append((int(code), values, _unquoted(message)))
    if len(entries) != len(ENTRY_START.findall(text)):
        raise CatalogueError(f"{CATALOGUE}: an Entry has a form that this checker does not read")
    elsewhere = ELSEWHERE.findall(text)
    if len(elsewhere) != len(ELSEWHERE_START.findall(text)):
        raise CatalogueError(f"{CATALOGUE}: a Known has a form that this checker does not read")
    for code, error, uri, message in elsewhere:
        entries.append((int(code), (_unquoted(error) or None, None, None, uri == "true"), _unquoted(message)))
    return entries
