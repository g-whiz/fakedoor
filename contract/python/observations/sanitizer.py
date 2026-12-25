"""Knows the private values of a run, and finds everything that could identify somebody."""

import html
import ipaddress
import json
import re
import unicodedata
import urllib.parse

from .vocabulary import PUBLIC_TEXTS, PUBLIC_WORDS, WITHHELD

SUBSTRING_LENGTH = 5
DECODING_ROUNDS = 3
FIRST_PRIVATE_NUMBER = 10**9
LOOPBACK = "127.0.0.1"

PLACEHOLDER = re.compile(r"\{[a-z][a-z0-9-]*\}")


class Leak(Exception):
    """A text that was about to be written still held something private."""


def _is_opaque(text):
    """Tells a credential or an identifier from words and scope names."""
    words = re.split(r"[^A-Za-z0-9]+", text)
    return (
        any(len(w) >= 8 and re.search(r"\d", w) and re.search(r"[A-Za-z]", w) for w in words)
        or any(len(w) >= 16 and re.search(r"[a-z][A-Z]", w) and re.search(r"[A-Z]{2}", w) for w in words)
        or bool(len(re.findall(r"\d", text)) >= 3 and re.search(r"[a-z]", text) and re.search(r"[A-Z]", text))
    )


def _is_ipv6(text):
    """Tells an address, also one that follows a label such as `IP:`."""
    parts = text.split(":")
    for start in range(len(parts)):
        for end in range(len(parts), start, -1):
            candidate = ":".join(parts[start:end]).rstrip(".")
            try:
                ipaddress.IPv6Address(candidate)
            except ValueError:
                continue
            return any(character != ":" for character in candidate)
    return False


SHAPES = (
    ("email address", re.compile(r"[^\s@<>\"'(),;:{}]+@[^\s@<>\"'(),;:{}]+"), lambda _: True),
    ("GUID", re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE), lambda _: True),
    ("network address", re.compile(r"\d{1,3}(?:\.\d{1,3}){3}"), lambda text: text != LOOPBACK),
    ("network address", re.compile(r"[0-9A-Za-z]*:[0-9A-Fa-f]*:[0-9A-Fa-f:.]*"), _is_ipv6),
    ("opaque value", re.compile(r"[A-Za-z0-9_+/=~.-]{12,}"), _is_opaque),
    ("domain name", re.compile(r"[\w-]+(?:\.[\w-]+)*\.[^\W\d_][\w-]*"), lambda _: True),
)
PUBLIC_MATCHES = frozenset(match[0] for text in PUBLIC_TEXTS for _, pattern, _ in SHAPES for match in pattern.finditer(text))


def _forms(value):
    """The spellings in which a service can repeat a value."""
    plain = {value, value.casefold(), value.upper(), unicodedata.normalize("NFC", value), unicodedata.normalize("NFD", value)}
    encoded = {urllib.parse.quote(v, safe="") for v in plain} | {urllib.parse.quote_plus(v) for v in plain}
    escaped = {html.escape(v) for v in plain} | {json.dumps(v)[1:-1] for v in plain}
    return plain | encoded | escaped


def _pattern(form):
    text = re.escape(form)
    if len(form) >= SUBSTRING_LENGTH or not form.isascii():
        return text
    return rf"(?<![A-Za-z0-9]){text}(?![A-Za-z0-9])"


def _decodings(text):
    seen = {text}
    for _ in range(DECODING_ROUNDS):
        seen |= {decode(t) for t in seen for decode in (urllib.parse.unquote_plus, html.unescape, _unescape)}
    return {unicodedata.normalize("NFC", t) for t in seen}


def _unescape(text):
    return re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), text)


class Sanitizer:
    """Holds the private values of one run and the placeholder of each."""

    def __init__(self):
        self._names = {}
        self._known = {}
        self._spellings = set()
        self._issued = {WITHHELD}
        self._matcher = None

    def name(self, placeholder, value):
        """Registers a value under a placeholder that expectations can use."""
        self._names[placeholder] = value
        self.learn(placeholder, value)

    def learn(self, placeholder, value):
        """Registers a private value. The first placeholder of a value stays.

        A word that every report can hold is left out, because its presence says nothing.
        """
        if not isinstance(value, str) or not value.strip() or value.strip().casefold() in PUBLIC_WORDS:
            return
        self._issued.add(f"{{{placeholder}}}")
        for form in _forms(value.strip()):
            self._known.setdefault(form.casefold(), f"{{{placeholder}}}")
            self._spellings.add(form)
        self._matcher = None

    def fill(self, expected):
        """Puts the values of this run into the placeholders of an expectation."""
        if isinstance(expected, list):
            return [self.fill(item) for item in expected]
        if not isinstance(expected, str):
            return expected
        return PLACEHOLDER.sub(lambda m: self._names.get(m[0][1:-1], m[0]), expected)

    def replace(self, text):
        """Puts placeholders in the place of the known values."""
        if self._matcher is None and self._known:
            longest_first = sorted(self._spellings, key=len, reverse=True)
            self._matcher = re.compile("|".join(_pattern(form) for form in longest_first), re.IGNORECASE)
        if self._matcher is None:
            return text
        return self._matcher.sub(lambda m: self._known.get(m[0].casefold(), WITHHELD), text)

    def check(self, value):
        """Raises Leak if a value that is about to be written is not clean."""
        if isinstance(value, list):
            for item in value:
                self.check(item)
        elif isinstance(value, bool) or value is None:
            return
        elif isinstance(value, int | float):
            if abs(value) >= FIRST_PRIVATE_NUMBER:
                raise Leak("number")
        elif found := self._findings(str(value)):
            raise Leak(", ".join(sorted(found)))

    def _findings(self, text):
        """Names the kinds of private values that a text or a decoding of it holds."""
        found = set()
        # Placeholders go first, because a decoding could make one out of a text of the service.
        for rest in _decodings(PLACEHOLDER.sub(lambda m: " " if m[0] in self._issued else m[0], text)):
            if self.replace(rest) != rest:
                found.add("known value")
            for kind, pattern, is_private in SHAPES:
                if any(m[0] not in PUBLIC_MATCHES and is_private(m[0]) for m in pattern.finditer(rest)):
                    found.add(kind)
        return found
