"""Requests to an identity service, and what a check needs to know of the answers."""

import base64
import datetime
import email.utils
import html
import json
import os
import re
import time
import urllib.parse

import requests

from .vocabulary import Term

LOOPBACK = "127.0.0.1"
UNMODELLED = "fakedoor does not emulate"
CREDENTIALS = {"client_secret", "client_assertion", "password", "code_verifier"}
TIMEOUT_SECONDS = 30
PAUSE_SECONDS = 5
RETRIES = 3
LONGEST_WAIT_SECONDS = 60
TRANSIENT = (requests.ConnectionError, requests.Timeout, requests.exceptions.ChunkedEncodingError)
PERMANENT = (requests.exceptions.SSLError, requests.exceptions.ProxyError)


class Missing(Exception):
    """Why a fact has no value: a text of this program, and maybe the outcome that caused it."""

    def __init__(self, text, outcome=None):
        super().__init__(text if outcome is None else f"{text}: {outcome}")
        self.text = text
        self.outcome = outcome


class NotAvailable(Missing):
    """The emulator says that it does not have this feature."""


class NotObserved(Missing):
    """A step that the check needs did not happen."""


class Unanswered(NotObserved):
    """A request got no answer that says something about the behaviour, so a repetition of the run can help."""


class Unreachable(Unanswered):
    """A request failed in a way that no repetition of it can change."""


def requested_pause(response):
    """The seconds to wait before a repetition."""
    asked = response.headers.get("Retry-After", "")
    return int(asked) if asked.isdecimal() else PAUSE_SECONDS


def announce_pause(say, name, seconds, attempt, attempts):
    """Says why nothing happens for a while. `attempt` is the one that comes after the pause."""
    if seconds > PAUSE_SECONDS:
        say(f"{name} asks for a pause of {seconds} s (attempt {attempt} of {attempts})")


class Session(requests.Session):
    """Follows the proxy and the CA settings of the environment, and ignores `~/.netrc`.

    Without `auth`, requests would replace the Authorization header with an entry of that file.
    """

    def __init__(self):
        super().__init__()
        self.auth = lambda request: request

    def request(self, method, url, **options):
        return super().request(method, url, **{"timeout": TIMEOUT_SECONDS, **options})


def claims(token):
    return _part(token, 1)


def header(token):
    return _part(token, 0)


def _part(token, index):
    """Reads a part of a token without a check of its signature. A client must not expect one that it can read."""
    try:
        text = token.split(".")[index]
        found = json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
    except (AttributeError, IndexError, ValueError):
        found = None
    if not isinstance(found, dict):
        raise NotObserved("the token is no JWT that can be read")
    return found


class Capture:
    """Keeps the raw answers, which are private, in a directory of the owner only."""

    def __init__(self, directory, phase):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory.chmod(0o700)
        started = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%S%fZ")
        self.path = directory / f"{phase}-{started}.jsonl"
        self._file = open(os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8")

    def write(self, entry):
        self._file.write(json.dumps(entry) + "\n")
        self._file.flush()

    def close(self):
        self._file.close()


class Reply:
    """An answer of the token endpoint or of another JSON endpoint."""

    def __init__(self, response):
        self.status = response.status_code
        self.headers = response.headers
        try:
            self.date = email.utils.parsedate_to_datetime(response.headers.get("Date", "")).timestamp()
        except (ValueError, OverflowError):
            self.date = None
        try:
            self.body = response.json()
        except ValueError:
            self.body = {}
        if not isinstance(self.body, dict):
            self.body = {}

    @property
    def message(self):
        return str(self.body.get("error_description", ""))

    @property
    def codes(self):
        """The members of `error_codes`, or nothing if the answer has no such list."""
        codes = self.body.get("error_codes")
        return codes if isinstance(codes, list) else []

    @property
    def outcome(self):
        """`token`, or the status, `error`, `suberror`, and code of a refusal."""
        if "access_token" in self.body:
            return Term("outcome", "token")
        error = self.body.get("error")
        if not isinstance(error, str):
            return Term("outcome", f"{self.status} without an OAuth error")
        suberror = f"/{self.body['suberror']}" if self.body.get("suberror") else ""
        codes = " ".join(str(code) for code in self.codes)
        return Term("outcome", f"{self.status} {error}{suberror} {codes}".strip())

    def token(self, name="access_token"):
        if name not in self.body:
            raise NotObserved(f"the response has no {name}", self.outcome)
        return self.body[name]


class Page:
    """Where the authorize endpoint sent the browser, or which page it showed."""

    def __init__(self, outcome, parameters=()):
        self.outcome = Term("outcome", outcome)
        self.parameters = list(parameters)

    def get(self, name):
        return dict(self.parameters).get(name)

    @classmethod
    def of_address(cls, address):
        """Reads the parameters of an address at the redirect URI of the client."""
        parts = urllib.parse.urlsplit(address)
        parameters = urllib.parse.parse_qsl(parts.query or parts.fragment, keep_blank_values=True)
        values = dict(parameters)
        if "error" not in values:
            return cls("redirect with a code" if "code" in values else "redirect without a code", parameters)
        code = re.search(r"AADSTS(\d+)", values.get("error_description", ""))
        return cls(" ".join(["redirect", values["error"], *([code[1]] if code else [])]), parameters)

    @classmethod
    def of_response(cls, response):
        text = html.unescape(response.text)
        if UNMODELLED in text:
            raise NotAvailable("the emulator does not have this feature")
        location = response.headers.get("Location", "")
        if location:
            if urllib.parse.urlsplit(location).hostname in ("localhost", LOOPBACK):
                return cls.of_address(location)
            return cls("redirect to another page of the service")
        code = re.search(r'AADSTS(\d{4,})|"sErrorCode"\s*:\s*"(\d{4,})"', text)
        return cls(f"page {code[1] or code[2]}" if code else "page without an error")


class Service:
    """The endpoints of one tenant, of Entra ID or of the emulator."""

    def __init__(self, base, tenant, capture, is_emulator, say=print):
        self.base = base
        self.tenant = tenant
        self.is_emulator = is_emulator
        self.errors = {}
        self._capture = capture
        self._say = say

    def url(self, path):
        return f"{self.base}/{self.tenant}/{path}"

    def send(self, method, url, session=None, **options):
        """Sends one request without following a redirect, and waits when the service asks for it.

        A refusal because of load, a failure of the service, or a lost connection raises
        Unanswered, because it says nothing about the behaviour that the request asks for.
        """
        for attempt in range(RETRIES + 1):
            try:
                response = self._exchange(session or Session(), method, url, **options)
            except requests.RequestException as error:
                self._capture.write({"method": method, "url": url, "failure": str(error)})
                can_pass = isinstance(error, TRANSIENT) and not isinstance(error, PERMANENT)
                kind = Unanswered if can_pass else Unreachable
                raise kind(f"a request failed with {type(error).__name__}") from error
            self._record(method, url, options, response)
            if response.status_code not in (429, 503):
                break
            seconds = requested_pause(response)
            if attempt == RETRIES:
                break
            if seconds > LONGEST_WAIT_SECONDS:
                self._say(f"the service asks for a pause of {seconds} s, which is longer than a check waits")
                break
            announce_pause(self._say, "the service", seconds, attempt + 2, RETRIES + 1)
            time.sleep(seconds)
        if response.status_code == 429 or response.status_code >= 500:
            raise Unanswered(f"the service answered with {response.status_code}")
        return response

    def note(self, entry):
        """Puts something that did not come with a request of this program among the raw answers."""
        self._capture.write(entry)

    def _exchange(self, session, method, url, **options):
        return session.request(method, url, allow_redirects=False, **options)

    def _record(self, method, url, options, response):
        fields = {**options.get("data", {}), **options.get("params", {})}
        self._capture.write(
            {
                "method": method,
                "url": url,
                "fields": {k: "(left out)" if k in CREDENTIALS else v for k, v in fields.items()},
                "status": response.status_code,
                "headers": dict(response.headers),
                "body": response.text,
            }
        )

    def token(self, form, **options):
        """Asks for a token. A field that is None is left out."""
        data = {name: value for name, value in form.items() if value is not None}
        reply = Reply(self.send("POST", self.url("oauth2/v2.0/token"), data=data, **options))
        if self.is_emulator and reply.message.startswith(UNMODELLED):
            raise NotAvailable("the emulator does not have this feature")
        for code in reply.codes:
            if isinstance(code, int):
                self.errors.setdefault(code, reply)
        return reply

    def page(self, path, parameters, session=None):
        """Opens an address as a browser does. A parameter that is None is left out."""
        parameters = {name: value for name, value in parameters.items() if value is not None}
        return Page.of_response(self.send("GET", self.url(path), session, params=parameters))
