"""A browser without scripts, which a person uses to sign in."""

import html.parser
import urllib.parse

import requests


class _Page(html.parser.HTMLParser):
    """The form of a page, with its hidden fields, its accounts, and its buttons."""

    def __init__(self, text):
        super().__init__()
        self.action = None
        self.hidden = {}
        self.accounts = {}
        self.buttons = set()
        self._label = None
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "form":
            self.action = attributes["action"]
        elif tag == "input" and attributes["type"] == "hidden":
            self.hidden[attributes["name"]] = attributes["value"]
        elif tag == "label":
            self._label = attributes["for"].removeprefix("user-")
        elif tag == "button" and "value" in attributes:
            self.buttons.add(attributes["value"])

    def handle_data(self, data):
        if self._label:
            self.accounts[data] = self._label
            self._label = None


class Browser:
    def __init__(self):
        self._session = requests.Session()
        self._response = None

    @property
    def cookies(self):
        return [cookie.value for cookie in self._session.cookies]

    def open(self, address):
        self._response = self._session.get(address, allow_redirects=False, timeout=10)
        self._response.raise_for_status()
        return self

    def press(self, button, account=None):
        page = _Page(self._response.text)
        assert button in page.buttons, self._response.text
        fields = {**page.hidden, "action": button}
        if account:
            fields["user"] = next((user for label, user in page.accounts.items() if account in label), None)
            assert fields["user"], self._response.text
        address = urllib.parse.urljoin(self._response.url, page.action)
        self._response = self._session.post(address, data=fields, allow_redirects=False, timeout=10)
        self._response.raise_for_status()
        return self

    def response_to(self, redirect_uri):
        """What the application receives at its redirect URI, in either form."""
        if self._response.status_code == 302:
            address, _, query = self._response.headers["Location"].partition("?")
            assert address == redirect_uri
            return dict(urllib.parse.parse_qsl(query.removesuffix("#"), strict_parsing=True))
        page = _Page(self._response.text)
        assert page.action == redirect_uri, self._response.text
        return page.hidden
