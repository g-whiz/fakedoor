"""The browser of the owner, and the one that stands in for it with the emulator."""

import logging
import re
import readline  # noqa: F401  Without it, a terminal cuts a pasted address at 4,096 characters.
import secrets
import urllib.parse
import warnings

import msal

from .wire import Missing, NotObserved, Page, Session

ATTEMPTS = 3
UNKNOWN_TENANT = "AADSTS90002"
SETUP_REDIRECT = "http://localhost"
SETUP_SCOPES = [
    "https://graph.microsoft.com/Application.ReadWrite.All",
    "https://graph.microsoft.com/DelegatedPermissionGrant.ReadWrite.All",
    "https://graph.microsoft.com/User.Read",
    "https://graph.microsoft.com/User.ReadWrite.All",
]
UNUSABLE_ANSWER = (msal.exceptions.MsalError, RuntimeError, ValueError, LookupError, TypeError, AttributeError)


def read_line(prompt):
    return input(prompt).strip()


def pasted(answer):
    """The address without the quotation marks around it, and with the scheme that some browsers hide."""
    answer = answer.strip("\"'<> ")
    return f"http://{answer}" if answer.lower().startswith(("localhost", "127.0.0.1")) else answer


def _place(address):
    try:
        parts = urllib.parse.urlsplit(address)
        return parts.scheme.lower(), (parts.hostname or "").lower(), parts.port, parts.path
    except ValueError:
        return None


class OwnerBrowser:
    """Shows an address, and takes back the one that the browser ended at.

    Nothing has to listen at the redirect URI, so the browser can run on
    another computer than this program.
    """

    def __init__(self, service, ask=read_line, say=print):
        self._service = service
        self._ask = ask
        self._say = say

    def open(self, purpose, path, parameters):
        parameters = {name: value for name, value in parameters.items() if value is not None}
        address = f"{self._service.url(path)}?{urllib.parse.urlencode(parameters)}"
        target = parameters.get("redirect_uri") or parameters.get("post_logout_redirect_uri")
        self._say(f"\n{purpose}\nOpen this address in the browser:\n\n{address}\n")
        for _ in range(ATTEMPTS):
            answer = self._answer(
                "If the browser ends at an address that starts with http://localhost, paste the whole address,\n"
                "even when the page itself cannot be reached. If a page shows an AADSTS error, type its number.\n"
                "Press Enter alone to skip this step: "
            )
            if not answer:
                raise NotObserved("the step was skipped")
            if code := re.match(r"aadsts\s*(\d{4,7})\b|(\d{4,7})$", answer, re.IGNORECASE):
                return Page(f"page {code[1] or code[2]}")
            answer = pasted(answer)
            if _place(answer) != _place(target):
                self._say(f"That address does not start with {target}. Copy the address from the address bar of the browser.")
                continue
            self._service.note({"purpose": purpose, "address": answer})
            page = Page.of_address(answer)
            state = page.get("state")
            if state == parameters.get("state") or (state is None and self._is_confirmed()):
                return page
            self._say("That address is the answer to another request. Open the address above, and paste where it ends.")
        raise NotObserved("no answer to this request was given")

    def _is_confirmed(self):
        question = "The address has no state. Type yes if the browser ended there after the address above: "
        return self._answer(question).lower() == "yes"

    def _answer(self, question):
        try:
            return self._ask(question)
        except EOFError:
            raise NotObserved("the input ended before the answer") from None


class EmulatorBrowser:
    """A client with cookies, for the emulator that signs its user in without a page."""

    def __init__(self, service):
        self._service = service
        self._session = Session()

    def open(self, purpose, path, parameters):
        return self._service.page(path, parameters, self._session)


def graph_token(authority, tenant, client_id, ask=read_line, say=print, scopes=None, instance_discovery=None):
    """Signs an administrator in, and returns a token that only this process holds.

    No refresh token is requested, so the access ends with the token.
    """
    try:
        app = msal.PublicClientApplication(
            client_id,
            authority=authority,
            instance_discovery=instance_discovery,
            exclude_scopes=["offline_access"],
            http_client=Session(),
        )
    except ValueError as error:
        cause = str(error.__context__ or error)
        if UNKNOWN_TENANT in cause:
            raise Missing(f"no tenant has the ID {tenant}. Copy the tenant ID from the overview page of Entra ID") from None
        raise Missing(
            f"the settings of tenant {tenant} could not be read. Check the tenant ID, and the proxy if there is one: {cause}"
        ) from None
    with warnings.catch_warnings():
        # MSAL recommends form_post, which would hide the code from the person who has to paste it.
        warnings.filterwarnings("ignore", message="response_mode='form_post' is recommended")
        flow = app.initiate_auth_code_flow(
            scopes or SETUP_SCOPES, redirect_uri=SETUP_REDIRECT, prompt="select_account", state=secrets.token_urlsafe(16)
        )
    if "auth_uri" not in flow:
        raise Missing(f"the sign-in could not start: {flow.get('error_description', 'no reason was given')}")
    say(
        f"\nOpen this address in a browser, and sign in as an administrator of the tenant:\n\n{flow['auth_uri']}\n\n"
        "The browser may ask for consent. If it does, accept, and do not tick 'Consent on behalf of your organization'.\n"
        "It then ends at an address that starts with http://localhost, and says that it cannot be reached.\n"
        "If a page shows an error instead, press Ctrl-C.\n"
        "- AADSTS50011: the redirect URI is missing. Open your application in App registrations, Authentication, and add\n"
        "  http://localhost for the platform 'Mobile and desktop applications'.\n"
        "- Another error: compare --client with the application (client) ID of your application."
    )
    answer = ""
    for _ in range(ATTEMPTS):
        answer = pasted(ask("Paste that whole address soon, because the code in it expires: "))
        if answer:
            break
        say("Nothing was pasted.")
    if not answer:
        raise Missing("no address was pasted, so nothing was changed")
    try:
        parameters = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(answer).query))
    except ValueError:
        parameters = {}
    if parameters.get("state") != flow["state"] or not parameters.keys() & {"code", "error"}:
        raise Missing("the pasted address does not belong to this sign-in, so nothing was changed")
    logger = logging.getLogger("msal")
    level = logger.level
    logger.setLevel(logging.CRITICAL)
    try:
        result = app.acquire_token_by_auth_code_flow(flow, parameters)
        token = result.get("access_token")
        home = result["id_token_claims"]["tid"].lower() if token else None
    except UNUSABLE_ANSWER as error:
        raise Missing(
            "the token endpoint gave an answer that cannot be used. Check the proxy if there is one, or try again later"
        ) from error
    finally:
        logger.setLevel(level)
    if not token:
        raise Missing(f"the sign-in failed: {result.get('error_description', result.get('error', 'no reason was given'))}")
    if home != tenant.lower():
        raise Missing("the signed-in account belongs to another tenant")
    return token
