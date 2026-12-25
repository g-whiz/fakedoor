"""What every check works with: the service, the registered applications, and shared tokens."""

import base64
import contextlib
import hashlib
import secrets
import time
import uuid

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .provision import APIS, REDIRECT
from .state import object_name
from .wire import Missing, NotObserved, Unreachable, claims

OBO = "urn:ietf:params:oauth:grant-type:jwt-bearer"
READY_SECONDS = 300
PAUSE_SECONDS = 5
CLOCK_TOLERANCE_SECONDS = 10
SHORTEST_OTHER_VALUE = 6
PRIVATE_CLAIMS = {
    "email": "user-email",
    "family_name": "user-family-name",
    "given_name": "user-given-name",
    "ipaddr": "user-address",
    "login_hint": "login-hint",
    "name": "user-name",
    "oid": "object-id",
    "preferred_username": "user-principal-name",
    "sid": "session-id",
    "sub": "subject",
    "unique_name": "user-principal-name",
    "upn": "user-principal-name",
}
STRUCTURAL_CLAIMS = {"acr", "amr", "appidacr", "aud", "azpacr", "idp", "idtyp", "iss", "roles", "scp", "ver", "xms_cc"}


class Context:
    def __init__(self, service, state, sanitizer, browser, say=print):
        self.service = service
        self.apps = state["apps"]
        self.users = state["users"]
        self.grants = {(e["client"], e["resource"]) for e in state["objects"] if e["kind"] == "grant"}
        self._say = say
        self.browser = browser
        self.first_verifier = None
        self.sanitizer = sanitizer
        self._certificate = x509.load_pem_x509_certificate(state["certificate"]["pem"].encode())
        self._key = state["certificate"]["key"]
        self._kept = {}
        self._register(state)

    def _register(self, state):
        known = self.sanitizer
        known.name("tenant-id", self.service.tenant)
        known.name("tenant-name", state["tenant"]["name"])
        for word in state["tenant"]["name"].split():
            known.learn("tenant-name", word)
        for index, domain in enumerate(state["tenant"]["domains"], start=1):
            known.name(f"tenant-domain-{index}", domain)
            for label in domain.split("."):
                known.learn("tenant-label", label)
        known.name("base", self.service.base)
        for role, app in self.apps.items():
            known.name(role, app["appId"])
            known.learn(f"{role}-principal", app["principal"])
            known.learn(f"{role}-secret", app["secret"])
            known.learn(f"{role}-name", object_name(state["run"], role))
        for index, user in enumerate(self.users, start=1):
            known.learn(f"test-user-{index}-id", user["id"])
            known.learn(f"test-user-{index}-principal", user["principal"])
            known.learn(f"test-user-{index}-password", user["password"])

    def keep(self, name, function):
        """Runs a step once. A step that failed fails again without a repetition."""
        if name not in self._kept:
            try:
                self._kept[name] = function()
            except Missing as reason:
                self._kept[name] = reason
        if isinstance(self._kept[name], Exception):
            raise self._kept[name]
        return self._kept[name]

    def scope(self, api, name):
        return f"api://{self.apps[api]['appId']}/{name}"

    def credential(self, app):
        return {"client_id": self.apps[app]["appId"], "client_secret": self.apps[app]["secret"]}

    def learn_token(self, token):
        """Makes the personal claims of a token known, so that no report shows them."""
        found = claims(token)
        for name, value in found.items():
            if name in STRUCTURAL_CLAIMS:
                continue
            for item in value if isinstance(value, list) else [value]:
                if not isinstance(item, str) or (name not in PRIVATE_CLAIMS and len(item) < SHORTEST_OTHER_VALUE):
                    continue
                placeholder = PRIVATE_CLAIMS.get(name, "claim-value")
                self.sanitizer.learn(placeholder, item)
                if name in ("name", "family_name", "given_name"):
                    for word in item.split():
                        self.sanitizer.learn(placeholder, word)
        return found

    def request(self, form, **options):
        """Sends a token request, and makes what the answer holds known."""
        reply = self.service.token(form, **options)
        for name in ("access_token", "id_token"):
            with contextlib.suppress(NotObserved):
                self.learn_token(reply.body.get(name))
        for name in ("access_token", "id_token", "refresh_token", "client_info"):
            self.sanitizer.learn(name.replace("_", "-"), reply.body.get(name))
        return reply

    def app_only(self, client="web", api="api-a", **changes):
        form = {"grant_type": "client_credentials", "scope": self.scope(api, ".default"), **self.credential(client)}
        return self.request(form | changes)

    def assertion(self, headers=None, algorithm="PS256", **changes):
        """Signs a client assertion of the web client. A claim that is None is left out."""
        now = int(time.time())
        client = self.apps["web"]["appId"]
        payload = {
            "aud": self.service.url("oauth2/v2.0/token"),
            "iss": client,
            "sub": client,
            "jti": str(uuid.uuid4()),
            "iat": now,
            "nbf": now,
            "exp": now + 600,
        }
        payload = {k: v for k, v in (payload | changes).items() if v is not None}
        headers = {"x5t#S256": self.thumbprint(hashes.SHA256())} if headers is None else headers
        return jwt.encode(payload, self._key, algorithm=algorithm, headers=headers)

    def thumbprint(self, algorithm):
        return base64.urlsafe_b64encode(self._certificate.fingerprint(algorithm)).rstrip(b"=").decode()

    def with_assertion(self, assertion):
        kind = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        return self.app_only(client_secret=None, client_assertion=assertion, client_assertion_type=kind)

    def wait_until_ready(self):
        """Waits until the service knows every secret, and for a while until it knows the rest of the setup.

        A certificate or a role that stays unknown is left to the checks, because the
        refusal can be the behaviour that they look for. So is a failed request for them.
        """
        self._say(f"waiting until the service knows the new objects, for up to {READY_SECONDS} s")
        end = time.monotonic() + READY_SECONDS
        for client, api in zip(("web", *APIS), (*APIS, "api-a"), strict=True):
            reply = self._repeat(lambda c=client, a=api: self.app_only(c, a), self._is_token, end)
            if not self._is_token(reply):
                raise NotObserved(f"the secret of {client} is not accepted. Run the teardown and the setup again", reply.outcome)
        steps = [(self.app_only, self._has_role)]
        if not self._clock_distance(reply):
            steps.append((lambda: self.with_assertion(self.assertion()), self._knows_certificate))
        for step, is_done in steps:
            try:
                self._repeat(step, is_done, end)
            except NotObserved as reason:
                self._say(f"{reason}. The checks start all the same")
        self.service.errors.clear()

    def _repeat(self, step, is_done, end):
        """Repeats a step until it succeeds twice in a row, because the parts of the service learn at different times.

        A request that failed is repeated too, unless that cannot help. Its failure is raised when the time is up.
        """
        done, said = 0, None
        while True:
            try:
                reply = step()
                done = done + 1 if is_done(reply) else 0
            except NotObserved as reason:
                if isinstance(reason, Unreachable) or time.monotonic() > end:
                    raise
                if said != reason.text:
                    self._say(f"{reason}. Trying again")
                done, said = 0, reason.text
                time.sleep(PAUSE_SECONDS)
                continue
            if done == 2 or time.monotonic() > end:
                return reply
            if not done:
                time.sleep(PAUSE_SECONDS)

    @staticmethod
    def _is_token(reply):
        return reply.outcome == "token"

    def _has_role(self, reply):
        return self._is_token(reply) and "roles" in claims(reply.token())

    def _knows_certificate(self, reply):
        if self._is_token(reply):
            return True
        by_sha1 = {"x5t": self.thumbprint(hashes.SHA1())}
        return self._is_token(self.with_assertion(self.assertion(by_sha1, "RS256")))

    @staticmethod
    def _clock_distance(reply):
        """How far this computer is ahead of the service in seconds, or 0 if that is little or the answer has no date."""
        distance = 0 if reply.date is None else round(time.time() - reply.date)
        return distance if abs(distance) > CLOCK_TOLERANCE_SECONDS else 0

    def require_same_clock(self, reply):
        """Raises NotObserved if the times of a client assertion would mean something else to the service."""
        if distance := self._clock_distance(reply):
            raise NotObserved(f"the clock of this computer differs from the service by {distance} s. Correct it, and run this again")

    def sign_in(self):
        """The one interactive sign-in, and the redemption of its code."""
        return self.keep("sign-in", self._sign_in)

    def _sign_in(self):
        scope = f"{self.scope('api-a', 'read')} openid profile offline_access"
        page, verifier = self.authorize(self._invitation(), scope, prompt="select_account")
        if page.outcome != "redirect with a code":
            raise NotObserved("the sign-in gave no code", page.outcome)
        reply = self.redeem(page, verifier)
        if reply.outcome != "token":
            raise NotObserved("the code of the sign-in gave no token", reply.outcome)
        self.first_verifier = verifier
        return page, reply

    def _invitation(self):
        user = self.users[0]
        return (
            "Sign in. Open this address and the five that follow in one new private window, so that the session of\n"
            "the administrator does not change the answers.\n"
            "Use the test user of the setup, so that no account of a person is involved:\n"
            f"  name:     {user['principal']}\n  password: {user['password']}\n"
            "The password works until the teardown, so do not record or share this terminal.\n"
            "Any other account of the tenant works too.\n"
            "A new tenant probably asks this user to register Microsoft Authenticator. That needs a phone with the app,\n"
            "and it may not be possible to skip it."
        )

    def authorize(self, purpose, scope, **changes):
        """Opens an authorize request in the browser. Returns the page and the verifier."""
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        parameters = {
            "client_id": self.apps["web"]["appId"],
            "response_type": "code",
            "redirect_uri": REDIRECT,
            "scope": scope,
            "state": secrets.token_urlsafe(8),
            "nonce": secrets.token_urlsafe(8),
            "client_info": "1",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        page = self.browser.open(purpose, "oauth2/v2.0/authorize", parameters | changes)
        for name, value in page.parameters:
            if name in ("code", "client_info", "session_state", "state"):
                self.sanitizer.learn(name.replace("_", "-"), value)
        return page, verifier

    def redeem(self, page, verifier):
        form = {
            "grant_type": "authorization_code",
            "code": page.get("code"),
            "redirect_uri": REDIRECT,
            "code_verifier": verifier,
            "client_info": "1",
            **self.credential("web"),
        }
        return self.request(form)

    def refresh(self, scope, token=None):
        token = token or self.sign_in()[1].token("refresh_token")
        form = {"grant_type": "refresh_token", "refresh_token": token, "scope": scope, **self.credential("web")}
        return self.request(form)

    def on_behalf_of(self, client, assertion, scope, **changes):
        form = {
            "grant_type": OBO,
            "requested_token_use": "on_behalf_of",
            "assertion": assertion,
            "scope": scope,
            **self.credential(client),
        }
        return self.request(form | changes)
