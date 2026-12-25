"""Checks that need no browser and no signed-in user."""

import base64
import math
import time
import urllib.parse
import uuid

from cryptography.hazmat.primitives import hashes

from .context import Context
from .provision import REDIRECT, REDIRECT_BY_ADDRESS
from .report import RECORD_ONLY, attempt, behaviour
from .vocabulary import Term, term, terms
from .wire import Missing, NotObserved, Reply, claims, header

CHECKS = []
DAY = 24 * 3600
AUTHORIZE = "oauth2/v2.0/authorize"


def number(held, name):
    """The number with that name, or a term for what is there in its place."""
    value = held.get(name)
    if value is None:
        return term("result", None)
    is_number = (isinstance(value, int) and not isinstance(value, bool)) or (isinstance(value, float) and math.isfinite(value))
    return value if is_number else term("result", "no number")


def computed(function, *values):
    """The result for numbers, or else the first value that is none, because that is the observation."""
    return next((value for value in values if isinstance(value, Term | Missing)), None) or function(*values)


def field_names(value):
    if isinstance(value, dict):
        return terms("field name", sorted(value))
    return term("result", None if value is None else "no object")


def times(reply):
    """How the times of an access token relate to its response."""
    found = claims(reply.token())
    iat, nbf, exp = (number(found, name) for name in ("iat", "nbf", "exp"))
    lifetime, extended = (number(reply.body, name) for name in ("expires_in", "ext_expires_in"))
    date = NotObserved("the response has no Date header") if reply.date is None else reply.date
    age = computed(lambda sent, issued: round(sent - issued), date, iat)
    return {
        "iat is 290 to 310 s before the response": computed(lambda seconds: 290 <= seconds <= 310, age),
        "seconds from iat to the response": age,
        "nbf minus iat": computed(lambda start, issued: start - issued, nbf, iat),
        "exp minus iat minus expires_in": computed(lambda end, issued, seconds: end - issued - seconds, exp, iat, lifetime),
        "ext_expires_in equals expires_in": computed(lambda first, second: first == second, extended, lifetime),
        "expires_in is from 3,599 to 5,400": computed(lambda seconds: 3599 <= seconds <= 5400, lifetime),
    }


def token_header(token):
    return terms("name in the header of a token", header(token))


def same(first, second, name, other=None):
    """Whether two tokens agree on a claim. A claim that one of them lacks is `absent`."""
    other = other or name
    if name not in first or other not in second:
        return term("result", None)
    return first[name] == second[other]


TIMES = {
    "iat is 290 to 310 s before the response": True,
    "seconds from iat to the response": RECORD_ONLY,
    "nbf minus iat": 0,
    "exp minus iat minus expires_in": 300,
    "ext_expires_in equals expires_in": True,
    "expires_in is from 3,599 to 5,400": True,
}


@behaviour(
    CHECKS,
    "app-only-token-2.0",
    "What does an app-only token of version 2.0 hold, and how do its times relate to the response?",
    {
        "response fields": ["token_type", "expires_in", "ext_expires_in", "access_token"],
        "header fields": ["typ", "alg", "kid"],
        "claims": sorted("aio aud azp azpacr exp iat idtyp iss nbf oid rh roles sub tid uti ver".split()),
        "iss": "{base}/{tenant-id}/v2.0",
        "aud": "{api-a}",
        "sub equals oid": True,
        **TIMES,
    },
)
def app_only_2(context: Context):
    reply = context.app_only()
    token = reply.token()
    yield {"response fields": terms("field name", reply.body)}
    found = claims(token)
    yield {
        "header fields": token_header(reply.token()),
        "claims": terms("claim name", sorted(found)),
        "iss": term("issuer", found.get("iss")),
        "aud": term("audience", found.get("aud")),
        "sub equals oid": same(found, found, "sub", "oid"),
        **times(reply),
    }


@behaviour(
    CHECKS,
    "app-only-token-1.0",
    "What does an app-only token of version 1.0 hold?",
    {
        "header fields": ["typ", "alg", "x5t", "kid"],
        "claims": sorted("aio appid appidacr aud exp iat idp idtyp iss nbf oid rh sub tid uti ver".split()),
        "iss": "https://sts.windows.net/{tenant-id}/",
        "aud, for a scope with the Application ID URI": "api://{api-b}",
        "aud, for a scope with the client ID": "{api-b}",
        **TIMES,
    },
)
def app_only_1(context: Context):
    reply = context.app_only(api="api-b")
    by_id = attempt(lambda: claims(context.app_only(scope=f"{context.apps['api-b']['appId']}/.default").token()))
    yield {
        "aud, for a scope with the client ID": by_id if isinstance(by_id, Missing) else term("audience", by_id.get("aud")),
    }
    found = claims(reply.token())
    yield {
        "header fields": token_header(reply.token()),
        "claims": terms("claim name", sorted(found)),
        "iss": term("issuer", found.get("iss")),
        "aud, for a scope with the Application ID URI": term("audience", found.get("aud")),
        **times(reply),
    }


NOT_IN_TIME = "401 invalid_client 700024"
WRONG_AUDIENCE = "401 invalid_client 700023"


@behaviour(
    CHECKS,
    "client-assertion",
    "Which client assertions are accepted?",
    {
        "PS256 with x5t#S256": "token",
        "RS256 with x5t": "token",
        "the thumbprint in kid alone": "token",
        "no thumbprint": "401 invalid_client 5002723",
        "sent twice, the second time": "token",
        "without iat and jti": "token",
        "without nbf": "token",
        "exp in 2 days": "token",
        "expired 30 s ago": NOT_IN_TIME,
        "expired 240 s ago": NOT_IN_TIME,
        "expired 600 s ago": NOT_IN_TIME,
        "nbf in 240 s": "token",
        "nbf in 600 s": NOT_IN_TIME,
        "aud with a domain of the tenant": "token",
        "aud is the issuer": WRONG_AUDIENCE,
        "aud is the token endpoint of version 1.0": WRONG_AUDIENCE,
        "aud is the token endpoint of common": WRONG_AUDIENCE,
        "aud has a trailing slash": WRONG_AUDIENCE,
        "aud is a list with the token endpoint": WRONG_AUDIENCE,
        "iss is another application": "401 invalid_client 700021",
    },
)
def client_assertion(context: Context):
    service, now = context.service, int(time.time())
    sha1, sha256 = context.thumbprint(hashes.SHA1()), context.thumbprint(hashes.SHA256())
    endpoint = service.url("oauth2/v2.0/token")
    domain = context.sanitizer.fill("{tenant-domain-1}")
    repeated = context.assertion()
    context.require_same_clock(context.with_assertion(repeated))
    past = {"iat": now - DAY, "nbf": now - DAY}
    assertions = {
        "PS256 with x5t#S256": context.assertion(),
        "RS256 with x5t": context.assertion({"x5t": sha1}, "RS256"),
        "the thumbprint in kid alone": context.assertion({"kid": sha256}),
        "no thumbprint": context.assertion({}),
        "sent twice, the second time": repeated,
        "without iat and jti": context.assertion(iat=None, jti=None),
        "without nbf": context.assertion(nbf=None),
        "exp in 2 days": context.assertion(exp=now + 2 * DAY),
        "expired 30 s ago": context.assertion(**past, exp=now - 30),
        "expired 240 s ago": context.assertion(**past, exp=now - 240),
        "expired 600 s ago": context.assertion(**past, exp=now - 600),
        "nbf in 240 s": context.assertion(nbf=now + 240, exp=now + 1200),
        "nbf in 600 s": context.assertion(nbf=now + 600, exp=now + 1200),
        "aud with a domain of the tenant": context.assertion(aud=f"{service.base}/{domain}/oauth2/v2.0/token"),
        "aud is the issuer": context.assertion(aud=service.url("v2.0")),
        "aud is the token endpoint of version 1.0": context.assertion(aud=service.url("oauth2/token")),
        "aud is the token endpoint of common": context.assertion(aud=f"{service.base}/common/oauth2/v2.0/token"),
        "aud has a trailing slash": context.assertion(aud=f"{endpoint}/"),
        "aud is a list with the token endpoint": context.assertion(aud=[endpoint]),
        "iss is another application": context.assertion(iss=str(uuid.uuid4())),
    }
    return {fact: attempt(lambda a=assertion: context.with_assertion(a).outcome) for fact, assertion in assertions.items()}


ABSENT = "400 invalid_request 900144"


@behaviour(
    CHECKS,
    "token-request-errors",
    "Which error does a wrong or incomplete token request give?",
    {
        "client_id absent": ABSENT,
        "secret absent, client credentials": "401 invalid_client 7000216",
        "secret absent, code of three letters": "400 invalid_grant 9002313",
        "secret absent, code absent": ABSENT,
        "secret wrong": "401 invalid_client 7000215",
        "scope absent, client credentials": "400 invalid_request 90014",
        "scope without .default": "400 invalid_scope 1002012",
        "scope with two resources": "400 invalid_scope 70011",
        "scope with an unknown resource": "400 invalid_resource 500011",
        "scope with OIDC scopes besides .default": "token",
        "parameter resource": "400 invalid_request 901002",
        "scope sent twice": "400 invalid_grant 9002313",
        "secret in HTTP Basic": "token",
        "code absent": ABSENT,
        "code of three letters": "400 invalid_grant 9002313",
        "code absent, and secret wrong": "401 invalid_client 7000215",
        "redirect_uri absent, with a code of three letters": "400 invalid_grant 9002313",
        "code with an Origin header": "400 invalid_grant 9002313",
        "refresh_token absent": ABSENT,
        "refresh_token of three letters": "400 invalid_grant 70000",
    },
)
def token_request_errors(context: Context):
    code = {"grant_type": "authorization_code", "scope": None, "redirect_uri": REDIRECT, "code": "abc"}
    refresh = {"grant_type": "refresh_token", "scope": None}
    credential = context.credential("web")
    secret = urllib.parse.quote(credential["client_secret"], safe="")
    basic = base64.b64encode(f"{credential['client_id']}:{secret}".encode())
    default, other = context.scope("api-a", ".default"), context.scope("api-b", ".default")
    changes = {
        "client_id absent": {"client_id": None},
        "secret absent, client credentials": {"client_secret": None},
        "secret absent, code of three letters": {**code, "client_secret": None},
        "secret absent, code absent": {**code, "code": None, "client_secret": None},
        "secret wrong": {"client_secret": "wrong"},
        "scope absent, client credentials": {"scope": None},
        "scope without .default": {"scope": context.scope("api-a", "read")},
        "scope with two resources": {"scope": f"{default} {other}"},
        "scope with an unknown resource": {"scope": f"api://{uuid.uuid4()}/.default"},
        "scope with OIDC scopes besides .default": {"scope": f"{default} openid profile offline_access"},
        "parameter resource": {"resource": context.apps["api-a"]["appId"]},
        "scope sent twice": {"scope": [default, default]},
        "code absent": {**code, "code": None},
        "code of three letters": code,
        "code absent, and secret wrong": {**code, "code": None, "client_secret": "wrong"},
        "redirect_uri absent, with a code of three letters": {**code, "redirect_uri": None},
        "refresh_token absent": refresh,
        "refresh_token of three letters": {**refresh, "refresh_token": "abc"},
    }
    found = {fact: attempt(lambda c=change: context.app_only(**c).outcome) for fact, change in changes.items()}
    form = {"grant_type": "client_credentials", "scope": default}
    headers = {"Authorization": f"Basic {basic.decode()}"}
    found["secret in HTTP Basic"] = attempt(lambda: context.request(form, headers=headers).outcome)
    given, origin = {**credential, **code}, {"Origin": "https://app.example"}
    found["code with an Origin header"] = attempt(lambda: context.request(given, headers=origin).outcome)
    return found


@behaviour(
    CHECKS,
    "on-behalf-of-request-errors",
    "Which error does an On-Behalf-Of request without a user give?",
    {
        "assertion absent": ABSENT,
        "assertion is no token": "400 invalid_request 50027",
        "assertion of an application": "400 unauthorized_client 7000114",
        "requested_token_use absent": ABSENT,
        "requested_token_use wrong": "400 invalid_request 90023",
        "scope absent": "400 invalid_request 90014",
    },
)
def on_behalf_of_request_errors(context: Context):
    assertion = context.app_only().token()
    good = {"assertion": assertion, "scope": context.scope("api-b", "read")}
    changes = {
        "assertion absent": {"assertion": None},
        "assertion is no token": {"assertion": "abc"},
        "assertion of an application": {},
        "requested_token_use absent": {"requested_token_use": None},
        "requested_token_use wrong": {"requested_token_use": "wrong"},
        "scope absent": {"scope": None},
    }
    return {fact: attempt(lambda c=change: context.on_behalf_of("api-a", **good | c).outcome) for fact, change in changes.items()}


NO_SESSION = "redirect login_required 50058"
NO_SESSION_PAGE = "page 50058"


@behaviour(
    CHECKS,
    "authorize-errors",
    "Which errors of an authorize request without a session redirect, and which show a page?",
    {
        "nothing wrong": "page without an error",
        "prompt=none": NO_SESSION,
        "client_id absent": "page 900144",
        "response_type absent": "redirect invalid_request 900144",
        "response_type wrong": "redirect unsupported_response_type 700051",
        "response_mode wrong": "redirect invalid_request 90023",
        "scope absent": "redirect invalid_request 900144",
        "scope unknown": "redirect invalid_scope 70011",
        "scope of an unknown resource": "redirect invalid_resource 500011",
        "prompt wrong": "redirect invalid_request 90023",
        "max_age not a number": "redirect invalid_request 90023",
        "code_challenge too short": "redirect invalid_request 501491",
        "code_challenge_method wrong": "redirect invalid_request 50149",
        "claims not JSON": "redirect invalid_grant 9002313",
        "order of the parameters of an error": ["error", "error_description", "state"],
    },
)
def authorize_errors(context: Context):
    good = _authorize_request(context)
    changes = {
        "nothing wrong": {},
        "prompt=none": {"prompt": "none"},
        "client_id absent": {"client_id": None},
        "response_type absent": {"response_type": None},
        "response_type wrong": {"response_type": "wrong"},
        "response_mode wrong": {"response_mode": "wrong"},
        "scope absent": {"scope": None},
        "scope unknown": {"scope": context.scope("api-a", "unknown")},
        "scope of an unknown resource": {"scope": f"api://{uuid.uuid4()}/read"},
        "prompt wrong": {"prompt": "wrong"},
        "max_age not a number": {"max_age": "wrong"},
        "code_challenge too short": {"code_challenge": "short", "code_challenge_method": "S256"},
        "code_challenge_method wrong": {"code_challenge": "a" * 43, "code_challenge_method": "wrong"},
        "claims not JSON": {"claims": "wrong"},
    }
    pages = {fact: attempt(context.service.page, AUTHORIZE, good | change) for fact, change in changes.items()}
    found = {fact: page if isinstance(page, Missing) else page.outcome for fact, page in pages.items()}
    silent = pages["prompt=none"]
    order = silent if isinstance(silent, Missing) else terms("parameter name", [name for name, _ in silent.parameters])
    return found | {"order of the parameters of an error": order}


@behaviour(
    CHECKS,
    "redirect-uri-matching",
    "Which redirect URIs match a registered one? With prompt=none, only a match redirects.",
    {
        "as registered": NO_SESSION,
        "localhost with another port": NO_SESSION,
        "127.0.0.1 as registered": NO_SESSION,
        "127.0.0.1 with another port": NO_SESSION_PAGE,
        "path in capitals": NO_SESSION_PAGE,
        "host in capitals": NO_SESSION_PAGE,
        "scheme in capitals": NO_SESSION_PAGE,
        "trailing slash": NO_SESSION_PAGE,
        "additional query": NO_SESSION_PAGE,
        "redirect_uri absent": NO_SESSION,
    },
)
def redirect_uri_matching(context: Context):
    addresses = {
        "as registered": REDIRECT,
        "localhost with another port": REDIRECT.replace("8400", "8401"),
        "127.0.0.1 as registered": REDIRECT_BY_ADDRESS,
        "127.0.0.1 with another port": REDIRECT_BY_ADDRESS.replace("8400", "8401"),
        "path in capitals": REDIRECT.replace("callback", "CALLBACK"),
        "host in capitals": REDIRECT.replace("localhost", "LOCALHOST"),
        "scheme in capitals": REDIRECT.replace("http:", "HTTP:"),
        "trailing slash": f"{REDIRECT}/",
        "additional query": f"{REDIRECT}?a=b",
        "redirect_uri absent": None,
    }
    good = _authorize_request(context) | {"prompt": "none"}
    found = {
        fact: attempt(lambda u=uri: context.service.page(AUTHORIZE, good | {"redirect_uri": u}).outcome)
        for fact, uri in addresses.items()
    }
    if not context.apps["web"]["redirectByAddress"]:
        reason = NotObserved("the tenant refused to register a redirect URI with an address")
        found |= {fact: reason for fact in found if fact.startswith("127.0.0.1")}
    return found


def _authorize_request(context):
    return {
        "client_id": context.apps["web"]["appId"],
        "response_type": "code",
        "redirect_uri": REDIRECT,
        "scope": context.scope("api-a", "read"),
        "state": "given-state",
    }


@behaviour(
    CHECKS,
    "password-grant",
    "Which error does a password sign-in give when a second factor is demanded? The emulator has no such grant.",
    {"user without a second factor": RECORD_ONLY, "disabled user": "400 invalid_grant/bad_token 50057"},
)
def password_grant(context: Context):
    found = {}
    for fact, user in zip(("user without a second factor", "disabled user"), context.users, strict=True):
        form = {
            "grant_type": "password",
            "username": user["principal"],
            "password": user["password"],
            "scope": context.scope("api-a", "read"),
            **context.credential("web"),
        }
        found[fact] = attempt(lambda f=form: context.request(f).outcome)
    return found


@behaviour(
    CHECKS,
    "userinfo-bad-token",
    "What does UserInfo return for a bad token?",
    {
        "status": 401,
        "WWW-Authenticate": RECORD_ONLY,
        "fields": ["code", "innerError", "message"],
        "code": "InvalidAuthenticationToken",
        "fields of innerError": ["client-request-id", "date", "request-id"],
        "message": RECORD_ONLY,
    },
)
def userinfo_bad_token(context: Context):
    reply = userinfo(context, "not-a-token")
    error = reply.body.get("error")
    shape = field_names(error)
    if isinstance(error, dict):
        held = {
            "code": term("error code", error.get("code")),
            "fields of innerError": field_names(error.get("innerError")),
            "message": term("UserInfo message", error.get("message")),
        }
    else:
        held = dict.fromkeys(("code", "fields of innerError", "message"), shape)
    return {
        "status": reply.status,
        "WWW-Authenticate": term("header value", reply.headers.get("WWW-Authenticate")),
        "fields": shape,
        **held,
    }


def userinfo(context, token):
    discovery = Reply(context.service.send("GET", context.service.url("v2.0/.well-known/openid-configuration")))
    endpoint = discovery.body.get("userinfo_endpoint")
    if not isinstance(endpoint, str):
        raise NotObserved("the discovery document has no userinfo_endpoint")
    return Reply(context.service.send("GET", endpoint, headers={"Authorization": f"Bearer {token}"}))
