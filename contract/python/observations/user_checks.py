"""Checks that use the one interactive sign-in of the owner."""

import uuid

from .app_checks import TIMES, computed, number, same, times, token_header, userinfo
from .context import Context
from .provision import REDIRECT
from .report import RECORD_ONLY, attempt, behaviour
from .vocabulary import Term, term, terms
from .wire import Missing, NotAvailable, NotObserved, claims

CHECKS = []
CAP_TRIES = 20
LEAST_AT_CAP = 2
CAP_TOLERANCE_SECONDS = 5
SOME_ACCOUNTS_ONLY = ("family_name", "given_name")
NAMES = "family_name and given_name"
CACHE = {
    "Cache-Control": "no-store, no-cache",
    "Pragma": "no-cache",
    "Expires": "-1",
    "Content-Type": "application/json; charset=utf-8",
    "other headers": RECORD_ONLY,
}
OIDC = "openid profile offline_access"

DELEGATED_1 = sorted(
    "acr aio amr appid appidacr aud exp iat ipaddr iss name nbf oid rh scp sid sub tid unique_name upn uti ver".split()
)
DELEGATED_2 = sorted("aio aud azp azpacr exp iat iss name nbf oid preferred_username rh scp sid sub tid uti ver".split())


def held(found):
    """The claims of a token, with a fact of its own for the two that only some accounts have."""
    others = sorted(set(found) - set(SOME_ACCOUNTS_ONLY))
    return {"claims": terms("claim name", others), NAMES: terms("claim name", [n for n in SOME_ACCOUNTS_ONLY if n in found])}


def scopes(text):
    """The scopes in a stable order, because the service can return them in any."""
    return term("scope", None) if text is None else terms("scope", sorted(str(text).split()))


def headers(reply):
    shown = [name for name in CACHE if name != "other headers"]
    known = {name.lower() for name in shown}
    others = terms("header name", sorted({name.lower() for name in reply.headers} - known))
    return {**{name: term("header value", reply.headers.get(name)) for name in shown}, "other headers": others}


@behaviour(
    CHECKS,
    "authorize-response",
    "Which parameters does a successful redirect carry, and in what order?",
    {"parameters": ["code", "client_info", "state", "session_state"]},
)
def authorize_response(context: Context):
    page, _ = context.sign_in()
    return {"parameters": terms("parameter name", [name for name, _ in page.parameters])}


@behaviour(
    CHECKS,
    "code-response",
    "What does the response to a code hold?",
    {
        "fields besides refresh_token": [
            "token_type",
            "scope",
            "expires_in",
            "ext_expires_in",
            "access_token",
            "id_token",
            "client_info",
        ],
        "field before refresh_token": "access_token",
        "scope, when read was requested and list is granted too": ["api://{api-a}/list", "api://{api-a}/read"],
        **CACHE,
    },
)
def code_response(context: Context):
    _, reply = context.sign_in()
    reply.token()
    fields = terms("field name", reply.body)
    return {
        "fields besides refresh_token": [name for name in fields if name != "refresh_token"],
        "field before refresh_token": _before_refresh_token(context, fields),
        "scope, when read was requested and list is granted too": scopes(reply.body.get("scope")),
        **headers(reply),
    }


def _before_refresh_token(context, fields):
    if "refresh_token" in fields:
        return fields[fields.index("refresh_token") - 1]
    return _no_refresh_token(context)


def _no_refresh_token(context):
    kind = NotAvailable if context.service.is_emulator else NotObserved
    return kind("the response to the code has no refresh token")


@behaviour(
    CHECKS,
    "delegated-token-2.0",
    "What does a user's access token of version 2.0 hold?",
    {
        "header fields": ["typ", "alg", "kid"],
        "claims": DELEGATED_2,
        NAMES: RECORD_ONLY,
        "scp, when read was requested and list is granted too": ["list", "read"],
        **TIMES,
    },
)
def delegated_2(context: Context):
    _, reply = context.sign_in()
    yield {"header fields": token_header(reply.token())}
    found = claims(reply.token())
    yield {
        **held(found),
        "scp, when read was requested and list is granted too": scopes(found.get("scp")),
        **times(reply),
    }


@behaviour(
    CHECKS,
    "id-token",
    "Which claims does an ID token of version 2.0 hold by default?",
    {
        "claims": sorted("aio aud exp iat iss name nbf nonce oid preferred_username rh sub tid uti ver".split()),
        NAMES: RECORD_ONLY,
        "exp minus iat": 3900,
    },
)
def id_token(context: Context):
    found = claims(context.sign_in()[1].token("id_token"))
    return {**held(found), "exp minus iat": computed(lambda end, issued: end - issued, number(found, "exp"), number(found, "iat"))}


def second_code(context):
    """A second code from the same browser session, for the API with version 1.0 tokens."""

    def step():
        page, verifier = context.authorize(
            "This request uses the same session, so no sign-in is expected.", f"{context.scope('api-b', 'read')} openid"
        )
        if page.outcome != "redirect with a code":
            raise NotObserved("no code was given", page.outcome)
        wrong = context.redeem(page, "w" * 64)
        return wrong, context.redeem(page, verifier)

    return context.keep("second code", step)


@behaviour(
    CHECKS,
    "code-verifier",
    "Does a redemption with a wrong code_verifier use up the code?",
    {"wrong code_verifier": "400 invalid_grant 501481", "right code_verifier afterwards": "token"},
)
def code_verifier(context: Context):
    wrong, right = second_code(context)
    return {"wrong code_verifier": wrong.outcome, "right code_verifier afterwards": right.outcome}


def token_for_api_b(context):
    """A user's token of version 1.0, from the second code or from the refresh token."""
    reply = attempt(second_code, context)
    if not isinstance(reply, Exception) and reply[1].outcome == "token":
        return reply[1].token()
    return refreshed_for_api_b(context).token()


def refreshed_for_api_b(context):
    return context.keep("refresh for api-b", lambda: refresh(context, context.scope("api-b", "read")))


def refresh(context, scope, token=None):
    _, reply = context.sign_in()
    if "refresh_token" not in reply.body:
        raise _no_refresh_token(context)
    return context.refresh(scope, token)


@behaviour(
    CHECKS,
    "delegated-token-1.0",
    "What does a user's access token of version 1.0 hold?",
    {"header fields": ["typ", "alg", "x5t", "kid"], "claims": DELEGATED_1, NAMES: RECORD_ONLY},
)
def delegated_1(context: Context):
    token = token_for_api_b(context)
    return {"header fields": token_header(token), **held(claims(token))}


@behaviour(
    CHECKS,
    "subject",
    "Is `sub` in a user's access token pairwise for each resource?",
    {
        "oid is the same in the tokens for two APIs": True,
        "sub is the same in the tokens for two APIs": False,
        "sub is the same in the ID token and an access token": False,
        "sid is the same in the tokens for two APIs": True,
    },
)
def subject(context: Context):
    _, reply = context.sign_in()
    first, second = claims(reply.token()), claims(token_for_api_b(context))
    identity = claims(reply.token("id_token"))
    return {
        "oid is the same in the tokens for two APIs": same(first, second, "oid"),
        "sub is the same in the tokens for two APIs": same(first, second, "sub"),
        "sub is the same in the ID token and an access token": same(first, identity, "sub"),
        "sid is the same in the tokens for two APIs": same(first, second, "sid"),
    }


def token_for_itself(fact, request):
    """What a client gets for its own client ID. A refusal is an answer, and its token is then absent."""
    names = [fact, *(f"{fact}, {part}" for part in ("tokens in the response", "aud of the token", "scp of the token"))]
    reply = attempt(request)
    if isinstance(reply, Missing):
        return dict.fromkeys(names, reply)
    kinds = [name for name in ("access_token", "refresh_token", "id_token") if name in reply.body]
    token = reply.body.get("access_token") or reply.body.get("id_token")
    found = attempt(claims, token) if token else {}
    if isinstance(found, Missing):
        audience = scope = found
    else:
        audience, scope = term("audience", found.get("aud")), scopes(found.get("scp"))
    return dict(zip(names, [reply.outcome, terms("field name", kinds), audience, scope], strict=True))


@behaviour(
    CHECKS,
    "refresh",
    "What does the refresh grant return, and which scopes does it accept?",
    {
        "response fields": [
            "token_type",
            "scope",
            "expires_in",
            "ext_expires_in",
            "access_token",
            "refresh_token",
            "id_token",
        ],
        **CACHE,
        "a new refresh token is returned": True,
        "the old refresh token afterwards": "token",
        "the new refresh token": "token",
        "scope absent": "token",
        "scope of a resource named by its GUID": ["{api-a}/list", "{api-a}/read"],
        "scope of Microsoft Graph in its full form": ["User.Read", "openid", "profile"],
        "email without a grant": ["api://{api-a}/list", "api://{api-a}/read"],
        "resource scope without a grant": "400 invalid_grant/consent_required 65001",
        ".default of the client itself": RECORD_ONLY,
        ".default of the client itself, tokens in the response": RECORD_ONLY,
        ".default of the client itself, aud of the token": RECORD_ONLY,
        ".default of the client itself, scp of the token": RECORD_ONLY,
        "sid is the one of the first token": True,
    },
)
def refresh_grant(context: Context):
    original = context.sign_in()[1]
    read = context.scope("api-a", "read")
    reply = refresh(context, f"{read} {OIDC}")
    reply.token()
    api, web = context.apps["api-a"]["appId"], context.apps["web"]["appId"]

    def scope(requested):
        answer = refresh(context, requested)
        return scopes(answer.body.get("scope")) if answer.outcome == "token" else answer.outcome

    def outcome(requested, token=None):
        return refresh(context, requested, token).outcome

    renewed = reply.body.get("refresh_token")
    return {
        "response fields": terms("field name", reply.body),
        **headers(reply),
        "a new refresh token is returned": bool(renewed) and renewed != original.token("refresh_token"),
        "the old refresh token afterwards": attempt(outcome, read),
        "the new refresh token": attempt(lambda: outcome(read, reply.token("refresh_token"))),
        "scope absent": attempt(outcome, None),
        "scope of a resource named by its GUID": attempt(scope, f"{api}/read"),
        "scope of Microsoft Graph in its full form": attempt(scope, f"https://graph.microsoft.com/User.Read {OIDC}"),
        "email without a grant": attempt(scope, f"{read} {OIDC} email"),
        "resource scope without a grant": attempt(outcome, context.scope("api-a", "write")),
        **token_for_itself(".default of the client itself", lambda: refresh(context, f"{web}/.default")),
        "sid is the one of the first token": attempt(lambda: same(claims(original.token()), claims(reply.token()), "sid")),
    }


def exchanged(context):
    """The first hop: the first API asks for the second one in the name of the user."""

    def step():
        assertion = context.sign_in()[1].token()
        return context.on_behalf_of("api-a", assertion, context.scope("api-b", "read"))

    return context.keep("first hop", step)


ON_BEHALF_OF_TOKEN = {
    "outcome": "token",
    "response fields": ["token_type", "scope", "expires_in", "ext_expires_in", "access_token"],
    "claims": DELEGATED_1,
    NAMES: RECORD_ONLY,
    "oid is the same": True,
    "sid is the same": True,
    "sub is the same": False,
    "sub is the one of a direct token for the same API": True,
    "amr is the one of a direct token for the same API": True,
    "acr is the one of a direct token for the same API": True,
    "auth_time": "absent",
    "exp against the assertion": "can be later",
}


@behaviour(
    CHECKS,
    "on-behalf-of-token",
    "What does a token from an On-Behalf-Of exchange keep of the assertion?",
    ON_BEHALF_OF_TOKEN,
)
def on_behalf_of_token(context: Context):
    reply = exchanged(context)
    if reply.outcome != "token":
        reason = NotObserved("the exchange gave no token", reply.outcome)
        yield dict.fromkeys(ON_BEHALF_OF_TOKEN, reason) | {"outcome": reply.outcome}
        return
    yield {"outcome": reply.outcome, "response fields": terms("field name", reply.body)}
    assertion, found = claims(context.sign_in()[1].token()), claims(reply.token())
    direct = attempt(lambda: claims(token_for_api_b(context)))

    def against_direct(name):
        return direct if isinstance(direct, Exception) else same(direct, found, name)

    yield {
        **held(found),
        "oid is the same": same(assertion, found, "oid"),
        "sid is the same": same(assertion, found, "sid"),
        "sub is the same": same(assertion, found, "sub"),
        "sub is the one of a direct token for the same API": against_direct("sub"),
        "amr is the one of a direct token for the same API": against_direct("amr"),
        "acr is the one of a direct token for the same API": against_direct("acr"),
        "auth_time": term("result", "present" if "auth_time" in found else None),
        "exp against the assertion": attempt(
            computed, lambda limit, first: _expiry(context, limit, first), number(assertion, "exp"), number(found, "exp")
        ),
    }


def _expiry(context, limit, first):
    """Repeats the exchange, because a random lifetime can end early by chance.

    That no token ends later is no evidence of a cap: the assertion can have the
    longest lifetime. Only a cap lets several tokens end with the assertion.
    """
    ends = [first]
    while max(ends) <= limit + CAP_TOLERANCE_SECONDS and len(ends) < CAP_TRIES:
        reply = context.on_behalf_of("api-a", context.sign_in()[1].token(), context.scope("api-b", "read"))
        end = number(claims(reply.token()), "exp")
        if isinstance(end, Term):
            return end
        ends.append(end)
    if max(ends) > limit + CAP_TOLERANCE_SECONDS:
        return term("result", "can be later")
    at_cap = sum(end >= limit - CAP_TOLERANCE_SECONDS for end in ends)
    if at_cap < LEAST_AT_CAP:
        raise NotObserved(f"none of {CAP_TRIES} tokens ended later than the assertion, which can be chance")
    return term("result", "the same" if at_cap == len(ends) else "never later, and not always the same")


@behaviour(
    CHECKS,
    "on-behalf-of-chain",
    "Does On-Behalf-Of work across more than two APIs, with assertions of both versions?",
    {
        "first hop, with a 2.0 assertion": "token",
        "second hop, with a 1.0 assertion": "token",
        "third hop, back to the first API": "token",
        "oid is the same at the end": True,
        "sid is the same at the end": True,
        "claims of a 2.0 token without a grant for profile": sorted(
            "aio aud azp azpacr exp iat iss nbf oid rh scp sid sub tid uti ver".split()
        ),
    },
)
def on_behalf_of_chain(context: Context):
    first = exchanged(context)
    second = attempt(lambda: context.on_behalf_of("api-b", first.token(), context.scope("api-c", "read")))

    def second_token():
        if isinstance(second, Missing):
            raise second
        return second.token()

    third = attempt(lambda: context.on_behalf_of("api-c", second_token(), context.scope("api-a", "read")))
    start = claims(context.sign_in()[1].token())

    def is_the_same_at_the_end(name):
        if isinstance(third, Missing):
            raise third
        return same(start, claims(third.token()), name)

    return {
        "first hop, with a 2.0 assertion": first.outcome,
        "second hop, with a 1.0 assertion": second if isinstance(second, Missing) else second.outcome,
        "third hop, back to the first API": third if isinstance(third, Missing) else third.outcome,
        "oid is the same at the end": attempt(is_the_same_at_the_end, "oid"),
        "sid is the same at the end": attempt(is_the_same_at_the_end, "sid"),
        "claims of a 2.0 token without a grant for profile": attempt(
            lambda: terms("claim name", sorted(claims(second_token())))
        ),
    }


@behaviour(
    CHECKS,
    "on-behalf-of-scopes",
    "Which scopes and assertions does On-Behalf-Of accept?",
    {
        "OIDC scopes without a grant": "token",
        "a refresh token is returned for offline_access without a grant": False,
        "resource scope without a grant": "400 invalid_grant/consent_required 65001",
        ".default": "token",
        ".default of the own Application ID URI": "400 invalid_request 90009",
        ".default of the own client ID": RECORD_ONLY,
        ".default of the own client ID, tokens in the response": RECORD_ONLY,
        ".default of the own client ID, aud of the token": RECORD_ONLY,
        ".default of the own client ID, scp of the token": RECORD_ONLY,
        "the setup has a grant of the API for itself": RECORD_ONLY,
        "assertion for another API": "400 invalid_grant 500131",
        "ID token as the assertion": "400 invalid_request 240002",
    },
)
def on_behalf_of_scopes(context: Context):
    signed_in = context.sign_in()[1]
    token, read = signed_in.token(), context.scope("api-b", "read")

    def outcome(client, assertion, scope):
        return context.on_behalf_of(client, assertion, scope).outcome

    def with_offline_access():
        additional = context.on_behalf_of("api-a", token, f"{read} {OIDC} email")
        additional.token()
        return "refresh_token" in additional.body

    own = f"{context.apps['api-a']['appId']}/.default"
    return {
        "OIDC scopes without a grant": attempt(outcome, "api-a", token, f"{read} {OIDC} email"),
        "a refresh token is returned for offline_access without a grant": attempt(with_offline_access),
        "resource scope without a grant": attempt(outcome, "api-a", token, context.scope("api-b", "write")),
        ".default": attempt(outcome, "api-a", token, context.scope("api-b", ".default")),
        ".default of the own Application ID URI": attempt(outcome, "api-a", token, context.scope("api-a", ".default")),
        **token_for_itself(".default of the own client ID", lambda: context.on_behalf_of("api-a", token, own)),
        "the setup has a grant of the API for itself": ("api-a", "api-a") in context.grants,
        "assertion for another API": attempt(outcome, "api-b", token, context.scope("api-c", "read")),
        "ID token as the assertion": attempt(lambda: outcome("api-a", signed_in.token("id_token"), read)),
    }


@behaviour(
    CHECKS,
    "userinfo",
    "What does UserInfo return for a user?",
    {"fields": ["sub", "name"], NAMES: RECORD_ONLY, "sub is the one of the ID token": True},
)
def userinfo_of_user(context: Context):
    reply = refresh(context, f"https://graph.microsoft.com/User.Read {OIDC}")
    answer = userinfo(context, reply.token())
    if answer.status != 200:
        raise NotObserved(f"UserInfo answered with {answer.status}")
    body = answer.body
    yield {
        "fields": terms("field name", [name for name in body if name not in SOME_ACCOUNTS_ONLY]),
        NAMES: terms("field name", [name for name in body if name in SOME_ACCOUNTS_ONLY]),
    }
    identity = claims(context.sign_in()[1].token("id_token"))
    yield {
        "sub is the one of the ID token": same(body, identity, "sub"),
    }


@behaviour(
    CHECKS,
    "code-reuse",
    "Does the reuse of a code revoke the tokens that the code gave?",
    {"second redemption": "400 invalid_grant 54005", "refresh token afterwards": "token"},
)
def code_reuse(context: Context):
    page, _ = context.sign_in()
    again = context.redeem(page, context.first_verifier)
    return {
        "second redemption": again.outcome,
        "refresh token afterwards": attempt(lambda: refresh(context, context.scope("api-a", "read")).outcome),
    }


@behaviour(
    CHECKS,
    "authorize-errors-with-session",
    "Which errors of an authorize request with a session redirect, and which show a page?",
    {
        "redirect URI not registered": "page 50011",
        "application not registered": "page 700016",
        "prompt=none without a grant": "redirect interaction_required 65001",
    },
)
def authorize_errors_with_session(context: Context):
    context.sign_in()
    purpose = "This request is wrong on purpose. An error page may follow, or a redirect."
    changes = {
        "redirect URI not registered": {"redirect_uri": f"{REDIRECT}/not-registered"},
        "application not registered": {"client_id": str(uuid.uuid4())},
        "prompt=none without a grant": {"prompt": "none", "scope": context.scope("api-a", "write")},
    }
    read = context.scope("api-a", "read")
    return {
        fact: attempt(lambda c=change: context.authorize(purpose, **({"scope": read} | c))[0].outcome)
        for fact, change in changes.items()
    }


@behaviour(
    CHECKS,
    "logout",
    "Does the logout redirect echo `state`?",
    {"parameters of the redirect": ["state"]},
)
def logout(context: Context):
    context.sign_in()
    parameters = {"post_logout_redirect_uri": REDIRECT, "state": "given-state"}
    purpose = (
        "This signs the account out of this browser session. Skip it if you still need the session.\n"
        "If the browser stays on a page of the service, skip this step too."
    )
    page = context.browser.open(purpose, "oauth2/v2.0/logout", parameters)
    return {"parameters of the redirect": terms("parameter name", [name for name, _ in page.parameters])}
