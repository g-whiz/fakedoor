"""The closed sets of texts that a report can hold.

A report is public, and an answer of the service can name a person anywhere.
Therefore a text is written only when it is a member of one of these sets. The
one exception is a code of `IDX` and five digits at the start of a UserInfo message.
"""

import dataclasses
import pathlib
import re

from error_catalogue import CATALOGUE, code_entries

from .state import API_SCOPES, APPS

WITHHELD = "{withheld}"
SCOPES = (*API_SCOPES, ".default")
CLAIMS = """
    acct acr acrs aio amr app_displayname appid appidacr at_hash aud auth_time azp azpacr c_hash cnf ctry deviceid email
    exp family_name fwd given_name groups hasgroups iat idp idtyp in_corp ipaddr iss jti login_hint name nbf nonce oid
    onprem_sid platf preferred_username puid pwd_exp pwd_url rh roles scp secaud sid signin_state sub tenant_ctry
    tenant_region_scope tid unique_name upn uti ver verified_primary_email verified_secondary_email vnet wids
    xms_act_fct xms_az_rid xms_cc xms_edov xms_ftd xms_idrel xms_mirid xms_par_app_azp xms_pdl xms_pl xms_spcu xms_st
    xms_sub_fct xms_tcdt xms_tdbr xms_tnt_fct xms_tpl zoneinfo
"""
FIELDS = """
    access_token claims client-request-id client_info code correlation_id date email error error_codes error_description
    error_uri expires_in ext_expires_in expires_on family_name foci given_name id_token id_token_expires_in innerError
    message name not_before picture refresh_in refresh_token refresh_token_expires_in request-id resource scope sub
    suberror timestamp token_type trace_id
"""
HEADERS = """
    access-control-allow-credentials access-control-allow-headers access-control-allow-methods access-control-allow-origin
    access-control-expose-headers access-control-max-age cache-control client-request-id connection content-encoding
    content-language content-length content-security-policy content-security-policy-report-only content-type
    cross-origin-opener-policy-report-only date expires link location nel p3p pragma referrer-policy report-to
    reporting-endpoints request-id retry-after server set-cookie strict-transport-security transfer-encoding vary
    www-authenticate x-content-type-options x-dns-prefetch-control x-frame-options x-ms-clitelem x-ms-ests-server
    x-ms-httpver x-ms-request-id x-ms-srs x-xss-protection
"""
PARAMETERS = """
    assertion claims client_assertion client_assertion_type client_id client_info client_secret code code_challenge
    code_challenge_method code_verifier error error_description error_subcode error_uri grant_type id_token iss login_hint
    max_age nonce password post_logout_redirect_uri prompt redirect_uri refresh_token requested_token_use resource
    response_mode response_type scope session_state state username
"""
ERRORS = """
    access_denied account_selection_required authorization_pending consent_required expired_token interaction_required
    invalid_client invalid_grant invalid_instance invalid_request invalid_resource invalid_scope invalid_target
    login_required server_error slow_down temporarily_unavailable unauthorized_client unsupported_grant_type
    unsupported_response_type
"""
SUBERRORS = """
    additional_action bad_token basic_action client_mismatch consent_required device_authentication_failed message_only
    protection_policy_required token_expired user_password_expired
"""
HEADER_VALUES = ("no-store, no-cache", "no-cache", "-1", "application/json; charset=utf-8", "Bearer")
OUTCOMES = (
    "token",
    "page without an error",
    "redirect with a code",
    "redirect without a code",
    "redirect to another page of the service",
)
RESULTS = ("absent", "no number", "no object", "present", "can be later", "the same", "never later, and not always the same")
USERINFO_MESSAGES = (
    "Access token has expired or is not yet valid.",
    "Access token is empty.",
    "Access token validation failure.",
    "Access token validation failure. Invalid audience.",
    "CompactToken parsing failed with error code: 80049217",
    "CompactToken validation failed with reason code: 80049228.",
    "The access token is absent, expired, or not valid for this endpoint.",
)
GRAPH_SCOPES = ("openid", "profile", "email", "offline_access", "User.Read", "https://graph.microsoft.com/User.Read")

SETS = {
    "claim name": frozenset(CLAIMS.split()),
    "field name": frozenset(FIELDS.split()),
    "header name": frozenset(HEADERS.split()),
    "header value": frozenset(HEADER_VALUES),
    "name in the header of a token": frozenset("alg cty kid nonce typ x5c x5t x5t#S256".split()),
    "parameter name": frozenset(PARAMETERS.split()),
    "error code": frozenset(("InvalidAuthenticationToken", "Request_ResourceNotFound", "Authorization_RequestDenied")),
    "issuer": frozenset(
        [
            "{base}/{tenant-id}/v2.0",
            *(f"https://sts.windows.net/{{tenant-id}}{end}" for end in ("", "/", "/v2.0")),
        ]
    ),
    "audience": frozenset(f"{start}{{{app}}}" for app in APPS for start in ("", "api://")),
    "scope": frozenset(
        [
            *GRAPH_SCOPES,
            *SCOPES,
            *(f"{start}{{{app}}}/{scope}" for app in APPS for start in ("", "api://") for scope in SCOPES),
        ]
    ),
    "result": frozenset(RESULTS),
    "UserInfo message": frozenset(USERINFO_MESSAGES),
}
OUTCOME = re.compile(r"(\d{3}|redirect) ([^\s/]+)(?:/(\S+))?((?: \d{1,8})*)")
SIMPLE_OUTCOME = re.compile(r"page \d{1,8}|\d{3} without an OAuth error")
ERROR_NUMBER = re.compile(r"\d{1,8}")
LIBRARY_CODE = re.compile(r"(IDX[0-9]{5}): ")
SLOT = re.compile(r"\{\w+\}")


class Term(str):
    """A text of the service, with the name of the set that it has to be in."""

    __slots__ = ("code", "kind")

    def __new__(cls, kind, text, code=None):
        made = super().__new__(cls, text)
        made.kind = kind
        made.code = code
        return made


def terms(kind, texts):
    return [Term(kind, text) for text in texts]


def term(kind, value):
    """A value that can be missing, which is an answer of its own."""
    if value is None:
        return Term("result", "absent")
    return Term(kind, value) if isinstance(value, str) else Term("unknown", "")


@dataclasses.dataclass(frozen=True)
class Template:
    """The message of an error, with a slot in braces for each value of the request."""

    text: str

    def filled(self, message, admit):
        """Returns the message with only admitted values in its slots, or None if it is another text."""
        fixed = SLOT.split(self.text)
        found = re.fullmatch("(.*?)".join(re.escape(part) for part in fixed), message, re.DOTALL)
        if not found:
            return None
        values = [admit(value) for value in found.groups()]
        return fixed[0] + "".join(value + part for value, part in zip(values, fixed[1:], strict=True))


def _templates():
    """Reads the messages from the source of the emulator, so that both know the same ones."""
    source = pathlib.Path(__file__).resolve().parents[3] / CATALOGUE
    return {code: Template(message) for code, _, message in code_entries(source.read_text(encoding="utf-8"))}


TEMPLATES = _templates()
PUBLIC_TEXTS = frozenset().union(
    *SETS.values(), OUTCOMES, ERRORS.split(), SUBERRORS.split(), (template.text for template in TEMPLATES.values())
)
PUBLIC_WORDS = frozenset(word for text in PUBLIC_TEXTS for word in re.findall(r"[^\W_]+", text.casefold()))


def admit(value, replace):
    """Returns the text of a term that can be published, with everything else withheld.

    `replace` puts placeholders in the place of the known values of the run.
    """
    kind = getattr(value, "kind", "text")
    if kind == "outcome":
        return _outcome(str(value))
    if kind == "error number":
        return str(value) if ERROR_NUMBER.fullmatch(value) else WITHHELD
    if kind == "message":
        template = TEMPLATES.get(value.code)
        filled = template and template.filled(str(value), lambda item: _member(item, replace))
        return WITHHELD if filled is None else filled
    if value in SETS.get(kind, ()) and "{" not in value:
        return str(value)
    if kind == "UserInfo message" and (found := LIBRARY_CODE.match(value)):
        return f"{found[1]}: {WITHHELD}"
    text = WITHHELD if "{" in value else replace(str(value))
    return text if text in SETS.get(kind, ()) else WITHHELD


def _member(text, replace):
    """Admits a value of a message, which can be a name of any set or one known value."""
    if "{" in text:
        return WITHHELD
    replaced = replace(text)
    if re.fullmatch(r"\{[a-z0-9-]+\}", replaced) or any(replaced in members for members in SETS.values()):
        return replaced
    return WITHHELD


def _outcome(text):
    if text in OUTCOMES or SIMPLE_OUTCOME.fullmatch(text):
        return text
    found = OUTCOME.fullmatch(text)
    if not found:
        return WITHHELD
    start, error, suberror, codes = found.groups()
    error = error if error in ERRORS.split() else WITHHELD
    suberror = "" if suberror is None else f"/{suberror if suberror in SUBERRORS.split() else WITHHELD}"
    return f"{start} {error}{suberror}{codes}"
