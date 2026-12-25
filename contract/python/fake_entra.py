"""A stand-in for the grants that the emulator does not have, with the data of a person."""

import base64
import collections
import email.utils
import json
import time
import urllib.parse
import uuid

import requests

from observations.context import OBO
from observations.wire import Page, Service, claims, header

PERSON = {
    "name": "Zoë Ångström-Li",
    "family_name": "Ångström-Li",
    "given_name": "Zoë",
    "upn": "zoe@bakery.example",
    "unique_name": "zoe@bakery.example",
    "preferred_username": "zoe@bakery.example",
    "ipaddr": "203.0.113.77",
    "oid": "5d0c7a52-3b1e-4f86-a9d7-1c2e3f405162",
    "sid": "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d",
}
OPAQUE = {"aio": "ATQAy/8VAAAAk3Jd7sample", "rh": "1.AXkAsample9Jd7k3.", "uti": "c0Jk8sampleUti2dQ9aBAA"}


def token(fields, body):
    """Writes a token whose signature is worthless, because no check reads it."""
    parts = [json.dumps(fields).encode(), json.dumps(body).encode(), b"worthless signature"]
    return ".".join(base64.urlsafe_b64encode(part).rstrip(b"=").decode() for part in parts)


def response(status, body):
    made = requests.Response()
    made.status_code = status
    made._content = json.dumps(body).encode()
    made.headers["Content-Type"] = "application/json; charset=utf-8"
    made.headers.update({"Cache-Control": "no-store, no-cache", "Pragma": "no-cache", "Expires": "-1"})
    return made


class FakeEntra(Service):
    """Behaves as the design of the emulator says, unless a switch changes it."""

    def __init__(self, state, capture, **switches):
        super().__init__("https://login.microsoftonline.com", state["tenant"]["id"], capture, False)
        self.apps = {app["appId"]: role for role, app in state["apps"].items()}
        self.ids = {role: app["appId"] for role, app in state["apps"].items()}
        self.switches = switches
        self.secrets = {app["appId"]: app["secret"] for app in state["apps"].values()}
        self.asked = collections.Counter()
        self.redeemed = set()
        self.refresh_tokens = set()

    def _exchange(self, session, method, url, **options):
        made = self._answer_to(url, options)
        made.headers["Date"] = email.utils.formatdate(time.time() + self.switches.get("clock_ahead", 0), usegmt=True)
        return made

    def _answer_to(self, url, options):
        if url.endswith("openid-configuration"):
            return response(200, {"userinfo_endpoint": "https://graph.microsoft.com/oidc/userinfo"})
        if url.endswith("userinfo"):
            sub = self._subject("web")
            return response(200, {"sub": sub, **{k: PERSON[k] for k in ("name", "family_name", "given_name")}})
        return self._token(options["data"])

    def _refuse(self, status, error, code, **more):
        person = f"{PERSON['given_name']}, {PERSON['name']} ({PERSON['upn']}) at {PERSON['ipaddr']}"
        text = f"AADSTS{code}: {person} is refused in {self.tenant}."
        trace = str(uuid.uuid4())
        text += f" Trace ID: {trace} Correlation ID: {trace} Timestamp: 2026-12-25 10:00:00Z"
        return response(status, {"error": error, "error_description": text, "error_codes": [code], **more})

    def _token(self, form):
        client = self.apps[form["client_id"]]
        limit = None
        kind = "assertion" if "client_assertion" in form else client
        self.asked[kind] += 1
        if self.asked[kind] <= self.switches.get("failures", {}).get(kind, 0):
            raise self.switches.get("failure", requests.ReadTimeout)("no answer")
        if self.asked[kind] <= self.switches.get("refusals", {}).get(kind, 0):
            return self._refuse(401, "invalid_client", 7000215)
        if kind == "assertion" and self.switches.get("only_sha1") and "x5t" not in header(form["client_assertion"]):
            return self._refuse(401, "invalid_client", 5002723)
        if "client_assertion" not in form and form["client_secret"] != self.secrets[form["client_id"]]:
            return self._refuse(401, "invalid_client", 7000215)
        if form["grant_type"] == "refresh_token" and form["refresh_token"] not in self.refresh_tokens:
            return self._refuse(400, "invalid_grant", 70000)
        if form["grant_type"] == "client_credentials":
            held = {"ver": "2.0", "azp": form["client_id"], "roles": ["Data.Read.All"]}
            return response(200, {"access_token": token({"typ": "JWT"}, held)})
        if form["grant_type"] == "authorization_code":
            if form["code_verifier"] == "w" * 64:
                return self._refuse(400, "invalid_grant", 501481)
            if form["code"] in self.redeemed:
                return self._refuse(400, "invalid_grant", 54005)
            self.redeemed.add(form["code"])
            scope = form["code"].split("|")[1]
        else:
            scope = form.get("scope") or f"api://{self.ids['api-a']}/read openid"
        if form["grant_type"] == OBO:
            assertion = claims(form["assertion"])
            if "nonce" in assertion:
                return self._refuse(400, "invalid_request", 240002)
            if assertion["aud"].removeprefix("api://") != form["client_id"]:
                return self._refuse(400, "invalid_grant", 500131)
            if client == "api-b" and self.switches.get("refuse_second_hop"):
                return self._refuse(400, "invalid_grant", 50013)
            limit = assertion["exp"]
        return self._answer(form, client, scope.split(), limit)

    def _answer(self, form, client, scopes, limit):
        resource, _, name = scopes[0].rpartition("/")
        role = self.apps.get(resource.removeprefix("api://"), "graph")
        if role == client and resource.startswith("api://"):
            return self._refuse(400, "invalid_request", 90009)
        if role == client and self.switches.get("own_client") == "id_token":
            return response(200, {"token_type": "Bearer", "id_token": self._id_token(int(time.time()))})
        if role == client and self.switches.get("own_client") == "90008":
            return self._refuse(400, "invalid_grant", 90008)
        if name == "write" or role == client:
            return self._refuse(400, "invalid_grant", 65001, suberror="consent_required")
        granted = {"api-a": ["read", "list"] if client == "web" else ["read"]}.get(role, ["read"])
        echoed = ["User.Read", "openid", "profile"] if role == "graph" else [f"{resource}/{scope}" for scope in granted]
        now = int(time.time())
        lifetime = 3600
        if limit:
            lifetime = limit - now if self.switches.get("cap_expiry") else 4000
        body = {"token_type": "Bearer", "scope": " ".join(echoed), "expires_in": lifetime, "ext_expires_in": lifetime}
        body["access_token"] = self._access_token(client, role, resource, granted, now, lifetime, bool(limit))
        if role == "graph":
            body["access_token"] = self.switches.get("graph_token", body["access_token"])
        if not limit and "offline_access" in scopes:
            body["refresh_token"] = f"1.AXkA{uuid.uuid4().hex}Refresh"
            self.refresh_tokens.add(body["refresh_token"])
        if not limit and "openid" in scopes:
            body["id_token"] = self._id_token(now)
        if form.get("client_info"):
            body["client_info"] = "eyJ1aWQiOiI1ZDBjN2E1MiJ9"
        return response(200, body)

    def _subject(self, role):
        return f"{role.replace('-', '')}Subject0123456789abcdefABCDEF_-xyz"

    def _access_token(self, client, role, resource, granted, now, lifetime, exchanged):
        shared = {
            **OPAQUE,
            "tid": self.tenant,
            "iat": now - 300,
            "nbf": now - 300,
            "exp": now + lifetime,
            "scp": " ".join(granted),
            "sub": self._subject(role),
            "oid": PERSON["oid"],
            "sid": PERSON["sid"],
        }
        if exchanged and self.switches.get("drop_sid"):
            del shared["sid"]
        if role == "api-b":
            people = ("name", "family_name", "given_name", "ipaddr", "unique_name", "upn")
            issuer = f"https://sts.windows.net/{self.tenant}/"
            more = {"ver": "1.0", "iss": issuer, "aud": resource, "appid": self.ids[client], "appidacr": "1", "acr": "1"}
            more |= {"amr": ["pwd", "mfa"], **{k: PERSON[k] for k in people}}
            fields = {"typ": "JWT", "alg": "RS256", "x5t": "key", "kid": "key"}
        else:
            people = ("name", "preferred_username") if client == "web" else ()
            more = {"ver": "2.0", "iss": self.url("v2.0"), "aud": self.ids.get(role, role), "azp": self.ids[client]}
            more |= {"azpacr": "1", **{k: PERSON[k] for k in people}}
            fields = {"typ": "JWT", "alg": "RS256", "kid": "key"}
        return token(fields, shared | more)

    def _id_token(self, now):
        held = {**OPAQUE, "tid": self.tenant, "ver": "2.0", "iss": self.url("v2.0"), "aud": self.ids["web"], "nonce": "n-1"}
        held |= {"iat": now - 300, "nbf": now - 300, "exp": now + 3600, "sub": self._subject("web")}
        held |= {k: PERSON[k] for k in ("name", "oid", "preferred_username")}
        return token({"typ": "JWT", "alg": "RS256", "kid": "key"}, held)


class FakeBrowser:
    """A browser whose session is always signed in."""

    def __init__(self, service):
        self._service = service

    def open(self, purpose, path, parameters):
        if path.endswith("logout"):
            return Page.of_address(f"{parameters['post_logout_redirect_uri']}?state={parameters['state']}")
        if parameters["redirect_uri"].endswith("/not-registered"):
            return Page("page 50011")
        if parameters["client_id"] not in self._service.apps:
            return Page("page 700016")
        if parameters.get("prompt") == "none":
            query = {"error": "interaction_required", "error_description": "AADSTS65001: no", "state": parameters["state"]}
        else:
            code = f"1.AXkA{uuid.uuid4().hex}|{parameters['scope']}"
            query = {"code": code, "client_info": "eyJ1aWQiOiI1ZDBjN2E1MiJ9", "state": parameters["state"]}
            query["session_state"] = PERSON["sid"]
        return Page.of_address(f"{parameters['redirect_uri']}?{urllib.parse.urlencode(query)}")
