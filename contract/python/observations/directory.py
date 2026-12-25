"""Microsoft Graph, and the control API of the emulator behind the same calls."""

import re
import time

from .wire import Session, announce_pause, requested_pause

GRAPH = "https://graph.microsoft.com/v1.0"
GRAPH_APP = "00000003-0000-0000-c000-000000000000"
ATTEMPTS = 12
LONGEST_WAIT_SECONDS = 600


class DirectoryError(Exception):
    def __init__(self, method, path, status, code, message):
        super().__init__(f"{method} {path} gave {status} {code}: {message}")
        self.status = status


class PauseTooLong(DirectoryError):
    """Microsoft Graph wants no request for a time that is too long to wait for."""


class Graph:
    """Calls Microsoft Graph with a token that stays in memory."""

    def __init__(self, token, sleep=time.sleep, say=print):
        self._session = Session()
        self._session.headers["Authorization"] = f"Bearer {token}"
        self._sleep = sleep
        self._say = say

    def call(self, method, path, body=None, settle=(), **query):
        """Returns the JSON answer.

        `settle` lists the statuses that a new object can give until every part of
        the directory knows it. Such a call is repeated, because a refused call
        changed nothing. A POST is not repeated after 503, because the object can
        exist all the same, and a call without an answer is never repeated. All
        pauses of one call together have a limit.
        """
        repeated = (429, *settle) if method == "POST" else (429, 503, *settle)
        waited = 0
        for attempt in range(ATTEMPTS):
            response = self._session.request(method, GRAPH + path, json=body, params=query, allow_redirects=False)
            if response.ok:
                return response.json() if response.content else None
            if attempt == ATTEMPTS - 1 or response.status_code not in repeated:
                break
            seconds = requested_pause(response)
            if waited + seconds > LONGEST_WAIT_SECONDS:
                before = f" after {waited} s of pauses" if waited else ""
                reason = f"Microsoft Graph asks for a pause of {seconds} s{before}. Wait that long before the next command"
                raise PauseTooLong(method, path, response.status_code, "with Retry-After", reason)
            announce_pause(self._say, "Microsoft Graph", seconds, attempt + 2, ATTEMPTS)
            self._sleep(seconds)
            waited += seconds
        try:
            error = response.json()["error"]
            code, message = error["code"], error["message"]
        except (ValueError, KeyError, TypeError):
            code, message = "without an error", ""
        raise DirectoryError(method, path, response.status_code, code, message)


class EmulatorDirectory:
    """Answers the calls that the setup makes with the control API of the emulator."""

    def __init__(self, emulator, tenant, domain):
        self._emulator = emulator
        self._tenant = tenant
        self._organization = {
            "id": tenant,
            "displayName": "Observed Tenant",
            "verifiedDomains": [{"name": domain, "isDefault": True}],
        }
        self._client_ids = {}
        emulator.control("POST", "/tenants", {"id": tenant, "domains": [domain]})

    def control(self, method, path, body=None):
        return self._emulator.control(method, f"/tenants/{self._tenant}{path}", body)

    def call(self, method, path, body=None, settle=(), **query):
        if (method, path) == ("GET", "/organization"):
            return {"value": [self._organization]}
        if (method, path) == ("GET", f"/servicePrincipals(appId='{GRAPH_APP}')"):
            return self.control("GET", f"/servicePrincipals/{GRAPH_APP}")
        if method == "POST":
            body = {k: v for k, v in body.items() if k not in ("passwordProfile", "jobTitle", "tags")}
        if (method, path) == ("POST", "/users"):
            return self.control("POST", path, body)
        if (method, path) == ("POST", "/applications"):
            keys = [{"key": item["key"]} for item in body.get("keyCredentials", [])]
            created = self.control("POST", path, {**body, "keyCredentials": keys})
            self._client_ids[created["id"]] = created["appId"]
            return created
        if (method, path) in (("POST", "/servicePrincipals"), ("POST", "/oauth2PermissionGrants")):
            return self.control("POST", path, body)
        if method == "PATCH" and (found := re.fullmatch(r"/applications/([^/]+)", path)):
            return self.control("PATCH", f"/applications/{self._client_ids[found[1]]}", body)
        if method == "POST" and (found := re.fullmatch(r"/applications/([^/]+)/addPassword", path)):
            end = body["passwordCredential"]["endDateTime"]
            changed = {"passwordCredentials": [{"endDateTime": end}]}
            changed = self.control("PATCH", f"/applications/{self._client_ids[found[1]]}", changed)
            return changed["passwordCredentials"][0]
        if method == "POST" and re.fullmatch(r"/servicePrincipals/[^/]+/appRoleAssignedTo", path):
            return self.control("POST", "/appRoleAssignments", body)
        raise NotImplementedError(f"{method} {path}")
