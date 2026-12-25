"""Creates what the observations need in a tenant, and removes exactly that again."""

import base64
import datetime
import secrets
import time
import uuid

from certificate import Certificate

from .directory import GRAPH_APP, DirectoryError, PauseTooLong
from .state import API_SCOPES, APPS, ASSIGNMENT, GRANTS, GRAPH, PREFIX, ROLES, USERS, Refused, describe, last_change

CREDENTIAL_DAYS = 7
REDIRECT = "http://localhost:8400/callback"
REDIRECT_BY_ADDRESS = "http://127.0.0.1:8400/callback"
APIS = APPS[1:]
# That Microsoft Graph answers 400 for an object that it does not know yet is an assumption.
NEW_OBJECT = (400, 404)
COUNTED = 100
LOOKUP_PAUSE_SECONDS = 5
LOOKUP_SECONDS = 120
SETTLED_SECONDS = 600

COLLECTIONS = {
    "user": "/users",
    "application": "/applications",
    "servicePrincipal": "/servicePrincipals",
    "grant": "/oauth2PermissionGrants",
}


def _values(answer):
    """The list in an answer. Something between this program and Microsoft Graph can answer in its place."""
    if not isinstance(answer, dict) or not isinstance(answer.get("value"), list):
        raise Refused("Microsoft Graph gave an answer that cannot be used. Check the proxy if there is one")
    return answer["value"]


def confirm_tenant(directory, tenant_id, ask):
    """Returns the tenant after the owner has typed its display name."""
    found = _values(directory.call("GET", "/organization"))
    if len(found) != 1 or found[0]["id"].lower() != tenant_id.lower():
        raise Refused("the signed-in account belongs to another tenant than the one that --tenant names")
    name = found[0]["displayName"]
    domain = next(item["name"] for item in found[0]["verifiedDomains"] if item["isDefault"])
    answer = ask(f"This changes the tenant '{name}' ({domain}). Type its name to go on: ")
    if answer.strip() != name:
        raise Refused("the name does not match, so nothing was changed")
    return {"id": found[0]["id"], "name": name, "domain": domain, "domains": [item["name"] for item in found[0]["verifiedDomains"]]}


def confirm_contents(directory, ask, say=print):
    """Asks again when the tenant holds more than the owner and the application for the setup."""
    counts = [
        len(_values(directory.call("GET", path, **{"$select": "id", "$top": COUNTED}))) for path in ("/users", "/applications")
    ]
    users, applications = (f"{COUNTED} or more" if count >= COUNTED else str(count) for count in counts)
    say(f"Users in the tenant: {users}. Applications registered in it: {applications}.")
    if max(counts) > 1 and ask("The tenant is in use. The setup needs one that holds nothing else. Type yes to go on: ").lower() != "yes":
        raise Refused("the tenant is in use, so nothing was changed")


def set_up(directory, state, say=print):
    """Creates the users, the applications, and the grants, and records each."""
    end = datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=CREDENTIAL_DAYS)
    certificate = Certificate(PREFIX, datetime.timedelta(days=CREDENTIAL_DAYS))
    state.data["certificate"] = {"pem": certificate.pem, "key": certificate.private_key}
    state.data["ends"] = end.timestamp()
    for role in USERS:
        _create_user(directory, state, role, say)
    for role in APPS:
        _create_application(directory, state, role, certificate, end, say)
    apps = state.data["apps"]
    principals = {role: app["principal"] for role, app in apps.items()}
    principals[GRAPH] = directory.call("GET", f"/servicePrincipals(appId='{GRAPH_APP}')")["id"]
    for (client, resource), scope in GRANTS.items():
        body = {
            "clientId": principals[client],
            "consentType": "AllPrincipals",
            "resourceId": principals[resource],
            "scope": scope,
        }
        entry = {"kind": "grant", "client": client, "resource": resource}
        _create(directory, state, "/oauth2PermissionGrants", body, entry, say, NEW_OBJECT)
    client, resource = ASSIGNMENT
    body = {"principalId": principals[client], "resourceId": principals[resource], "appRoleId": apps[resource]["role"]}
    entry = {"kind": "assignment", "client": client, "resource": resource}
    _create(directory, state, f"/servicePrincipals/{principals[resource]}/appRoleAssignedTo", body, entry, say, NEW_OBJECT)
    state.data["complete"] = True
    state.save()


def _now(earlier):
    """The time, and never one before an earlier step, because somebody can correct the clock between two commands."""
    return max(time.time(), earlier)


def _create(directory, state, path, body, entry, say, settle=()):
    entry |= {"id": None, "requested": _now(state.data["started"]), "deleted": None}
    state.data["objects"].append(entry)
    state.save()
    try:
        created = directory.call("POST", path, body, settle=settle)
    except DirectoryError as error:
        if 400 <= error.status < 500:
            state.data["objects"].remove(entry)
            state.save()
        raise
    entry["id"] = created["id"]
    if entry["kind"] == "application":
        entry["appId"] = created["appId"]
    state.save()
    say(f"created {describe(entry)}")
    return created


def _create_user(directory, state, role, say):
    name = state.name(role)
    password = f"Aa1!{secrets.token_urlsafe(24)}"
    principal = f"{name}@{state.data['tenant']['domain']}"
    body = {
        "accountEnabled": role == USERS[0],
        "displayName": name,
        "givenName": "Fakedoor",
        "surname": "Observer",
        "jobTitle": state.data["marker"],
        "mailNickname": name,
        "userPrincipalName": principal,
        "passwordProfile": {"password": password, "forceChangePasswordNextSignIn": False},
    }
    entry = {"kind": "user", "role": role, "name": name, "principal": principal}
    created = _create(directory, state, "/users", body, entry, say)
    state.data["users"].append({"id": created["id"], "principal": principal, "password": password})
    state.save()


def _create_application(directory, state, role, certificate, end, say):
    name, tags = state.name(role), [state.data["marker"]]
    body = {"displayName": name, "signInAudience": "AzureADMyOrg", "tags": tags}
    if role == "web":
        body["web"] = {"redirectUris": [REDIRECT]}
        key = base64.b64encode(certificate.der).decode()
        body["keyCredentials"] = [{"type": "AsymmetricX509Cert", "usage": "Verify", "key": key}]
    else:
        body |= _api_settings(role)
    app = _create(directory, state, "/applications", body, {"kind": "application", "role": role, "name": name}, say)
    if role != "web":
        change = {"identifierUris": [f"api://{app['appId']}"]}
        directory.call("PATCH", f"/applications/{app['id']}", change, settle=(404,))
    request = {"passwordCredential": {"displayName": PREFIX, "endDateTime": end.strftime("%Y-%m-%dT%H:%M:%SZ")}}
    secret = directory.call("POST", f"/applications/{app['id']}/addPassword", request, settle=(404,))["secretText"]
    entry = {"kind": "servicePrincipal", "role": role, "name": name, "appId": app["appId"]}
    principal = _create(directory, state, "/servicePrincipals", {"appId": app["appId"], "tags": tags}, entry, say, NEW_OBJECT)
    made = {"appId": app["appId"], "principal": principal["id"], "secret": secret}
    if role != "web":
        made["role"] = app["appRoles"][0]["id"]
    else:
        made["redirectByAddress"] = _register_address(directory, app)
    state.data["apps"][role] = made
    state.save()


def _register_address(directory, app):
    """Adds the redirect URI with an address, and returns whether the tenant accepts it."""
    change = {"web": {"redirectUris": [REDIRECT, REDIRECT_BY_ADDRESS]}}
    try:
        directory.call("PATCH", f"/applications/{app['id']}", change, settle=(404,))
    except DirectoryError as error:
        if error.status != 400:
            raise
        return False
    return True


def _api_settings(role):
    scopes = [
        {
            "id": str(uuid.uuid4()),
            "value": value,
            "type": "User",
            "isEnabled": True,
            "adminConsentDisplayName": f"{value} test data",
            "adminConsentDescription": f"{value} test data",
            "userConsentDisplayName": f"{value} test data",
            "userConsentDescription": f"{value} test data",
        }
        for value in API_SCOPES
    ]
    app_role = {
        "id": str(uuid.uuid4()),
        "value": "Data.Read.All",
        "displayName": "Read test data",
        "description": "Read test data",
        "allowedMemberTypes": ["Application"],
        "isEnabled": True,
    }
    return {
        "api": {"requestedAccessTokenVersion": 1 if role == "api-b" else 2, "oauth2PermissionScopes": scopes},
        "appRoles": [app_role],
        "optionalClaims": {"accessToken": [{"name": "idtyp"}]},
    }


def tear_down(directory, state, say=print):
    """Removes every recorded object, and returns whether the removal of each is confirmed.

    An object is deleted only when the tenant itself says that it belongs to this
    run. What cannot be confirmed stays in the state file.
    """
    state.data["complete"] = False
    state.save()
    work = _Teardown(directory, state, say)
    kept_by_tenant = []
    for entry in reversed(list(state.data["objects"])):
        label = describe(entry)
        try:
            outcome = work.remove(entry)
        except PauseTooLong:
            raise
        except (Refused, DirectoryError) as error:
            say(f"{label} stays: {error}")
            continue
        state.data["objects"].remove(entry)
        state.save()
        say(f"{label}: {outcome}")
        if entry["kind"] == "user" and outcome == DELETED:
            kept_by_tenant.append(entry["name"])
    if kept_by_tenant:
        say(f"Entra ID keeps these deleted users for 30 days, and then removes them: {', '.join(kept_by_tenant)}")
    left = [describe(entry) for entry in state.data["objects"]]
    if left:
        say(f"Not confirmed as removed, and still in {state.path}: {', '.join(left)}")
        return False
    state.path.unlink()
    return True


REMOVED = "removed"
DELETED = "deleted"
NEVER_CREATED = "was not created"
PURGED = ("application", "servicePrincipal")


class _Teardown:
    def __init__(self, directory, state, say):
        self._directory = directory
        self._say = say
        self._state = state
        self._end = time.monotonic() + LOOKUP_SECONDS

    def remove(self, entry):
        links = [e for e in self._state.data["objects"] if e["kind"] not in ROLES]
        if entry["kind"] in ROLES and any(entry["role"] in (e["client"], e["resource"]) for e in links):
            raise Refused("a grant or an assignment that names it stays")
        if entry["kind"] == "application" and self._state.find("servicePrincipal", entry["role"]):
            raise Refused("its service principal stays")
        if entry["kind"] not in ROLES and not self._ends_exist(entry):
            return "went with its service principal"
        if entry["kind"] in PURGED and "deleting" in entry and not entry["deleted"]:
            self._find_among_deleted(entry)
        if not entry["deleted"]:
            found = self._repeat(entry, lambda: self._find(entry), last_change(entry))
            if found:
                self._require_ours(found, entry)
                entry |= {"id": found["id"], "deleting": _now(entry["requested"])}
                self._state.save()
                self._delete(self._path(entry))
                entry["deleted"] = _now(entry["deleting"])
                self._state.save()
            elif not entry["id"]:
                return NEVER_CREATED
        if entry["kind"] == "user":
            return DELETED
        if entry["kind"] in PURGED:
            self._purge(entry)
        return REMOVED

    def _find_among_deleted(self, entry):
        """Confirms a deletion whose answer was lost, when the object is among the deleted items and not a live one."""
        if self._find(entry):
            return
        found = self._call_unless_gone("GET", self._deleted_path(entry))
        if found:
            self._require_ours(found, entry)
            entry["deleted"] = _now(entry["deleting"])
            self._state.save()

    def _ends_exist(self, entry):
        for role in {entry["client"], entry["resource"]} - {GRAPH}:
            end = self._state.find("servicePrincipal", role)
            if not end:
                raise Refused(f"the state file does not name the service principal of {role}")
            if not self._repeat(end, lambda e=end: self._find(e), last_change(end)):
                return False
        return True

    def _repeat(self, entry, look, since):
        """Looks for an object until it is found, or until an absence can be believed.

        The parts of the directory learn of a change at different times, so an
        absence soon after the change proves nothing.
        """
        is_said = False
        while not (found := look()):
            if time.time() - since > SETTLED_SECONDS:
                return None
            left = round(self._end - time.monotonic())
            if left <= 0:
                raise Refused(
                    f"Graph does not show it yet, or you deleted it. Run the teardown again in {SETTLED_SECONDS // 60} minutes"
                )
            if not is_said:
                self._say(f"{describe(entry)}: Graph does not show it. Looking again for up to {left} s")
                is_said = True
            time.sleep(LOOKUP_PAUSE_SECONDS)
        return found

    def _call_unless_gone(self, method, path):
        try:
            return self._directory.call(method, path)
        except DirectoryError as error:
            if error.status != 404:
                raise
            return None

    def _delete(self, path):
        """Deletes an object that was found. One that is unknown now is absent, and an absence soon after proves nothing."""
        try:
            self._directory.call("DELETE", path)
        except DirectoryError as error:
            if error.status != 404:
                raise
            raise Refused(
                f"Graph showed it, and did not know it when it was to be deleted. Run the teardown again in {SETTLED_SECONDS // 60} minutes"
            ) from None

    def _path(self, entry):
        if entry["kind"] == "assignment":
            return f"/servicePrincipals/{self._principal(entry['resource'])}/appRoleAssignedTo/{entry['id']}"
        return f"{COLLECTIONS[entry['kind']]}/{entry['id']}"

    @staticmethod
    def _deleted_path(entry):
        return f"/directory/deletedItems/{entry['id']}"

    def _find(self, entry):
        """Returns the live object. One without a recorded ID is found by what only it can have."""
        kind = entry["kind"]
        if kind == "assignment":
            path = f"/servicePrincipals/{self._principal(entry['resource'])}/appRoleAssignedTo"
            found = _values(self._directory.call("GET", path))
            return self._one(entry, found)
        if entry["id"]:
            return self._call_unless_gone("GET", self._path(entry))
        wanted = {
            "user": lambda: f"userPrincipalName eq '{entry['principal']}'",
            "application": lambda: f"displayName eq '{entry['name']}'",
            "servicePrincipal": lambda: f"appId eq '{entry['appId']}'",
            "grant": lambda: f"clientId eq '{self._principal(entry['client'])}'",
        }[kind]()
        return self._one(entry, _values(self._directory.call("GET", COLLECTIONS[kind], **{"$filter": wanted})))

    def _one(self, entry, found):
        ours = [item for item in found if (item["id"] == entry["id"] if entry["id"] else not self._difference(item, entry))]
        if found and not ours and not entry["id"] and entry["kind"] in ROLES:
            raise Refused(
                "an object with its name exists, and it does not have the marker of this setup. It was not touched.\n"
                "  If it is yours, delete it by hand in the Entra admin center, and run the teardown again"
            )
        if len(ours) > 1:
            raise Refused("several objects match it. Delete them by hand in the Entra admin center")
        return ours[0] if ours else None

    def _principal(self, role):
        """Returns the ID of a service principal after a check that it belongs to this run."""
        if role == GRAPH:
            return self._directory.call("GET", f"/servicePrincipals(appId='{GRAPH_APP}')")["id"]
        entry = self._state.find("servicePrincipal", role)
        found = entry and entry["id"] and self._call_unless_gone("GET", self._path(entry))
        if not found:
            raise Refused(f"the service principal of {role} is not there to compare it with")
        self._require_ours(found, entry)
        return found["id"]

    def _require_ours(self, found, entry):
        if difference := self._difference(found, entry):
            raise Refused(
                f"the object with its ID is not the one of this setup, because its {difference} differs. It was not touched.\n"
                "  If it is yours, delete it by hand in the Entra admin center, and run the teardown again"
            )

    def _difference(self, found, entry):
        """Names the first property that an object of this run would have and this one has not."""
        kind = entry["kind"]
        if kind in ROLES:
            marker = found.get("jobTitle") == self._state.data["marker"] or self._state.data["marker"] in (found.get("tags") or ())
            expected = {"displayName": entry["name"], "run marker": True}
            shown = {**found, "run marker": marker}
            if kind == "user":
                expected["userPrincipalName"] = entry["principal"].casefold()
                shown["userPrincipalName"] = str(found.get("userPrincipalName")).casefold()
            if "appId" in entry:
                expected["appId"] = entry["appId"]
        elif kind == "grant":
            expected = {
                "clientId": self._principal(entry["client"]),
                "resourceId": self._principal(entry["resource"]),
                "consentType": "AllPrincipals",
                "scope": sorted(GRANTS[entry["client"], entry["resource"]].split()),
            }
            shown = {**found, "scope": sorted(found.get("scope", "").split())}
        else:
            expected = {
                "principalId": self._principal(entry["client"]),
                "resourceId": self._principal(entry["resource"]),
                "appRoleId": self._state.data["apps"][entry["resource"]]["role"],
            }
            shown = found
        return next((name for name, value in expected.items() if shown.get(name) != value), None)

    def _purge(self, entry):
        """Removes the object from the deleted items, where it would stay for 30 days."""
        path = self._deleted_path(entry)
        found = self._repeat(entry, lambda: self._call_unless_gone("GET", path), last_change(entry))
        if not found:
            return
        self._require_ours(found, entry)
        entry["purging"] = _now(last_change(entry))
        self._state.save()
        try:
            self._delete(path)
        except DirectoryError as error:
            if error.status != 403:
                raise
            raise Refused("it is deleted, and Graph refused to remove it from the deleted items, where it stays for 30 days") from None
