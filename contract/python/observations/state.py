"""The local file that names every object of a setup, and the rules that it has to satisfy."""

import contextlib
import fcntl
import json
import os
import re
import secrets
import time
import uuid
from typing import NotRequired, TypedDict

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization

PREFIX = "fakedoor-observe"
APPS = ("web", "api-a", "api-b", "api-c")
USERS = ("user-1", "user-2")
GRAPH = "graph"
API_SCOPES = ("read", "list", "write")
ROLES = {"user": USERS, "application": APPS, "servicePrincipal": APPS}
GRANTS = {
    ("web", GRAPH): "openid profile offline_access User.Read",
    ("web", "api-a"): "read list",
    ("web", "api-b"): "read",
    ("api-a", "api-b"): "read",
    ("api-b", "api-c"): "read",
    ("api-c", "api-a"): "read",
    ("api-a", "api-a"): "read",
}
# A setup of an earlier version is complete without these.
LATER_GRANTS = {("api-a", "api-a")}
ASSIGNMENT = ("web", "api-a")
DELETION = ("deleting", "deleted", "purging")
LINK_ID = re.compile(r"[A-Za-z0-9_-]{8,200}")


class Refused(Exception):
    """The command stops before it does something that it must not do."""


class Busy(Refused):
    """Another command uses the state."""


class Tenant(TypedDict):
    id: str
    name: str
    domain: str
    domains: list[str]


class Entry(TypedDict):
    """One object of the setup. A grant or an assignment has two ends in place of a name.

    `deleting` is the time before the deletion was sent, and `deleted` the time of its answer.
    `purging` is the time before the removal from the deleted items was sent.
    """

    kind: str
    id: str | None
    requested: float
    deleted: float | None
    deleting: NotRequired[float]
    purging: NotRequired[float]
    role: NotRequired[str]
    name: NotRequired[str]
    principal: NotRequired[str]
    appId: NotRequired[str]
    client: NotRequired[str]
    resource: NotRequired[str]


class App(TypedDict):
    appId: str
    principal: str
    secret: str
    role: NotRequired[str]
    redirectByAddress: NotRequired[bool]


class User(TypedDict):
    id: str
    principal: str
    password: str


class Setup(TypedDict):
    run: str
    marker: str
    started: float
    client: NotRequired[str]
    tenant: Tenant
    objects: list[Entry]
    apps: dict[str, App]
    users: list[User]
    certificate: dict[str, str]
    ends: float
    complete: bool


def object_name(run, role):
    return f"{PREFIX}-{run}-{role}"


def last_change(entry):
    """The time of the last request that created, deleted, or finally removed the object, or of the answer to its deletion if later."""
    return max(entry[name] for name in ("requested", *DELETION) if entry.get(name) is not None)


def describe(entry):
    if entry["kind"] in ROLES:
        return f"{entry['kind']} {entry['name']}"
    return f"{entry['kind']} of {entry['client']} for {entry['resource']}"


def _make_private(directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory.chmod(0o700)
    ignored = directory / ".gitignore"
    if not ignored.exists() or ignored.read_text(encoding="utf-8") != "*\n":
        ignored.write_text("*\n", encoding="utf-8")


@contextlib.contextmanager
def only_command(directory):
    """Keeps every other command away from the state while this one runs. The lock ends with the process at the latest.

    Each command works with its own copy of the state file, so two at once would undo what the other wrote.
    """
    _make_private(directory)
    with open(os.open(directory / "lock", os.O_RDONLY | os.O_CREAT, 0o600), encoding="utf-8") as file:
        try:
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Busy(
                "another command of `just tenant` is running. Wait until it ends, and then repeat this one.\n"
                "If you suspended it with Ctrl-Z, continue it with `fg`"
            ) from None
        yield


class State:
    """Each object is written down before it is requested, so that the teardown can find it after an interruption."""

    def __init__(self, path, data: Setup):
        self.path = path
        self.data = data

    @classmethod
    def load(cls, path):
        """Reads the file, and refuses all of it when one value cannot come from a setup."""
        if not path.exists():
            raise Refused(
                f"{path} does not exist. Without it, no command knows the objects of a setup.\n"
                f"If a setup ran, look in the Entra admin center for users, app registrations, and enterprise\n"
                f"applications whose names start with {PREFIX}-, and delete them there. Tokens of earlier runs\n"
                f"stay in {path.parent / 'raw'} until you delete that directory."
            )
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            _check(data)
        except OSError as error:
            raise Refused(f"{path} cannot be read ({error.strerror}), so nothing was requested. Correct that, and try again.") from None
        except (ValueError, KeyError, TypeError, AttributeError, UnsupportedAlgorithm) as error:
            raise Refused(
                f"{path} is damaged or was changed ({type(error).__name__}: {error}), so nothing was requested.\n"
                f"Restore it, or delete the objects by hand in the Entra admin center. Their names start with {PREFIX}-.\n"
                "Then delete this file, because the setup refuses to start while it exists."
            ) from None
        return cls(path, data)

    @classmethod
    def refuse_existing(cls, path):
        if path.exists():
            cls.load(path)
            raise Refused(f"{path} exists, so there is a setup already. Run the teardown first.")

    @classmethod
    def create(cls, path, tenant, client=None):
        cls.refuse_existing(path)
        _make_private(path.parent)
        data = Setup(
            run=secrets.token_hex(4),
            marker=secrets.token_hex(16),
            started=time.time(),
            tenant=tenant,
            objects=[],
            apps={},
            users=[],
            certificate={},
            ends=0,
            complete=False,
        )
        if client:
            data["client"] = client
        state = cls(path, data)
        state.save()
        return state

    def save(self):
        partial = self.path.with_name(f"{self.path.name}.partial")
        with open(os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as file:
            json.dump(self.data, file, indent=2)
            file.flush()
            os.fsync(file.fileno())
        os.replace(partial, self.path)

    def name(self, role):
        return object_name(self.data["run"], role)

    def find(self, kind, role):
        return next((e for e in self.data["objects"] if e["kind"] == kind and e.get("role") == role), None)

    def require_usable(self):
        if not self.data["complete"]:
            raise Refused("the setup did not finish, or a teardown has started. Run the teardown, then the setup again.")
        if self.data["ends"] < time.time():
            raise Refused("the secrets of the setup have expired. Run the teardown, then the setup again.")


def _require(condition, what):
    if not condition:
        raise ValueError(what)


def _is_guid(value):
    try:
        return str(uuid.UUID(value)) == value.lower()
    except (ValueError, AttributeError, TypeError):
        return False


def _is_time(value):
    return isinstance(value, int | float) and not isinstance(value, bool)


def _every_object():
    """What tells each object of a finished setup from the others."""
    named = {(kind, role, None, None) for kind, roles in ROLES.items() for role in roles}
    return named | {("grant", None, *ends) for ends in GRANTS} | {("assignment", None, *ASSIGNMENT)}


def _check(data):
    _require(isinstance(data, dict), "it holds no setup")
    _require(re.fullmatch(r"[0-9a-f]{8}", data["run"]), "run")
    _require(re.fullmatch(r"[0-9a-f]{32}", data["marker"]), "marker")
    _require("client" not in data or _is_guid(data["client"]), "ID of the application for the setup")
    tenant = data["tenant"]
    _require(_is_guid(tenant["id"]), "ID of the tenant")
    _require(isinstance(tenant["name"], str), "name of the tenant")
    _require(isinstance(tenant["domains"], list), "domain")
    _require(all(isinstance(d, str) and re.fullmatch(r"[\w.-]+", d) for d in [tenant["domain"], *tenant["domains"]]), "domain")
    _require(isinstance(data["complete"], bool) and _is_time(data["ends"]) and _is_time(data["started"]), "complete, ends, or started")
    for entry in data["objects"]:
        _check_entry(entry, data)
    keys = [(e["kind"], e.get("role"), e.get("client"), e.get("resource")) for e in data["objects"]]
    _require(len(keys) == len(set(keys)), "an object is listed twice")
    for role, app in data["apps"].items():
        _require(role in APPS and _is_guid(app["appId"]) and _is_guid(app["principal"]), f"application {role}")
        _require(isinstance(app["secret"], str) and (role == "web" or _is_guid(app["role"])), f"application {role}")
    for user in data["users"]:
        _require(_is_guid(user["id"]) and isinstance(user["principal"], str) and isinstance(user["password"], str), "user")
    if data["complete"]:
        _require(set(data["apps"]) == set(APPS) and len(data["users"]) == len(USERS), "an application or a user is missing")
        missing = _every_object() - set(keys) - {("grant", None, *ends) for ends in LATER_GRANTS}
        _require(all(e["id"] for e in data["objects"]) and not missing, "an object is missing")
        certificate = x509.load_pem_x509_certificate(data["certificate"]["pem"].encode())
        key = serialization.load_pem_private_key(data["certificate"]["key"].encode(), None)
        _require(certificate.public_key() == key.public_key(), "certificate")
        _require(isinstance(data["apps"]["web"]["redirectByAddress"], bool), "redirect URI")


def _check_entry(entry, data):
    kind = entry["kind"]
    _require(kind in (*ROLES, "grant", "assignment"), "kind of an object")
    deletion = [entry[name] for name in DELETION if entry.get(name) is not None]
    times = [data["started"], entry["requested"], *deletion]
    _require(all(_is_time(t) for t in times) and times == sorted(times), "time")
    _require(all(_is_time(entry[name]) for name in ("deleting", "purging") if name in entry), "time")
    _require(entry["deleted"] is None or "deleting" in entry, "time")
    _require("purging" not in entry or entry["deleted"] is not None, "time")
    _require("deleting" not in entry or entry["id"] is not None, "ID of a deleted object")
    if kind in ROLES:
        _require(entry["role"] in ROLES[kind], f"role of the {kind}")
        _require(entry["name"] == object_name(data["run"], entry["role"]), f"name of the {kind}")
        _require(entry["id"] is None or _is_guid(entry["id"]), f"ID of {entry['name']}")
        if kind == "user":
            _require(entry["principal"] == f"{entry['name']}@{data['tenant']['domain']}", f"principal of {entry['name']}")
        if kind == "servicePrincipal" or "appId" in entry:
            _require(_is_guid(entry["appId"]), f"client ID of {entry['name']}")
        return
    ends = (entry["client"], entry["resource"])
    _require(ends in GRANTS if kind == "grant" else ends == ASSIGNMENT, f"ends of the {kind}")
    _require(kind == "grant" or entry["resource"] in data["apps"], f"ends of the {kind}")
    _require(entry["id"] is None or LINK_ID.fullmatch(entry["id"]), f"ID of the {kind}")
