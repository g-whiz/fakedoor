import copy
import datetime
import json
import re
import stat
import time
import types
import uuid

import pytest

from certificate import Certificate
from observations.directory import DirectoryError, PauseTooLong
from observations.provision import confirm_contents, confirm_tenant, set_up, tear_down
from observations.state import PREFIX, Busy, Refused, State, only_command

TENANT = "3f2b8c1e-9d4a-4b7c-8e21-5a6f7b8c9d0e"
REFUSED = DirectoryError("POST", "/", 403, "Authorization_RequestDenied", "")
UNAVAILABLE = DirectoryError("POST", "/", 503, "ServiceUnavailable", "")
LOST = ConnectionError("the answer was lost")
GRAPH_PRINCIPAL = str(uuid.uuid4())
THEIR_USER, THEIR_APP, THEIR_CLIENT, THEIR_PRINCIPAL, THEIR_DELETED_APP = (str(uuid.uuid4()) for _ in range(5))
COLLECTIONS = {
    "user": "users",
    "application": "applications",
    "servicePrincipal": "servicePrincipals",
    "grant": "oauth2PermissionGrants",
    "assignment": "appRoleAssignedTo",
}
THEIR_GRANT, THEIR_ASSIGNMENT = "their-grant-0000", "their-assignment-0000"


class FakeGraph:
    """A directory in memory that already holds objects of somebody else."""

    def __init__(self):
        self.live = {
            "users": {THEIR_USER: {"id": THEIR_USER, "displayName": "Their User"}},
            "applications": {THEIR_APP: {"id": THEIR_APP, "displayName": "Their App", "appId": THEIR_CLIENT}},
            "servicePrincipals": {
                GRAPH_PRINCIPAL: {"id": GRAPH_PRINCIPAL, "displayName": "Microsoft Graph"},
                THEIR_PRINCIPAL: {"id": THEIR_PRINCIPAL, "displayName": "Their App", "appId": THEIR_CLIENT},
            },
            "oauth2PermissionGrants": {THEIR_GRANT: {"id": THEIR_GRANT, "clientId": THEIR_PRINCIPAL}},
            "appRoleAssignedTo": {THEIR_ASSIGNMENT: {"id": THEIR_ASSIGNMENT, "resourceId": THEIR_PRINCIPAL}},
        }
        self.deleted = {THEIR_DELETED_APP: {"id": THEIR_DELETED_APP, "displayName": "Deleted", "appId": str(uuid.uuid4())}}
        self.fail_after = None
        self.failure = REFUSED
        self.refuse_purge = False
        self.hidden = ()
        self.calls = []

    def snapshot(self):
        return json.dumps([self.live, self.deleted], sort_keys=True)

    def call(self, method, path, body=None, settle=(), **query):
        self.calls.append((method, path))
        parts = path.strip("/").split("/")
        if parts == ["organization"]:
            domains = [{"name": "contoso.example", "isDefault": True}]
            return {"value": [{"id": TENANT, "displayName": "Contoso", "verifiedDomains": domains}]}
        if path.startswith("/servicePrincipals(appId="):
            return self.live["servicePrincipals"][GRAPH_PRINCIPAL]
        if parts[-1] == "addPassword":
            return {"secretText": f"secret-{uuid.uuid4()}"}
        if parts[0] == "directory":
            return self._deleted_item(method, path, parts[2])
        collection = next(name for name in reversed(parts) if name in self.live)
        identifier = parts[-1] if parts[-1] != collection else None
        return getattr(self, f"_{method.lower()}")(path, self.live[collection], identifier, body, query)

    def _deleted_item(self, method, path, identifier):
        if identifier not in self.deleted or identifier in self.hidden:
            raise DirectoryError(method, path, 404, "Request_ResourceNotFound", "")
        if method == "GET":
            return self.deleted[identifier]
        if self.refuse_purge:
            raise DirectoryError(method, path, 403, "Authorization_RequestDenied", "")
        del self.deleted[identifier]
        return None

    def _post(self, path, collection, _, body, __):
        if self.fail_after == 0 and self.failure is REFUSED:
            raise REFUSED
        made = {**body, "id": str(uuid.uuid4())}
        if path == "/applications":
            made["appId"] = str(uuid.uuid4())
        if path == "/servicePrincipals":
            made["displayName"] = next(a["displayName"] for a in self.live["applications"].values() if a["appId"] == body["appId"])
        collection[made["id"]] = made
        if self.fail_after == 0:
            raise self.failure
        if self.fail_after is not None:
            self.fail_after -= 1
        return made

    def _patch(self, _, collection, identifier, body, __):
        collection[identifier] |= body

    def _get(self, path, collection, identifier, _, query):
        collection = {key: item for key, item in collection.items() if key not in self.hidden}
        if identifier is None and "$filter" not in query:
            resource = path.split("/")[2] if path.endswith("appRoleAssignedTo") else None
            return {"value": [item for item in collection.values() if item.get("resourceId") == resource]}
        if identifier is None:
            name, value = query["$filter"].split(" eq ")
            return {"value": [item for item in collection.values() if item.get(name) == value.strip("'")]}
        if identifier not in collection:
            raise DirectoryError("GET", path, 404, "Request_ResourceNotFound", "")
        return collection[identifier]

    def _delete(self, path, collection, identifier, _, __):
        if identifier not in collection:
            raise DirectoryError("DELETE", path, 404, "Request_ResourceNotFound", "")
        item = collection.pop(identifier)
        if "displayName" in item:
            self.deleted[identifier] = item
        for links in (self.live["oauth2PermissionGrants"], self.live["appRoleAssignedTo"]):
            for key in [k for k, v in links.items() if identifier in (v.get("clientId"), v.get("principalId"), v.get("resourceId"))]:
                del links[key]


@pytest.fixture
def graph():
    return FakeGraph()


@pytest.fixture
def state(graph, tmp_path):
    tenant = confirm_tenant(graph, TENANT, lambda _: "Contoso")
    return State.create(tmp_path / "private" / "tenant.json", tenant)


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    """A clock that only a pause of the program moves on."""
    now = [time.time()]
    monkeypatch.setattr("time.time", lambda: now[0])
    monkeypatch.setattr("time.monotonic", lambda: now[0])
    monkeypatch.setattr("time.sleep", lambda seconds: now.__setitem__(0, now[0] + seconds))
    return now


def quiet(_):
    pass


def foreign(graph):
    """Everything in the tenant that no setup created."""
    kept = {name: {k: v for k, v in items.items() if k in FakeGraph().live[name]} for name, items in graph.live.items()}
    return copy.deepcopy([kept, graph.deleted.get(THEIR_DELETED_APP)])


def only_deleted_users_are_left(graph):
    left = [item for key, item in graph.deleted.items() if key != THEIR_DELETED_APP]
    return graph.live == FakeGraph().live and all("userPrincipalName" in item for item in left)


def recorded(state, kind, **wanted):
    return next(e for e in state.data["objects"] if e["kind"] == kind and wanted.items() <= e.items())


def test_teardown_leaves_the_tenant_as_the_setup_found_it_except_for_deleted_users(graph, state):
    set_up(graph, state, quiet)
    names = [item["displayName"] for name in ("users", "applications") for item in graph.live[name].values()]
    assert sum(name.startswith(PREFIX) for name in names) == len(names) - 2 == 6
    said = []
    assert tear_down(graph, State.load(state.path), said.append)
    assert only_deleted_users_are_left(graph)
    assert "30 days" in said[-1]
    assert not state.path.exists()


@pytest.mark.parametrize("failure", [REFUSED, UNAVAILABLE, LOST])
@pytest.mark.parametrize("created", range(17))
def test_teardown_finds_everything_after_an_interrupted_setup(graph, state, created, failure):
    graph.fail_after, graph.failure = created, failure
    with pytest.raises((DirectoryError, ConnectionError)):
        set_up(graph, state, quiet)
    assert tear_down(graph, State.load(state.path), quiet)
    assert only_deleted_users_are_left(graph)


def point_at_their_user(graph, state):
    recorded(state, "user")["id"] = THEIR_USER


def point_at_their_application_with_the_right_name(graph, state):
    entry = recorded(state, "application")
    graph.live["applications"][THEIR_APP]["displayName"] = entry["name"]
    entry |= {"id": THEIR_APP, "appId": THEIR_CLIENT}


def point_at_their_principal(graph, state):
    recorded(state, "servicePrincipal", role="web").update(id=THEIR_PRINCIPAL, appId=THEIR_CLIENT)


def point_at_their_grant(graph, state):
    recorded(state, "grant")["id"] = THEIR_GRANT


def point_at_a_grant_of_the_run_for_another_api(graph, state):
    first, second = (recorded(state, "grant", client="web", resource=resource) for resource in ("api-a", "api-b"))
    first["id"], second["id"] = second["id"], first["id"]


def point_at_their_assignment(graph, state):
    recorded(state, "assignment")["id"] = THEIR_ASSIGNMENT
    recorded(state, "servicePrincipal", role="api-a").update(id=THEIR_PRINCIPAL, appId=THEIR_CLIENT)


def point_at_their_deleted_application(graph, state):
    entry = recorded(state, "application")
    graph.deleted[THEIR_DELETED_APP]["displayName"] = entry["name"]
    now = time.time()
    entry |= {"id": THEIR_DELETED_APP, "appId": graph.deleted[THEIR_DELETED_APP]["appId"], "deleting": now, "deleted": now}


@pytest.mark.parametrize(
    "change",
    [
        point_at_their_user,
        point_at_their_application_with_the_right_name,
        point_at_their_principal,
        point_at_their_grant,
        point_at_a_grant_of_the_run_for_another_api,
        point_at_their_assignment,
        point_at_their_deleted_application,
    ],
)
def test_changed_state_file_deletes_no_object_that_the_run_did_not_create(graph, state, change):
    set_up(graph, state, quiet)
    change(graph, state)
    state.save()
    before = foreign(graph)
    assert not tear_down(graph, State.load(state.path), quiet)
    assert foreign(graph) == before
    assert state.path.exists()


@pytest.mark.parametrize(
    ("kind", "change"),
    [
        ("application", {"name": "Their App"}),
        ("application", {"name": None, "id": None}),
        ("user", {"principal": "somebody@contoso.example"}),
        ("user", {"id": "x/../../users/somebody"}),
        ("user", {"kind": "group"}),
        ("user", {"role": "admin"}),
        ("grant", {"client": "api-c", "resource": "graph"}),
        ("grant", {"id": "../users/somebody"}),
        ("assignment", {"resource": "x/../../users/somebody?"}),
        ("servicePrincipal", {"appId": "' or true"}),
        ("user", {"requested": 0}),
        ("user", {"deleting": 1}),
        ("user", {"deleted": 4_000_000_000}),
        ("user", {"requested": True}),
        ("user", {"deleting": None}),
        ("application", {"purging": 4_000_000_000}),
    ],
)
def test_state_file_with_an_impossible_value_is_refused_as_a_whole(graph, state, kind, change):
    set_up(graph, state, quiet)
    recorded(state, kind).update(change)
    state.save()
    with pytest.raises(Refused, match="was changed"):
        State.load(state.path)


def forget_the_id_of_a_deletion(data):
    data["complete"] = False
    data["objects"][0].update(id=None, deleting=data["objects"][0]["requested"])


@pytest.mark.parametrize(
    ("change", "rule"),
    [
        (lambda data: data.update(run="0A1B2C3D"), "run"),
        (lambda data: data.update(marker="0a1b"), "marker"),
        (lambda data: data.update(client="setup-client"), "ID of the application for the setup"),
        (lambda data: data["tenant"].update(id="contoso.example"), "ID of the tenant"),
        (lambda data: data["tenant"].update(name=None), "name of the tenant"),
        (lambda data: data["tenant"].update(domain="contoso.example' or '1"), "domain"),
        (lambda data: data["tenant"].update(domains="contoso"), "domain"),
        (lambda data: data.update(ends="tomorrow"), "complete, ends, or started"),
        (lambda data: data["objects"].append(data["objects"][0]), "an object is listed twice"),
        (lambda data: data["apps"]["web"].update(appId="web"), "application web"),
        (lambda data: data["apps"]["api-a"].update(role="Data.Read.All"), "application api-a"),
        (lambda data: data["apps"]["api-a"].pop("role"), "KeyError: 'role'"),
        (lambda data: data["users"][0].update(password=None), "user"),
        (lambda data: data["users"].pop(), "an application or a user is missing"),
        (lambda data: data["objects"].pop(), "an object is missing"),
        (forget_the_id_of_a_deletion, "ID of a deleted object"),
        (lambda data: data["objects"][0].update(id=None), "an object is missing"),
        (lambda data: data["certificate"].update(pem="x"), "Unable to load PEM file.*"),
        (lambda data: data["certificate"].update(key=Certificate("other", datetime.timedelta(days=1)).private_key), "certificate"),
        (lambda data: data["apps"]["web"].pop("redirectByAddress"), "KeyError: 'redirectByAddress'"),
        (lambda data: data["apps"]["web"].update(redirectByAddress="no"), "redirect URI"),
        (lambda data: data.update(complete=False, apps={}), "ends of the assignment"),
    ],
)
def test_setup_with_an_impossible_value_is_refused_by_its_rule(graph, state, change, rule):
    set_up(graph, state, quiet)
    State.load(state.path)
    change(state.data)
    state.save()
    with pytest.raises(Refused, match=rf"{rule if rule.endswith(".*") else re.escape(rule)}\)"):
        State.load(state.path)


@pytest.mark.parametrize("text", ["", "[]", "{}", '{"run": 1}', '{"run": "0a1b2c3d", "marker": null}', "\xff"])
def test_damaged_state_file_is_refused(state, text):
    state.path.write_bytes(text.encode("latin-1"))
    with pytest.raises(Refused, match="damaged"):
        State.load(state.path)


def test_unfinished_setup_is_for_the_teardown_only(graph, state):
    graph.fail_after = 5
    with pytest.raises(DirectoryError):
        set_up(graph, state, quiet)
    with pytest.raises(Refused, match="did not finish"):
        State.load(state.path).require_usable()


@pytest.mark.parametrize(("client", "resource", "is_usable"), [("api-a", "api-a", True), ("api-a", "api-b", False)])
def test_setup_of_an_earlier_version_lacks_only_the_grant_that_came_later(graph, state, client, resource, is_usable):
    set_up(graph, state, quiet)
    state.data["objects"].remove(recorded(state, "grant", client=client, resource=resource))
    state.save()
    if is_usable:
        State.load(state.path).require_usable()
    else:
        with pytest.raises(Refused, match="an object is missing"):
            State.load(state.path)


def test_expired_setup_is_refused(graph, state, clock):
    set_up(graph, state, quiet)
    state.require_usable()
    clock[0] += 8 * 24 * 3600
    with pytest.raises(Refused, match="expired"):
        state.require_usable()


@pytest.mark.parametrize("known", [True, False])
def test_object_that_graph_does_not_show_yet_is_not_called_removed(graph, state, clock, known):
    set_up(graph, state, quiet)
    entry = recorded(state, "user")
    graph.hidden = (entry["id"],)
    if not known:
        entry["id"] = None
    said = []
    assert not tear_down(graph, state, said.append)
    assert said[-1].endswith(entry["name"])
    assert [e["name"] for e in State.load(state.path).data["objects"]] == [entry["name"]]
    graph.hidden = ()
    clock[0] += 3600
    assert tear_down(graph, State.load(state.path), quiet)
    assert only_deleted_users_are_left(graph)


@pytest.mark.parametrize(("known", "outcome"), [(True, "deleted"), (False, "was not created")])
def test_absence_counts_only_ten_minutes_after_the_request(graph, state, clock, known, outcome):
    set_up(graph, state, quiet)
    entry = recorded(state, "user")
    del graph.live["users"][entry["id"]]
    if not known:
        entry["id"] = None
    said = []
    assert not tear_down(graph, state, said.append)
    assert sum("Looking again" in text for text in said) == 1
    clock[0] += 600
    said.clear()
    assert tear_down(graph, State.load(state.path), said.append)
    assert said[0] == f"user {entry['name']}: {outcome}"
    assert not state.path.exists()


@pytest.mark.parametrize("own", [True, False])
def test_object_without_a_recorded_id_stays_when_it_is_not_certain_which_one_it_is(graph, state, clock, own):
    set_up(graph, state, quiet)
    entry = recorded(state, "application")
    twin = {**graph.live["applications"][entry["id"]], "id": str(uuid.uuid4())}
    if not own:
        del graph.live["applications"][entry["id"]]
        twin["tags"] = []
    graph.live["applications"][twin["id"]] = twin
    entry["id"] = None
    clock[0] += 3600
    named = {key for key, item in graph.live["applications"].items() if item["displayName"] == entry["name"]}
    said = []
    assert not tear_down(graph, state, said.append)
    assert named <= graph.live["applications"].keys()
    assert any(("several objects match" if own else "does not have the marker") in text for text in said)
    assert entry in State.load(state.path).data["objects"]


@pytest.mark.parametrize("collection", ["applications", "users", "oauth2PermissionGrants"])
def test_deletion_whose_answer_was_lost_is_not_confirmed_by_one_absence(graph, state, clock, collection):
    set_up(graph, state, quiet)
    clock[0] += 3600
    delete = graph._delete

    def lose_the_answer(path, *rest):
        delete(path, *rest)
        if path.startswith(f"/{collection}/"):
            graph.hidden = (path.rsplit("/")[-1],)
            raise LOST

    graph._delete = lose_the_answer
    with pytest.raises(ConnectionError):
        tear_down(graph, state, quiet)
    graph._delete = delete
    assert not tear_down(graph, State.load(state.path), quiet)
    graph.hidden = ()
    clock[0] += 600
    assert tear_down(graph, State.load(state.path), quiet)
    assert only_deleted_users_are_left(graph)


@pytest.mark.parametrize("kind", ["user", "assignment"])
def test_deletion_that_finds_nothing_is_no_confirmation(graph, state, clock, kind):
    set_up(graph, state, quiet)
    clock[0] += 3600
    entry = recorded(state, kind)
    delete = graph._delete

    def know_nothing(path, collection, identifier, *rest):
        if identifier == entry["id"]:
            raise DirectoryError("DELETE", path, 404, "Request_ResourceNotFound", "")
        delete(path, collection, identifier, *rest)

    graph._delete = know_nothing
    assert not tear_down(graph, state, quiet)
    assert entry in State.load(state.path).data["objects"]
    graph._delete = delete
    assert tear_down(graph, State.load(state.path), quiet)
    assert only_deleted_users_are_left(graph)


def test_absence_after_a_slow_deletion_counts_from_its_answer(graph, state, clock):
    set_up(graph, state, quiet)
    entry = recorded(state, "application")
    delete = graph._delete

    def answer_late(path, *rest):
        delete(path, *rest)
        if path.endswith(entry["id"]):
            clock[0] += 1200
            graph.hidden = (entry["id"],)

    graph._delete = answer_late
    assert not tear_down(graph, state, quiet)
    graph.hidden = ()
    assert tear_down(graph, State.load(state.path), quiet)


@pytest.mark.parametrize("somebody_else", [False, True])
def test_deletion_whose_answer_was_lost_is_confirmed_by_our_object_among_the_deleted_items(graph, state, clock, somebody_else):
    set_up(graph, state, quiet)
    entry = recorded(state, "application")
    delete = graph._delete

    def lose_the_answer(path, *rest):
        delete(path, *rest)
        if path.endswith(entry["id"]):
            raise LOST

    graph._delete = lose_the_answer
    with pytest.raises(ConnectionError):
        tear_down(graph, state, quiet)
    graph._delete = delete
    if somebody_else:
        graph.deleted[entry["id"]]["tags"] = []
    before = clock[0]
    assert tear_down(graph, State.load(state.path), quiet) is not somebody_else
    assert clock[0] == before
    assert (entry["id"] in graph.deleted) is somebody_else
    if somebody_else:
        assert recorded(State.load(state.path), "application")["deleted"] is None


@pytest.mark.parametrize("failure", [DirectoryError("DELETE", "/", 404, "Request_ResourceNotFound", ""), UNAVAILABLE, LOST])
def test_purge_without_a_confirmation_starts_the_ten_minutes_again(graph, state, clock, failure):
    set_up(graph, state, quiet)
    graph.refuse_purge = True
    assert not tear_down(graph, state, quiet)
    graph.refuse_purge = False
    clock[0] += 3600
    asked = clock[0]
    answer = graph._deleted_item

    def fail(method, path, identifier):
        if method == "DELETE":
            raise failure
        return answer(method, path, identifier)

    graph._deleted_item = fail
    if failure is LOST:
        with pytest.raises(ConnectionError):
            tear_down(graph, State.load(state.path), quiet)
    else:
        assert not tear_down(graph, State.load(state.path), quiet)
    graph._deleted_item = answer
    graph.hidden = [item["id"] for item in State.load(state.path).data["objects"] if item.get("purging", 0) >= asked]
    assert graph.hidden
    assert not tear_down(graph, State.load(state.path), quiet)
    assert set(graph.hidden) <= graph.deleted.keys()
    graph.hidden = ()
    assert tear_down(graph, State.load(state.path), quiet)
    assert only_deleted_users_are_left(graph)


def test_purge_whose_answer_was_lost_is_confirmed_ten_minutes_after_the_purge(graph, state, clock):
    set_up(graph, state, quiet)
    graph.refuse_purge = True
    assert not tear_down(graph, state, quiet)
    graph.refuse_purge = False
    clock[0] += 3600
    answer = graph._deleted_item

    def lose_the_answer(method, path, identifier):
        found = answer(method, path, identifier)
        if method == "DELETE":
            raise LOST
        return found

    graph._deleted_item = lose_the_answer
    with pytest.raises(ConnectionError):
        tear_down(graph, state, quiet)
    graph._deleted_item = answer
    assert not tear_down(graph, State.load(state.path), quiet)
    clock[0] += 600
    assert tear_down(graph, State.load(state.path), quiet)
    assert only_deleted_users_are_left(graph)


def test_setup_is_not_usable_after_a_teardown_started(graph, state):
    set_up(graph, state, quiet)

    def interrupt(*_):
        raise KeyboardInterrupt

    graph._delete = interrupt
    with pytest.raises(KeyboardInterrupt):
        tear_down(graph, state, quiet)
    with pytest.raises(Refused, match="a teardown has started"):
        State.load(state.path).require_usable()


@pytest.mark.parametrize("during_the_setup", [False, True])
def test_clock_that_was_corrected_backwards_does_not_block_the_teardown(graph, state, clock, during_the_setup):
    clock[0] -= 3600 * during_the_setup
    set_up(graph, state, quiet)
    clock[0] -= 3600
    state = State.load(state.path)
    graph.refuse_purge = True
    assert not tear_down(graph, state, quiet)
    graph.refuse_purge = False
    assert tear_down(graph, State.load(state.path), quiet)


def test_grants_of_a_service_principal_that_somebody_deleted_do_not_block_the_teardown(graph, state, clock):
    set_up(graph, state, quiet)
    principal = recorded(state, "servicePrincipal", role="api-c")["id"]
    graph._delete(f"/servicePrincipals/{principal}", graph.live["servicePrincipals"], principal, None, None)
    clock[0] += 3600
    said = []
    assert tear_down(graph, state, said.append)
    assert sum("went with its service principal" in text for text in said) == 2
    assert only_deleted_users_are_left(graph)


def test_grant_stays_when_the_state_file_does_not_name_its_service_principal(graph, state):
    set_up(graph, state, quiet)
    state.data["objects"].remove(recorded(state, "servicePrincipal", role="api-c"))
    assert not tear_down(graph, state, quiet)
    assert {(e["client"], e["resource"]) for e in state.data["objects"] if e["kind"] == "grant"} == {("api-b", "api-c"), ("api-c", "api-a")}


@pytest.mark.parametrize(
    ("kind", "change"),
    [
        ("user", {"jobTitle": "Baker"}),
        ("user", {"displayName": "Zoe"}),
        ("user", {"userPrincipalName": "zoe@contoso.example"}),
        ("application", {"tags": []}),
        ("application", {"displayName": "Bakery"}),
        ("application", {"appId": THEIR_CLIENT}),
        ("servicePrincipal", {"tags": []}),
        ("servicePrincipal", {"displayName": "Bakery"}),
        ("servicePrincipal", {"appId": THEIR_CLIENT}),
        ("assignment", {"principalId": THEIR_PRINCIPAL}),
        ("assignment", {"appRoleId": str(uuid.UUID(int=1))}),
    ],
)
def test_object_that_differs_in_one_property_stays(graph, state, kind, change):
    set_up(graph, state, quiet)
    entry = recorded(state, kind)
    items = graph.live[COLLECTIONS[kind]]
    items[entry["id"]].update(change)
    assert not tear_down(graph, state, quiet)
    assert entry["id"] in items
    assert entry in state.data["objects"]


def test_deleted_application_that_graph_does_not_list_yet_is_purged_later(graph, state):
    set_up(graph, state, quiet)
    entry = recorded(state, "application")
    delete = graph._delete

    def delete_and_hide(path, *rest):
        delete(path, *rest)
        if path.endswith(entry["id"]):
            graph.hidden = (entry["id"],)

    graph._delete = delete_and_hide
    assert not tear_down(graph, state, quiet)
    graph.hidden = ()
    assert tear_down(graph, State.load(state.path), quiet)
    assert only_deleted_users_are_left(graph)


@pytest.mark.parametrize("change", [{"resourceId": THEIR_PRINCIPAL}, {"scope": "read write"}, {"consentType": "Principal"}])
def test_grant_that_somebody_changed_stays(graph, state, change):
    set_up(graph, state, quiet)
    entry = recorded(state, "grant")
    graph.live["oauth2PermissionGrants"][entry["id"]].update(change)
    assert not tear_down(graph, state, quiet)
    assert entry["id"] in graph.live["oauth2PermissionGrants"]
    left = [(e["kind"], e["role"]) for e in state.data["objects"] if "role" in e]
    assert left == [("application", "web"), ("servicePrincipal", "web")]
    assert all(e["id"] in graph.live[COLLECTIONS[e["kind"]]] for e in state.data["objects"])


def test_application_stays_while_its_service_principal_is_not_confirmed(graph, state):
    graph.fail_after = 4
    with pytest.raises(DirectoryError):
        set_up(graph, state, quiet)
    application, principal = (recorded(state, kind, role="web") for kind in ("application", "servicePrincipal"))
    graph.hidden = (principal["id"],)
    assert not tear_down(graph, state, quiet)
    assert application["id"] in graph.live["applications"]


def test_refused_purge_is_no_complete_removal(graph, state):
    set_up(graph, state, quiet)
    graph.refuse_purge = True
    assert not tear_down(graph, state, quiet)
    graph.refuse_purge = False
    assert tear_down(graph, State.load(state.path), quiet)
    assert only_deleted_users_are_left(graph)


@pytest.mark.parametrize("answer", ["", "contoso", "yes"])
def test_wrong_display_name_changes_nothing(graph, answer):
    with pytest.raises(Refused):
        confirm_tenant(graph, TENANT, lambda _: answer)
    assert {method for method, _ in graph.calls} == {"GET"}


def test_account_of_another_tenant_is_refused_before_the_question(graph):
    with pytest.raises(Refused):
        confirm_tenant(graph, str(uuid.uuid4()), lambda _: pytest.fail("the owner was asked"))


def test_tenant_in_use_needs_a_second_answer():
    class Counted:
        def __init__(self, count):
            self.count = count

        def call(self, *_, **__):
            return {"value": [{}] * self.count}

    confirm_contents(Counted(1), lambda _: pytest.fail("the owner was asked"), quiet)
    confirm_contents(Counted(2), lambda _: "yes", quiet)
    with pytest.raises(Refused, match="in use"):
        confirm_contents(Counted(2), lambda _: "", quiet)


def test_state_is_readable_by_its_owner_only_and_git_ignores_it(graph, state):
    set_up(graph, state, quiet)
    assert stat.S_IMODE(state.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(state.path.parent.stat().st_mode) == 0o700
    assert (state.path.parent / ".gitignore").read_text() == "*\n"


def test_only_one_command_at_a_time_uses_the_state(tmp_path):
    with only_command(tmp_path / "private"), pytest.raises(Busy, match="is running"), only_command(tmp_path / "private"):
        pytest.fail("two commands ran at once")
    with only_command(tmp_path / "private"):
        pass


def test_files_that_cannot_be_written_do_not_block_a_command(tmp_path):
    with only_command(tmp_path):
        pass
    for name in ("lock", ".gitignore"):
        (tmp_path / name).chmod(0o400)
    with only_command(tmp_path):
        pass


@pytest.mark.parametrize("answer", [None, {}, []])
def test_answer_of_graph_without_a_list_ends_with_a_sentence(answer):
    directory = types.SimpleNamespace(call=lambda *_, **__: answer)
    with pytest.raises(Refused, match="cannot be used"):
        confirm_tenant(directory, TENANT, quiet)


def test_teardown_stops_when_graph_asks_for_a_long_pause(graph, state):
    set_up(graph, state, quiet)
    asked = []

    def busy(method, path, **_):
        asked.append(path)
        raise PauseTooLong(method, path, 429, "with Retry-After", "a pause of 900 s")

    with pytest.raises(PauseTooLong):
        tear_down(types.SimpleNamespace(call=busy), state, quiet)
    assert len(asked) == 1


def test_second_setup_is_refused_while_the_first_exists(state):
    with pytest.raises(Refused):
        State.create(state.path, state.data["tenant"])
