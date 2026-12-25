import contextlib
import email.utils
import json
import stat
import time
import types
import urllib.parse
import uuid

import pytest
import requests

from fake_entra import PERSON, FakeBrowser, FakeEntra, response, token
from observations import browser, vocabulary
from observations.app_checks import TIMES, client_assertion, times, userinfo_bad_token
from observations.browser import OwnerBrowser, graph_token
from observations.context import Context
from observations.directory import DirectoryError, Graph
from observations.emulated import observe_running_emulator
from observations.report import RECORD_ONLY, Behaviour, Report
from observations.run import PHASES, observe
from observations.sanitizer import Sanitizer
from observations.user_checks import _expiry
from observations.vocabulary import WITHHELD, Term, terms
from observations.wire import Capture, Missing, NotAvailable, NotObserved, Page, Reply, Service, Session

WHOLLY_TO_COME = {
    "app": {"password-grant"},
    "user": set(),
}
PARTLY_TO_COME = {
    "app": set(),
    "user": set(),
}


OWN_CLIENT = [("refresh", ".default of the client itself"), ("on-behalf-of-scopes", ".default of the own client ID")]
PARTS_OF_ITS_TOKEN = (", tokens in the response", ", aud of the token", ", scp of the token")


@pytest.fixture
def state():
    apps = {
        role: {"appId": str(uuid.uuid4()), "principal": str(uuid.uuid4()), "secret": f"8Q~{uuid.uuid4().hex}"}
        for role in ("web", "api-a", "api-b", "api-c")
    }
    return {
        "run": "0a1b2c3d",
        "tenant": {"id": str(uuid.uuid4()), "name": "Bakery", "domains": ["bakery.example"]},
        "apps": apps,
        "objects": [],
        "users": [
            {"id": str(uuid.uuid4()), "principal": f"{name}@bakery.example", "password": f"Aa1!{uuid.uuid4().hex}"}
            for name in ("user-1", "user-2")
        ],
    }


@pytest.fixture
def capture(tmp_path):
    with contextlib.closing(Capture(tmp_path / "raw", "test")) as made:
        yield made


@pytest.fixture
def fake_report(state, capture, certificate):
    state["certificate"] = {"pem": certificate.pem, "key": certificate.private_key}

    def run(**switches):
        service = FakeEntra(state, capture, **switches)
        return observe("user", service, state, capture, FakeBrowser(service))

    return run


def verdicts(report, *wanted):
    return {(i["behaviour"], i["fact"]): i for i in report.lines[1:] if i["verdict"] in wanted and i["behaviour"] != "not covered"}


@pytest.mark.emulator_only
@pytest.mark.parametrize("phase", ["app", "user"])
def test_emulator_does_what_the_expectations_say(emulator, tmp_path, phase):
    report = observe_running_emulator(phase, emulator, tmp_path)
    assert not report.failed(), report.summary()
    assert verdicts(report, "confirmed")
    wholly = WHOLLY_TO_COME[phase]
    missing = verdicts(report, "not available")
    assert {fact for fact in missing if fact[0] not in wholly} == PARTLY_TO_COME[phase]
    assert {name for name, _ in missing} >= wholly
    assert not {name for name, _ in verdicts(report, "confirmed", "recorded", "differs")} & wholly
    if phase == "user":
        recorded = verdicts(report, "recorded")
        found = [[recorded[check, f"{fact}{part}"]["observed"] for part in PARTS_OF_ITS_TOKEN] for check, fact in OWN_CLIENT]
        assert found == [[[], "absent", "absent"], [["access_token"], "{api-a}", ["read"]]]
    assert not [line for line in report.lines if line["behaviour"] == "error-text" and WITHHELD == line["observed"]["message"]]


def test_every_check_of_a_user_can_be_confirmed_against_a_complete_service(fake_report):
    report = fake_report()
    assert not verdicts(report, "differs", "not observed", "not available"), report.summary()


@pytest.mark.parametrize(
    ("switch", "fact", "observed"),
    [("cap_expiry", "exp against the assertion", "the same"), ("drop_sid", "sid is the same", "absent")],
)
def test_other_answer_to_an_open_question_is_reported(fake_report, switch, fact, observed):
    line = verdicts(fake_report(**{switch: True}), "differs")["on-behalf-of-token", fact]
    assert line["observed"] == observed


@pytest.mark.parametrize(
    ("answer", "outcome", "tokens", "audience"),
    [
        ("90008", "400 invalid_grant 90008", [], "absent"),
        ("id_token", "200 without an OAuth error", ["id_token"], "{web}"),
    ],
)
def test_answer_to_a_client_that_asks_for_itself_is_recorded(fake_report, answer, outcome, tokens, audience):
    lines = verdicts(fake_report(own_client=answer), "recorded")
    for check, fact in OWN_CLIENT:
        parts = [lines[check, f"{fact}{part}"]["observed"] for part in ("", *PARTS_OF_ITS_TOKEN)]
        assert parts == [outcome, tokens, audience, "absent"]
    assert (("error-text", "90008") in lines) == (answer == "90008")


CAN_BE_CHANCE = "which can be chance"


@pytest.mark.parametrize(
    ("ends", "observed"),
    [
        ([0] * 19, "the same"),
        ([-900] * 18 + [0], "never later, and not always the same"),
        ([-900] * 18 + [0], CAN_BE_CHANCE),
        ([-900] * 18 + [6], "can be later"),
        ([None], "absent"),
    ],
)
def test_expiry_counts_as_capped_only_when_several_tokens_end_with_the_assertion(ends, observed):
    left = list(ends)

    def exchange(*_):
        end = left.pop(0)
        return Reply(response(200, {"access_token": token({}, {} if end is None else {"exp": 5000 + end})}))

    signed_in = types.SimpleNamespace(token=lambda: "t")
    context = types.SimpleNamespace(on_behalf_of=exchange, sign_in=lambda: (None, signed_in), scope=lambda *_: "s")
    first = 5000 if observed in ("the same", "never later, and not always the same") else 4100
    if observed is CAN_BE_CHANCE:
        with pytest.raises(NotObserved, match=CAN_BE_CHANCE):
            _expiry(context, 5000, first)
    else:
        assert _expiry(context, 5000, first) == observed
    assert not left


@pytest.mark.parametrize(
    ("body", "odd", "observed"),
    [
        ({}, {"nbf": None}, {"nbf minus iat": "absent"}),
        (
            {"expires_in": "3600"},
            {},
            {fact: "no number" for fact in TIMES if "expires_in" in fact},
        ),
        ({}, {"exp": 1e400}, {"exp minus iat minus expires_in": "no number"}),
    ],
)
def test_odd_time_is_an_observation_and_costs_no_other_fact(body, odd, observed):
    now = int(time.time())
    held = {"iat": now - 300, "nbf": now - 300, "exp": now + 3600} | odd
    made = response(200, {"expires_in": 3600, "ext_expires_in": 3600, "access_token": token({}, held)} | body)
    made.headers["Date"] = email.utils.formatdate(now, usegmt=True)
    found = times(Reply(made))
    assert found == {**TIMES, "seconds from iat to the response": 300, **observed}


@pytest.mark.parametrize(
    ("body", "fields", "message"),
    [
        ({"error": "invalid_token"}, "no object", "no object"),
        ([], "absent", "absent"),
        ({"error": {"message": "Access token validation failure.", "innerError": "x"}}, ["innerError", "message"], None),
        ({"error": {"message": "IDX14100: JWT of Alice", "innerError": {}}}, ["innerError", "message"], f"IDX14100: {WITHHELD}"),
    ],
)
def test_other_answer_of_userinfo_is_an_observation(capture, body, fields, message):
    answers = [response(200, {"userinfo_endpoint": "https://graph.example/userinfo"}), response(401, body)]
    service = types.SimpleNamespace(url=str, send=lambda *_, **__: answers.pop(0))
    found = userinfo_bad_token(types.SimpleNamespace(service=service))
    assert (found["status"], found["fields"]) == (401, fields)
    shown = recorded(capture, found["message"]).lines[0]
    assert shown["observed"] == (message or "Access token validation failure.")
    assert "Alice" not in json.dumps(shown)


def test_request_that_fails_before_the_first_check_still_gives_a_report(fake_report, pauses, capsys):
    report = fake_report(refusals={"web": 1}, failures={"api-c": 1000}, failure=requests.exceptions.SSLError)
    assert pauses, "no secret was refused before the failure"
    lines = [line for line in report.lines[1:] if line["behaviour"] != "not covered"]
    assert {line["behaviour"] for line in lines} == {check.name for check in PHASES["user"]}
    assert {(line["verdict"], line["reason"]) for line in lines} == {("not observed", "a request failed with SSLError")}
    assert report.unanswered
    assert "SSLError: no answer" in capsys.readouterr().out


def test_failure_costs_only_the_parts_of_a_check_that_came_after_it(capture):
    def halfway(_):
        yield {"a": 1}
        raise KeyError("x")

    report = Report(Sanitizer(), capture)
    report.run([Behaviour("first", "?", {"a": 1, "b": 2}, halfway)], None)
    assert [line["verdict"] for line in report.lines] == ["confirmed", "not observed"]


def test_refused_hop_of_a_chain_is_an_answer(fake_report):
    report = fake_report(refuse_second_hop=True)
    lines = verdicts(report, "differs", "confirmed", "not observed")
    assert lines["on-behalf-of-chain", "first hop, with a 2.0 assertion"]["verdict"] == "confirmed"
    assert lines["on-behalf-of-chain", "second hop, with a 1.0 assertion"]["observed"] == "400 invalid_grant 50013"
    assert lines["on-behalf-of-chain", "third hop, back to the first API"]["verdict"] == "not observed"


def test_report_holds_nothing_of_the_person_the_tenant_or_the_answers(fake_report, state, capture):
    text = fake_report().text()
    shown = json.loads(f'"{json.dumps(text)[1:-1]}"').casefold()
    private = [*PERSON.values(), *PERSON["name"].split(), "bakery", state["tenant"]["id"]]
    private += [value for app in state["apps"].values() for value in app.values()]
    for line in capture.path.read_text().splitlines():
        with contextlib.suppress(ValueError):
            body = json.loads(json.loads(line).get("body", ""))
            private += [body[name] for name in ("access_token", "refresh_token", "id_token", "sub") if name in body]
    readable = "".join(json.dumps(json.loads(line), ensure_ascii=False) for line in text.splitlines()).casefold()
    assert not [value for value in private if value.casefold() in shown or value.casefold() in readable]


def test_raw_answers_are_for_the_owner_only(capture):
    assert stat.S_IMODE(capture.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(capture.path.parent.stat().st_mode) == 0o700


def recorded(capture, *observed):
    """What a report shows of each value, for a tenant and a person with known names."""
    sanitizer = Sanitizer()
    sanitizer.name("tenant-id", "3f2b8c1e-9d4a-4b7c-8e21-5a6f7b8c9d0e")
    sanitizer.name("web", "7c1d2e3f-4a5b-4c6d-9e8f-0a1b2c3d4e5f")
    sanitizer.learn("user-name", "adam")
    report = Report(sanitizer, capture)
    for value in observed:
        report.add("b", "?", "f", RECORD_ONLY, value)
    return report


@pytest.mark.parametrize(
    ("observed", "kind"),
    [
        (Term("message", "The administrator Alice Smith blocks this.", 53003), "message"),
        (Term("message", "Alice Smith", 700016), "message"),
        (Term("UserInfo message", "IDX14100: Alice is refused."), "UserInfo message"),
        (Term("header value", "Bearer realm=Alice"), "header value"),
        (terms("claim name", ["aud", "extn.alice"]), "claim name"),
        (terms("field name", ["alice"]), "field name"),
        (terms("header name", ["x-alice"]), "header name"),
        (terms("parameter name", ["alice"]), "parameter name"),
        (Term("scope", "api://alice/read"), "scope"),
        (Term("scope", "{user-name}"), "scope"),
        (Term("issuer", "https://alice.example/"), "issuer"),
        (Term("outcome", "Alice"), "outcome"),
        (NotObserved("no code", Term("outcome", "Alice")), "outcome"),
        ("Alice", "text"),
        ({"fields": ["Alice"]}, "text"),
        ({"Alice": 1}, "name of a part"),
        (1_766_600_000, "number"),
        (None, "text"),
    ],
)
def test_text_outside_the_closed_sets_is_withheld_with_its_kind(capture, observed, kind):
    report = recorded(capture, observed)
    assert "alice" not in report.text().casefold()
    assert "1766600000" not in report.text()
    assert report.lines[0]["withheld"] == [kind]
    assert "Lines that withhold a value: 1" in report.summary()


@pytest.mark.parametrize(
    ("observed", "shown"),
    [
        (
            Term(
                "message",
                "Application with identifier '7C1D2E3F-4A5B-4C6D-9E8F-0A1B2C3D4E5F' was not found in the directory 'Alice'."
                " This can happen if the application has not been installed by the administrator of the tenant or consented to"
                " by any user in the tenant. You may have sent your authentication request to the wrong tenant.",
                700016,
            ),
            "Application with identifier '{web}' was not found in the directory '{withheld}'.",
        ),
        (Term("outcome", "400 invalid_grant/alice 53003 50076"), "400 invalid_grant/{withheld} 53003 50076"),
        (Term("scope", "api://7c1d2e3f-4a5b-4c6d-9e8f-0a1b2c3d4e5f/read"), "api://{web}/read"),
        (Term("issuer", "https://sts.windows.net/3f2b8c1e-9d4a-4b7c-8e21-5a6f7b8c9d0e/"), "https://sts.windows.net/{tenant-id}/"),
    ],
)
def test_known_text_keeps_its_public_part(capture, observed, shown):
    assert recorded(capture, observed).lines[0]["observed"].startswith(shown)


def test_private_value_that_a_closed_set_admits_withholds_its_line_only(capture, monkeypatch):
    monkeypatch.setitem(vocabulary.SETS, "claim name", {"adam", "aud"})
    lines = recorded(capture, terms("claim name", ["adam"]), terms("claim name", ["aud"])).lines
    assert [line["observed"] for line in lines] == [WITHHELD, ["aud"]]
    assert lines[0]["withheld"] == ["known value"]


NOT_FOUND = (
    "Application with identifier '{web}' was not found in the directory '{tenant-id}'."
    " This can happen if the application has not been installed by the administrator of the tenant or consented to"
    " by any user in the tenant. You may have sent your authentication request to the wrong tenant."
)


@pytest.mark.parametrize(
    ("observed", "shown"),
    [
        (Term("scope", "api://{web}/read"), WITHHELD),
        (Term("audience", "{web}"), WITHHELD),
        (Term("message", NOT_FOUND, 700016), NOT_FOUND.replace("{web}", WITHHELD).replace("{tenant-id}", WITHHELD)),
    ],
)
def test_placeholder_that_the_service_wrote_is_withheld(capture, observed, shown):
    assert recorded(capture, observed).lines[0]["observed"] == shown


def test_value_that_becomes_known_later_is_withheld_in_the_finished_report(state, capture, certificate, monkeypatch):
    def second(context):
        context.sanitizer.learn("user-name", "adam")
        return {"name": Term("claim name", "aud")}

    late = [NotObserved("no code", Term("outcome", "adam")), Term("claim name", "adam")]
    checks = [Behaviour(f"check {n}", "?", {"name": RECORD_ONLY}, lambda _, v=value: {"name": v}) for n, value in enumerate(late)]
    monkeypatch.setitem(PHASES, "app", [*checks, Behaviour("last", "?", {"name": RECORD_ONLY}, second)])
    monkeypatch.setitem(vocabulary.SETS, "claim name", {"adam", "aud"})
    monkeypatch.setattr(vocabulary, "OUTCOMES", ("adam",))
    state["certificate"] = {"pem": certificate.pem, "key": certificate.private_key}
    service = FakeEntra(state, capture)
    lines = observe("app", service, state, capture, None, lambda _: None).lines
    assert lines[1]["reason"] == f"no code: {WITHHELD}"
    assert lines[2]["observed"] == WITHHELD
    assert lines[1]["withheld"] == lines[2]["withheld"] == ["known value"]
    assert lines[3]["observed"] == "aud"


@pytest.mark.parametrize(("code", "shown"), [(50011, "50011"), (6045550199, WITHHELD), (-5001, WITHHELD), (True, WITHHELD)])
def test_error_number_of_the_service_is_shown_only_if_it_can_be_one(state, capture, certificate, monkeypatch, code, shown):
    def ask(context):
        context.service.errors[code] = Reply(response(400, {"error": "invalid_grant", "error_codes": [code]}))
        return {}

    monkeypatch.setitem(PHASES, "app", [Behaviour("ask", "?", {}, ask)])
    state["certificate"] = {"pem": certificate.pem, "key": certificate.private_key}
    lines = observe("app", FakeEntra(state, capture), state, capture, None, lambda _: None).lines
    assert [line["fact"] for line in lines if line["behaviour"] == "error-text"] == [shown]


def test_check_that_fails_does_not_stop_the_others_and_shows_no_message(capture):
    def broken(_):
        raise KeyError("Zoë")

    checks = [Behaviour("first", "?", {"a": 1}, broken), Behaviour("second", "?", {"b": 2}, lambda _: {"b": 2})]
    report = Report(Sanitizer(), capture)
    report.run(checks, None)
    assert [line["verdict"] for line in report.lines] == ["not observed", "confirmed"]
    assert list(report.crashed) == ["first"]
    assert "Zoë" not in json.dumps(report.lines, ensure_ascii=False)


def answers(*given):
    left = list(given)
    return lambda _: left.pop(0)


@pytest.fixture
def owner(state, capture):
    service = Service("https://login.example", state["tenant"]["id"], capture, False)
    return lambda *given: OwnerBrowser(service, answers(*given), lambda _: None)


CALLBACK = "http://localhost:8400/callback"
ASKED = {"state": "s", "redirect_uri": CALLBACK}


@pytest.mark.parametrize(
    "wrong",
    [
        f"{CALLBACK}?code=c&state=old",
        "http://localhost.evil.example:8400/callback?code=c&state=s",
        "1234abcd-0000-4000-8000-000000000000",
        "2026-12-25T10:00:00Z",
        "50011 and more",
        "http://[localhost",
    ],
)
def test_owner_pastes_the_address_after_a_wrong_one(owner, wrong):
    page = owner(wrong, f'"{CALLBACK.removeprefix("http://")}?code=c&state=s"').open("Sign in.", "authorize", ASKED)
    assert page.outcome == "redirect with a code"


def test_pasted_address_is_among_the_raw_answers(owner, capture):
    address = f"{CALLBACK}?error=alice&state=s"
    owner(address).open("Sign in.", "authorize", ASKED)
    assert json.loads(capture.path.read_text()) == {"purpose": "Sign in.", "address": address}


def test_address_without_a_state_counts_after_a_confirmation(owner):
    logout = {"state": "s", "post_logout_redirect_uri": CALLBACK}
    assert owner(CALLBACK, "yes").open("Sign out.", "logout", logout).parameters == []
    with pytest.raises(NotObserved, match="no answer"):
        owner(CALLBACK, "no", CALLBACK, "", CALLBACK, "").open("Sign out.", "logout", logout)


@pytest.mark.parametrize("given", ["50011", "aadsts50011", "AADSTS50011: The redirect URI"])
def test_owner_types_the_number_of_an_error_page(owner, given):
    assert owner(given).open("Wrong.", "authorize", ASKED).outcome == "page 50011"


def test_end_of_the_input_is_no_failure_of_a_check(state, capture):
    def ended(_):
        raise EOFError

    service = Service("https://login.example", state["tenant"]["id"], capture, False)
    with pytest.raises(NotObserved, match="the input ended"):
        OwnerBrowser(service, ended, lambda _: None).open("Sign in.", "authorize", ASKED)


def test_owner_can_skip_a_step(owner):
    with pytest.raises(NotObserved, match="skipped"):
        owner("").open("Sign out.", "logout", {})


@pytest.mark.parametrize(
    ("status", "location", "text", "outcome"),
    [
        (302, "http://localhost:1/?error=login_required&error_description=AADSTS50058%3a+x#", "", "redirect login_required 50058"),
        (302, "http://localhost:1/#code=c", "", "redirect with a code"),
        (302, "https://login.example/next", "", "redirect to another page of the service"),
        (200, "", '$Config={"sErrorCode":"50011"}', "page 50011"),
        (200, "", "<p>AADSTS700016: Application</p>", "page 700016"),
        (200, "", "<title>Sign in</title>", "page without an error"),
    ],
)
def test_answer_of_the_authorize_endpoint_is_classified(status, location, text, outcome):
    made = requests.Response()
    made.status_code, made._content = status, text.encode()
    if location:
        made.headers["Location"] = location
    assert Page.of_response(made).outcome == outcome


def test_page_about_a_missing_feature_is_not_an_answer():
    made = requests.Response()
    made.status_code, made._content = 400, b"fakedoor does not emulate prompt &#39;create&#39;."
    with pytest.raises(NotAvailable):
        Page.of_response(made)


class FakeSession:
    def __init__(self, *statuses, wait="7"):
        self.headers = {}
        self.statuses = list(statuses)
        self.wait = wait

    def request(self, *_, **__):
        made = requests.Response()
        made.status_code = self.statuses.pop(0)
        made.headers["Retry-After"] = self.wait
        made._content = b'{"id": "made"}' if made.ok else b"<html>"
        return made


@pytest.mark.parametrize(
    ("method", "statuses", "settle", "works"),
    [
        ("POST", (429, 201), (), True),
        ("POST", (404, 201), (404,), True),
        ("POST", (404, 201), (), False),
        ("POST", (503, 201), (404,), False),
        ("DELETE", (503, 200), (), True),
        ("DELETE", (504, 200), (), False),
    ],
)
def test_graph_call_is_repeated_only_when_a_repetition_cannot_create_a_second_object(method, statuses, settle, works):
    waits = []
    graph = Graph("token", sleep=waits.append)
    graph._session = FakeSession(*statuses)
    if works:
        assert graph.call(method, "/users", {}, settle=settle) == {"id": "made"}
        assert waits == [7]
    else:
        with pytest.raises(DirectoryError):
            graph.call(method, "/users", {}, settle=settle)
        assert waits == []


@pytest.mark.parametrize(("wait", "waits_made"), [("", [5] * 11), ("300", [300] * 2), ("4000", [])])
def test_graph_call_ends_when_every_attempt_is_refused_or_the_wait_is_too_long(wait, waits_made):
    waits = []
    graph = Graph("token", sleep=waits.append)
    graph._session = FakeSession(*[429] * 12, wait=wait)
    with pytest.raises(DirectoryError, match=f"a pause of {wait} s" if wait else "429"):
        graph.call("GET", "/users")
    assert waits == waits_made


def test_long_pause_is_announced(state, capture, monkeypatch, capsys):
    graph = Graph("token", sleep=lambda _: None)
    graph._session = FakeSession(429, 200, wait="300")
    graph.call("GET", "/users")
    assert capsys.readouterr().out == "Microsoft Graph asks for a pause of 300 s (attempt 2 of 12)\n"
    busy = response(503, {})
    busy.headers["Retry-After"] = "7"
    answering(state, capture, monkeypatch, busy, response(200, {})).token({})
    assert capsys.readouterr().out == "the service asks for a pause of 7 s (attempt 2 of 4)\n"


def test_entry_in_netrc_changes_no_request(tmp_path, monkeypatch):
    file = tmp_path / "netrc"
    file.write_text("default login zoe password hunter2\n")
    monkeypatch.setenv("NETRC", str(file))
    request = requests.Request("GET", "https://graph.example/", headers={"Authorization": "Bearer t"})
    assert Session().prepare_request(request).headers["Authorization"] == "Bearer t"


def answering(state, capture, monkeypatch, *answers):
    left = list(answers)

    def request(*_, **__):
        answer = left.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    service = Service("https://login.example", state["tenant"]["id"], capture, False)
    service.waits = []
    monkeypatch.setattr(Session, "request", request)
    monkeypatch.setattr("time.sleep", service.waits.append)
    return service


@pytest.mark.parametrize("statuses", [[429] * 4, [503] * 4, [502]])
def test_refusal_because_of_load_is_no_fact(state, capture, monkeypatch, statuses):
    service = answering(state, capture, monkeypatch, *[response(status, {}) for status in statuses])
    with pytest.raises(NotObserved, match=str(statuses[0])):
        service.page("authorize", {})


@pytest.mark.parametrize(("asked", "waited"), [("7", 7), (None, 5)])
def test_request_that_works_after_a_pause_counts(state, capture, monkeypatch, asked, waited):
    busy = response(503, {})
    if asked:
        busy.headers["Retry-After"] = asked
    service = answering(state, capture, monkeypatch, busy, response(200, {"access_token": "t"}))
    assert service.token({}).outcome == "token"
    assert service.waits == [waited]


def test_request_is_not_repeated_when_the_service_asks_for_a_long_wait(state, capture, monkeypatch):
    busy = response(429, {})
    busy.headers["Retry-After"] = "4000"
    service = answering(state, capture, monkeypatch, busy)
    with pytest.raises(NotObserved, match="429"):
        service.token({})
    assert service.waits == []


def test_lost_connection_is_no_fact(state, capture, monkeypatch):
    service = answering(state, capture, monkeypatch, requests.ConnectTimeout("to login.example"))
    with pytest.raises(NotObserved) as raised:
        service.page("authorize", {})
    assert str(raised.value) == "a request failed with ConnectTimeout"


@pytest.mark.parametrize("sent", [None, "yesterday"])
def test_answer_without_a_readable_date_or_codes_is_still_an_answer(sent):
    made = response(400, {"error": "invalid_grant", "error_codes": None})
    if sent:
        made.headers["Date"] = sent
    reply = Reply(made)
    assert (reply.date, reply.outcome) == (None, "400 invalid_grant")


@pytest.fixture
def pauses(monkeypatch):
    """A clock that only a pause of the program moves on, and the pauses. It starts at a full second, as a Date header has."""
    now, made = [int(time.time())], []
    monkeypatch.setattr("time.time", lambda: now[0])
    monkeypatch.setattr("time.monotonic", lambda: now[0])
    monkeypatch.setattr("time.sleep", lambda seconds: (made.append(seconds), now.__setitem__(0, now[0] + seconds)))
    return made


@pytest.fixture
def waiting(state, capture, certificate, pauses):
    state["certificate"] = {"pem": certificate.pem, "key": certificate.private_key}

    def make(**switches):
        said = []
        context = Context(FakeEntra(state, capture, **switches), state, Sanitizer(), None, said.append)
        context.said = said
        return context

    return make


@pytest.mark.parametrize(("cause", "paused"), [("refusals", 4), ("failures", 5)])
def test_wait_goes_on_until_two_requests_in_a_row_work(waiting, pauses, cause, paused):
    context = waiting(**{cause: {"api-a": 3, "assertion": 2}})
    context.wait_until_ready()
    assert pauses == [5] * paused
    assert context.service.asked["api-a"] == 5
    assert sum("Trying again" in text for text in context.said) == (2 if cause == "failures" else 0)
    assert not context.service.errors


@pytest.mark.parametrize(("cause", "text"), [("refusals", "is not accepted"), ("failures", "a request failed with ReadTimeout")])
def test_wait_ends_when_a_secret_is_never_accepted(waiting, pauses, cause, text):
    with pytest.raises(NotObserved, match=text):
        waiting(**{cause: {"api-b": 1000}}).wait_until_ready()
    assert 300 <= sum(pauses) <= 310


def test_failure_that_a_repetition_cannot_change_ends_the_wait_at_once(waiting, pauses):
    context = waiting(failures={"web": 1000}, failure=requests.exceptions.SSLError)
    with pytest.raises(NotObserved, match="SSLError"):
        context.wait_until_ready()
    assert pauses == []


def test_failed_request_for_the_certificate_does_not_stop_the_run(waiting):
    context = waiting(failures={"assertion": 1000})
    context.wait_until_ready()
    assert "a request failed with ReadTimeout. The checks start all the same" in context.said


@pytest.mark.parametrize("token", [f"opaque-{'x' * 900}", "e30..aaaa.bbbb.cccc"])
def test_graph_token_that_nobody_can_read_costs_no_fact_and_stays_private(fake_report, token):
    report = fake_report(graph_token=token)
    assert not verdicts(report, "differs", "not observed", "not available"), report.summary()
    assert not report.crashed
    assert token not in report.text()


def test_certificate_that_works_only_by_sha1_is_ready(waiting, pauses):
    waiting(only_sha1=True).wait_until_ready()
    assert pauses == []


@pytest.mark.parametrize("ahead", [11, -11])
def test_clock_that_differs_costs_only_the_facts_of_the_client_assertions(waiting, ahead):
    context = waiting(clock_ahead=ahead)
    context.wait_until_ready()
    assert context.service.asked["assertion"] == 0
    with pytest.raises(NotObserved, match="clock"):
        client_assertion(context)


def test_clock_that_differs_a_little_costs_nothing(waiting):
    assert client_assertion(waiting(clock_ahead=9))["PS256 with x5t#S256"] == "token"


def test_raw_answers_leave_every_credential_of_a_request_out(state, capture, monkeypatch):
    form = {name: f"private-{name}" for name in ("client_secret", "client_assertion", "password", "code_verifier")}
    answering(state, capture, monkeypatch, response(200, {})).token(form | {"scope": "shown"})
    text = capture.path.read_text()
    assert "shown" in text
    assert "private-" not in text


@pytest.mark.emulator_only
def test_administrator_signs_in_by_pasting_the_address_and_gets_no_refresh_token(emulator, tenant):
    client = str(uuid.uuid4())
    user = tenant.control("POST", "/users", {"userPrincipalName": "admin@bakery.example"})["id"]
    app = {"appId": client, "publicClient": {"redirectUris": ["http://localhost"]}, "autoApproveUser": user}
    tenant.control("POST", "/applications", app)
    principal = tenant.control("POST", "/servicePrincipals", {"appId": client})["id"]
    graph = tenant.control("GET", "/servicePrincipals/00000003-0000-0000-c000-000000000000")["id"]
    grant = {"clientId": principal, "resourceId": graph, "consentType": "AllPrincipals", "scope": "openid profile User.Read"}
    tenant.control("POST", "/oauth2PermissionGrants", grant)
    shown = []

    def browser(_):
        address = next(line for line in shown[0].splitlines() if line.startswith("https://"))
        assert "offline_access" not in urllib.parse.unquote_plus(address)
        return requests.get(address, allow_redirects=False, timeout=10).headers["Location"]

    options = {"scopes": ["User.Read"], "instance_discovery": tenant.registration.instance_discovery}
    authority = tenant.registration.authority
    assert graph_token(authority, tenant.id, client, browser, shown.append, **options).count(".") == 2
    shown.clear()
    with pytest.raises(Missing, match="another tenant"):
        graph_token(authority, str(uuid.uuid4()), client, browser, shown.append, **options)
    with pytest.raises(Missing, match="does not belong"):
        graph_token(authority, tenant.id, client, lambda _: "http://localhost/?code=c&state=x", shown.append, **options)


def stub_msal(monkeypatch, failure=None, answer=None):
    class Client:
        def __init__(self, *_, **__):
            if failure:
                general = ValueError("double check your tenant name")
                general.__context__ = ValueError(failure)
                raise general

        def initiate_auth_code_flow(self, *_, **__):
            return {"auth_uri": "https://login.example/authorize", "state": "s"}

        def acquire_token_by_auth_code_flow(self, _, parameters):
            assert parameters["code"] == "c"
            if isinstance(answer, Exception):
                raise answer
            return answer[0] if answer else {"access_token": "token", "id_token_claims": {"tid": "tenant"}}

    monkeypatch.setattr(browser.msal, "PublicClientApplication", Client)


def test_administrator_can_paste_the_address_after_an_empty_line(monkeypatch):
    stub_msal(monkeypatch)
    ask = answers("", "localhost/?code=c&state=s")
    assert graph_token("https://login.example/tenant", "tenant", "client", ask, lambda _: None) == "token"
    with pytest.raises(Missing, match="no address was pasted"):
        graph_token("https://login.example/tenant", "tenant", "client", answers("", "", ""), lambda _: None)


@pytest.mark.parametrize("pasted", ["http://[localhost/?code=c", "localhost/?code=c&state=old", "localhost/?state=s"])
def test_address_that_does_not_belong_to_the_sign_in_is_refused(monkeypatch, pasted):
    stub_msal(monkeypatch)
    with pytest.raises(Missing, match="does not belong to this sign-in"):
        graph_token("https://login.example/tenant", "tenant", "client", lambda _: pasted, lambda _: None)


@pytest.mark.parametrize(
    "answer",
    [ValueError("Expecting value"), AttributeError("no get"), IndexError("no part"), [None], [[]], [{"access_token": "a"}]],
    ids=repr,
)
def test_token_answer_that_cannot_be_used_is_not_blamed_on_the_address(monkeypatch, answer):
    stub_msal(monkeypatch, answer=answer)
    with pytest.raises(Missing, match="token endpoint"):
        graph_token("https://login.example/tenant", "tenant", "client", lambda _: "localhost/?code=c&state=s", lambda _: None)


@pytest.mark.parametrize(("status", "cause"), [(503, browser.msal.exceptions.MsalServiceError), (200, ValueError)])
def test_page_of_a_proxy_in_place_of_a_token_ends_the_sign_in_without_a_log(monkeypatch, caplog, status, cause):
    base = f"https://login.example/{uuid.uuid4()}"
    endpoints = {"authorization_endpoint": f"{base}/authorize", "token_endpoint": f"{base}/token", "issuer": f"{base}/v2.0"}
    answered = {"GET": response(200, endpoints), "POST": response(status, {})}
    answered["POST"]._content = b"<html>"
    monkeypatch.setattr(Session, "request", lambda _, method, *__, **___: answered[method.upper()])
    said = []

    def paste(_):
        address = next(line for line in said[0].splitlines() if line.startswith("https://"))
        return f"localhost/?code=c&state={dict(urllib.parse.parse_qsl(address))['state']}"

    with pytest.raises(Missing, match="token endpoint") as raised:
        graph_token(base, "tenant", "client", paste, said.append, instance_discovery=False)
    assert isinstance(raised.value.__cause__, cause)
    assert not caplog.records


@pytest.mark.parametrize(
    ("failure", "text"),
    [("status: 400, AADSTS90002: not found", "no tenant has the ID"), ("status: 403, blocked", "could not be read.*403, blocked")],
)
def test_unknown_tenant_is_told_from_another_failure(monkeypatch, failure, text):
    stub_msal(monkeypatch, failure)
    with pytest.raises(Missing, match=text):
        graph_token("https://login.example/tenant", "tenant", "client", None, lambda _: None)


@pytest.mark.parametrize(("status", "registered"), [(204, True), (400, False)])
def test_tenant_can_refuse_the_redirect_uri_with_an_address(status, registered):
    from observations.provision import _register_address

    graph = Graph("token", sleep=lambda _: None)
    graph._session = FakeSession(status)
    assert _register_address(graph, {"id": "app"}) is registered
