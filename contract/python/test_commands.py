import json
import types
import uuid

import pytest
import requests

from observations import __main__ as commands
from observations.report import RECORD_ONLY, Behaviour, Report
from observations.sanitizer import Sanitizer
from observations.state import State, only_command
from observations.wire import NotObserved, Session, Unanswered

TENANT, CLIENT, OTHER = (str(uuid.uuid4()) for _ in range(3))
CONTOSO = {"id": TENANT, "name": "Contoso", "domain": "contoso.example", "domains": ["contoso.example"]}


@pytest.fixture(autouse=True)
def places(tmp_path, monkeypatch):
    monkeypatch.setattr(commands, "PRIVATE", tmp_path / "private")
    monkeypatch.setattr(commands, "STATE", tmp_path / "private" / "tenant.json")
    monkeypatch.setattr(commands, "REPORTS", tmp_path / "recordings")


@pytest.fixture
def report(monkeypatch):
    """The report of a run whose checks are replaced. It has one line for the run and one fact."""
    data = {"tenant": {"id": TENANT}, "client": CLIENT}
    monkeypatch.setattr(commands, "load_state", lambda _: types.SimpleNamespace(data=data, require_usable=lambda: None))
    made = Report(Sanitizer(), types.SimpleNamespace(write=lambda _: None))
    made.lines.append({"behaviour": "run", "verdict": "run"})
    monkeypatch.setattr(commands, "observe", lambda *_: made)
    return made


def run_observation(command="observe"):
    return commands.run_observation(types.SimpleNamespace(command=command, tenant=TENANT))


def test_crashed_check_costs_only_its_own_facts(report, capsys):
    def broken(_):
        raise KeyError("x")

    report.run([Behaviour("first", "?", {"a": 1}, broken), Behaviour("second", "?", {"b": 2}, lambda _: {"b": 2})], None)
    assert run_observation("sign-in") == 1
    lines = [json.loads(line) for line in (commands.REPORTS / "tenant-user.jsonl").read_text().splitlines()]
    assert [line["verdict"] for line in lines] == ["run", "not observed", "confirmed"]
    shown = capsys.readouterr().err
    assert "These checks failed: first." in shown
    assert f"Next: just tenant sign-in --tenant {TENANT}\n" in shown


def test_failed_request_makes_the_repetition_the_next_step(report, capsys):
    report.add("b", "?", "f", 1, Unanswered("a request failed with ReadTimeout"))
    assert run_observation("sign-in") == 1
    shown = capsys.readouterr()
    assert f"Next: just tenant sign-in --tenant {TENANT}\n" in shown.err
    assert "Next" not in shown.out


def test_report_stays_when_the_writing_of_a_new_one_is_interrupted(report, monkeypatch):
    path = commands.REPORTS / "tenant-app.jsonl"
    path.parent.mkdir()
    path.write_text("good")

    def interrupt(*_):
        raise KeyboardInterrupt

    monkeypatch.setattr("os.replace", interrupt)
    with pytest.raises(KeyboardInterrupt):
        report.write(path)
    assert path.read_text() == "good"


def test_new_report_keeps_every_earlier_one_and_tells_what_is_missing(report, capsys):
    path = commands.REPORTS / "tenant-app.jsonl"
    path.parent.mkdir()
    path.write_text("good")
    report.add("b", "?", "f", 1, NotObserved("the step was skipped"))
    assert run_observation() == run_observation() == 0
    assert (path.parent / "tenant-app-earlier-1.jsonl").read_text() == "good"
    assert len(list(path.parent.iterdir())) == 3
    assert [json.loads(line)["verdict"] for line in path.read_text().splitlines()] == ["run", "not observed"]
    shown = capsys.readouterr().out
    assert f"now {path.parent / 'tenant-app-earlier-1.jsonl'}" in shown
    assert f"1 fact was not observed.\nTo try again: just tenant observe --tenant {TENANT}" in shown


def test_run_says_where_the_withheld_values_are(report, capsys):
    report.add("b", "?", "f", RECORD_ONLY, "somebody")
    assert run_observation("sign-in") == 0
    shown = capsys.readouterr().out
    assert str(next((commands.PRIVATE / "raw").iterdir())) in shown.split("The withheld values are in")[1]
    assert shown.endswith(f"Next: just tenant teardown --tenant {TENANT} --client {CLIENT}\n")


@pytest.mark.parametrize("command", ["teardown", "observe", "sign-in"])
def test_command_for_another_tenant_suggests_the_values_of_the_setup(command, monkeypatch, capsys):
    State.create(commands.STATE, CONTOSO, CLIENT)
    given = ["--client", OTHER] if command == "teardown" else []
    monkeypatch.setattr("sys.argv", ["tenant", command, "--tenant", OTHER, *given])
    assert commands.main() == 1
    shown = capsys.readouterr().err
    assert OTHER not in shown
    assert f"Next: just tenant teardown --tenant {TENANT} --client {CLIENT}" in shown


def run(monkeypatch, capsys, *given):
    monkeypatch.setattr("sys.argv", ["tenant", *given])
    assert commands.main() == 1
    return capsys.readouterr().err


def test_failed_run_of_a_usable_setup_suggests_its_repetition(monkeypatch, capsys):
    State.create(commands.STATE, CONTOSO, CLIENT)
    monkeypatch.setattr(State, "require_usable", lambda _: None)
    assert f"To repeat it: just tenant observe --tenant {TENANT}\n" in run(monkeypatch, capsys, "observe", "--tenant", OTHER)


@pytest.mark.parametrize("command", ["setup", "teardown"])
@pytest.mark.parametrize(
    ("spoil", "text"),
    [
        (lambda path: path.write_text("{"), "Then delete this file"),
        (lambda path: (path.unlink(), path.mkdir()), "cannot be read"),
    ],
)
def test_state_file_that_cannot_be_used_is_explained_by_every_command(monkeypatch, capsys, command, spoil, text):
    State.create(commands.STATE, CONTOSO, CLIENT)
    spoil(commands.STATE)
    shown = run(monkeypatch, capsys, command, "--tenant", TENANT, "--client", CLIENT)
    assert text in shown
    assert "just tenant setup" in shown


def test_cause_of_a_failed_request_is_on_the_terminal_and_in_the_raw_file(monkeypatch, capsys):
    State.create(commands.STATE, CONTOSO, CLIENT)

    def refuse(*_, **__):
        raise requests.exceptions.SSLError("unknown CA of proxy.example")

    def observe(_, service, *__):
        service.token({})

    monkeypatch.setattr(State, "require_usable", lambda _: None)
    monkeypatch.setattr(commands, "observe", observe)
    monkeypatch.setattr(Session, "request", refuse)
    assert "SSLError: unknown CA of proxy.example" in run(monkeypatch, capsys, "observe", "--tenant", TENANT)
    assert "unknown CA of proxy.example" in next((commands.PRIVATE / "raw").iterdir()).read_text()


@pytest.mark.parametrize("command", ["setup", "observe", "sign-in", "teardown"])
def test_command_that_starts_during_another_one_changes_nothing(monkeypatch, capsys, command):
    State.create(commands.STATE, CONTOSO, CLIENT)
    before = commands.STATE.read_text()
    client = ["--client", CLIENT] if command in ("setup", "teardown") else []
    with only_command(commands.PRIVATE):
        assert "is running. Wait until it ends" in run(monkeypatch, capsys, command, "--tenant", TENANT, *client)
    assert commands.STATE.read_text() == before


@pytest.mark.parametrize("command", ["observe", "sign-in"])
def test_unfinished_setup_is_refused_before_a_request(monkeypatch, capsys, command):
    State.create(commands.STATE, CONTOSO, CLIENT)
    monkeypatch.setattr(commands, "observe", lambda *_: pytest.fail("a check ran"))
    assert "the setup did not finish" in run(monkeypatch, capsys, command, "--tenant", TENANT)


@pytest.mark.parametrize(("failure", "text"), [(EOFError(), "the input ended"), (OSError(28, "No space left"), "No space left")])
def test_end_of_the_input_and_a_file_error_name_the_next_command(monkeypatch, capsys, failure, text):
    State.create(commands.STATE, CONTOSO, CLIENT)

    def fail(_):
        raise failure

    monkeypatch.setattr(commands, "sign_in_as_administrator", fail)
    shown = run(monkeypatch, capsys, "teardown", "--tenant", TENANT, "--client", CLIENT)
    assert text in shown
    assert f"Next: just tenant teardown --tenant {TENANT} --client {CLIENT}" in shown
