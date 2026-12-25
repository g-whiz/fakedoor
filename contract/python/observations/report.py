"""Behaviours, their verdicts, and the public report with one line for each fact."""

import dataclasses
import itertools
import json
import os
import shutil
import traceback
from collections.abc import Callable

from .sanitizer import Leak
from .vocabulary import WITHHELD, Term, admit
from .wire import Missing, NotAvailable, NotObserved, Unanswered

RECORD_ONLY = None
NOT_COVERED = "not covered"
PARTS = {"fields", "message"}


@dataclasses.dataclass(frozen=True)
class Behaviour:
    name: str
    question: str
    expected: dict
    observe: Callable


def behaviour(registry, name, question, expected):
    """Registers a check. It returns the observed value of each expected fact.

    A generator yields them in parts, and a failure then costs only the parts that it did not yield.
    """

    def register(function):
        registry.append(Behaviour(name, question, expected, function))
        return function

    return register


def attempt[T](function: Callable[..., T], *arguments) -> T | Missing:
    """Returns the result, or the exception that says why there is none."""
    try:
        return function(*arguments)
    except Missing as reason:
        return reason


class Report:
    def __init__(self, sanitizer, capture, say=print):
        self._sanitizer = sanitizer
        self._capture = capture
        self._say = say
        self._shown = []
        self.lines = []
        self.crashed = {}
        self.unanswered = 0

    def run(self, behaviours, context):
        """Runs every check. One that fails does not stop the others."""
        for number, item in enumerate(behaviours, start=1):
            self._say(f"check {number} of {len(behaviours)}: {item.name}")
            observed, missing = {}, NotObserved("the check did not report it")
            try:
                found = item.observe(context)
                for part in [found] if isinstance(found, dict) else found:
                    observed |= part
            except Missing as reason:
                missing = reason
            except Exception as error:
                self.crashed[item.name] = traceback.format_exc()
                self._capture.write({"behaviour": item.name, "failure": self.crashed[item.name]})
                missing = NotObserved(f"the check failed with {type(error).__name__}")
            self._add_all(item, observed, missing)

    def run_nothing(self, behaviours, reason):
        """Gives every fact the reason why no check could start."""
        for item in behaviours:
            self._add_all(item, {}, reason)

    def _add_all(self, item, observed, missing):
        for fact, expected in item.expected.items():
            self.add(item.name, item.question, fact, expected, observed.get(fact, missing))

    def add(self, name, question, fact, expected, observed):
        """Adds a line that holds only members of the closed sets, and says what kind of value it withholds."""
        withheld = []
        fact = self._admit(fact, withheld) if isinstance(fact, Term) else fact
        line = {"behaviour": name, "question": question, "fact": fact, "expected": expected}
        if isinstance(observed, Exception):
            line |= {"observed": None, "verdict": "not available" if isinstance(observed, NotAvailable) else "not observed"}
            line["reason"] = observed.text
            self.unanswered += isinstance(observed, Unanswered)
            if observed.outcome is not None:
                self._show(line, observed.text, self._admit(observed.outcome, withheld), withheld)
        elif expected is not RECORD_ONLY and observed == self._sanitizer.fill(expected):
            line |= {"observed": expected, "verdict": "confirmed"}
        else:
            line |= {"observed": None, "verdict": "recorded" if expected is RECORD_ONLY else "differs"}
            self._show(line, None, self._admit(observed, withheld), withheld)
        if withheld:
            line["withheld"] = sorted(set(withheld))
        self.lines.append(line)

    def _show(self, line, reason, value, withheld):
        """Puts a value of the service into a line, as the end of its reason or as the observation."""
        value = self._checked(value, withheld)
        if reason is None:
            line["observed"] = value
        else:
            line["reason"] = f"{reason}: {value}"
        self._shown.append((line, reason, value))

    def check_again(self):
        """Searches every value of the service again, because a later answer can make a private value known."""
        shown, self._shown = self._shown, []
        for line, reason, value in shown:
            withheld = line.pop("withheld", [])
            self._show(line, reason, value, withheld)
            if withheld:
                line["withheld"] = sorted(set(withheld))

    def _admit(self, value, withheld):
        if isinstance(value, dict):
            if not value.keys() <= PARTS:
                withheld.append("name of a part")
                return WITHHELD
            return {name: self._admit(item, withheld) for name, item in value.items()}
        if isinstance(value, list | tuple):
            return [self._admit(item, withheld) for item in value]
        if isinstance(value, bool | int | float):
            return value
        kind = getattr(value, "kind", "text")
        text = admit(value, self._sanitizer.replace) if isinstance(value, str) else WITHHELD
        if WITHHELD in text:
            withheld.append(kind)
        return text

    def _checked(self, value, withheld):
        """Searches an admitted value for anything private once more. The names in a dict are members of PARTS."""
        try:
            self._sanitizer.check(list(value.values()) if isinstance(value, dict) else value)
        except Leak as leak:
            withheld.append(str(leak))
            return WITHHELD
        return value

    def text(self):
        return "".join(json.dumps(line) + "\n" for line in self.lines)

    def write(self, path):
        """Writes the report, and returns the path of a copy of an earlier one, which can hold more facts."""
        path.parent.mkdir(parents=True, exist_ok=True)
        partial = path.with_name(f".{path.name}.partial")
        partial.write_text(self.text(), encoding="utf-8")
        kept = None
        if path.exists():
            names = (path.with_stem(f"{path.stem}-earlier-{number}") for number in itertools.count(1))
            kept = next(name for name in names if not name.exists())
            shutil.copy2(path, kept)
        os.replace(partial, path)
        return kept

    def failed(self):
        """The facts that are not as expected, or that a check should have observed and did not."""
        return [i for i in self.lines if i["verdict"] in ("differs", "not observed") and i["behaviour"] != NOT_COVERED]

    def summary(self):
        counts = {}
        for line in self.lines[1:]:
            kind = "left out" if line["behaviour"] == NOT_COVERED else line["verdict"]
            counts[kind] = counts.get(kind, 0) + 1
        changed = [f"  differs: {i['behaviour']}, {i['fact']}" for i in self.lines if i["verdict"] == "differs"]
        missing = [
            f"  {i['verdict']}: {i['behaviour']}, {i['fact']}: {i['reason']}"
            for i in self.lines
            if "reason" in i and i["behaviour"] != NOT_COVERED
        ]
        withheld = [f"  withheld: {i['behaviour']}, {i['fact']}: {', '.join(i['withheld'])}" for i in self.lines if "withheld" in i]
        totals = ", ".join(f"{count} {verdict}" for verdict, count in sorted(counts.items()))
        if withheld:
            withheld.append(f"Lines that withhold a value: {len(withheld)}")
        return "\n".join([*changed, *missing, *withheld, totals])
