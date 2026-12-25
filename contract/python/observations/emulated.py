"""Runs the checks for a real tenant against a new emulator, and prints the report."""

import argparse
import contextlib
import functools
import os
import pathlib
import sys
import tempfile
import uuid

from emulator import Emulator

from .browser import EmulatorBrowser
from .directory import EmulatorDirectory
from .provision import confirm_tenant, set_up
from .run import observe
from .state import State
from .wire import Capture, Service

SHORTEST_LIFETIME_SECONDS = 3600


def observe_emulator(phase):
    """Sets a tenant of a new emulator up as a real one, and runs the same checks."""
    with tempfile.TemporaryDirectory() as name:
        directory = pathlib.Path(name)
        emulator = Emulator("a", directory)
        try:
            return observe_running_emulator(phase, emulator, directory)
        finally:
            emulator.stop()


def observe_running_emulator(phase, emulator, directory):
    say = functools.partial(print, file=sys.stderr)
    os.environ["REQUESTS_CA_BUNDLE"] = str(emulator.ca_file)
    tenant = str(uuid.uuid4())
    control = EmulatorDirectory(emulator, tenant, f"t{tenant[:8]}.test")
    state = State.create(directory / "state" / "tenant.json", confirm_tenant(control, tenant, lambda _: "Observed Tenant"))
    set_up(control, state, say)
    state = State.load(state.path)
    state.require_usable()
    if phase == "user":
        apps = {role: f"/applications/{app['appId']}" for role, app in state.data["apps"].items()}
        control.control("PATCH", apps["web"], {"autoApproveUser": state.data["users"][0]["id"]})
        # A random lifetime of the assertion could by chance be longer than that of every token from an exchange.
        control.control("PATCH", apps["api-a"], {"accessTokenLifetimeSeconds": SHORTEST_LIFETIME_SECONDS})
    with contextlib.closing(Capture(directory / "raw", phase)) as capture:
        service = Service(emulator.base, tenant, capture, is_emulator=True, say=say)
        return observe(phase, service, state.data, capture, EmulatorBrowser(service), say)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("app", "user"))
    report = observe_emulator(parser.parse_args().phase)
    sys.stdout.write(report.text())
    print(*report.crashed.values(), report.summary(), sep="\n", file=sys.stderr)
    return 1 if report.failed() else 0


if __name__ == "__main__":
    sys.exit(main())
