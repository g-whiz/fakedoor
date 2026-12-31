import inspect
import os
import uuid

import pytest
import requests

from emulator import Certificate, Emulator, Tenant


def pytest_collection_modifyitems(items):
    """Refuses a test that uses the emulator itself without the marker."""
    for item in items:
        used = {"emulator", "tenant"} & inspect.signature(item.function).parameters.keys()
        if used and not item.get_closest_marker("emulator_only"):
            raise pytest.UsageError(f"{item.nodeid} uses {sorted(used)} and is not marked emulator_only")


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item):
    """Closes the control API to a test without the marker, however the test got the emulator.

    Its fixtures ran before, so they could register what the test needs.
    """
    Emulator.is_closed = item.get_closest_marker("emulator_only") is None
    try:
        return (yield)
    finally:
        Emulator.is_closed = False


@pytest.fixture(scope="session")
def emulator(tmp_path_factory):
    started = Emulator(os.environ["CONTRACT_MODE"], tmp_path_factory.mktemp("emulator"))
    os.environ["REQUESTS_CA_BUNDLE"] = os.environ["SSL_CERT_FILE"] = str(started.ca_file)
    yield started
    unknown = f"{started.base}/{uuid.uuid4()}/oauth2/v2.0/token"
    requests.post(unknown, data={"client_secret": "secret-for-no-tenant"}, timeout=10)
    output = started.stop()
    if output is None:
        return
    assert started.process.returncode == 0
    assert unknown.removeprefix(started.base) in output
    assert ("/common/discovery/instance" in output) == (started.mode == "b")
    assert not [secret for secret in [*started.secrets, "secret-for-no-tenant"] if secret in output]


@pytest.fixture(scope="session")
def certificate():
    return Certificate()


@pytest.fixture
def tenant(emulator, certificate):
    return Tenant(emulator, certificate)


@pytest.fixture
def registration(tenant):
    """What a test can also have in a real tenant."""
    return tenant.registration
