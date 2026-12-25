import json

import pytest
import requests
from msal.exceptions import MsalServiceError

from emulator import Certificate, Tenant

CHALLENGE = {"access_token": {"nbf": {"essential": True, "value": "1700000000"}}}


def test_wrong_secret_is_refused(registration):
    result = registration.token("not-the-secret")
    assert result["error"] == "invalid_client"
    assert result["error_codes"] == [7000215]


def test_certificate_that_is_not_registered_is_refused(registration):
    result = registration.token(Certificate().credential)
    assert result["error"] == "invalid_client"
    assert result["error_codes"] == [700027]


@pytest.mark.emulator_only
def test_secret_stops_working_when_the_clock_passes_its_end(emulator, certificate):
    tenant = Tenant(emulator, certificate, secret_end="2099-01-01T00:00:00Z")
    assert "access_token" in tenant.registration.token()
    tenant.control("POST", "/clock/advance", {"seconds": 80 * 365 * 24 * 3600})
    result = tenant.registration.token()
    assert result["error"] == "invalid_client"
    assert result["error_codes"] == [7000222]
    assert tenant.statuses() == [200, 401]


@pytest.mark.emulator_only
def test_throttling_reaches_the_caller_and_its_client_repeats_it_without_a_request(tenant):
    tenant.inject({"status": 429, "retryAfter": 60})
    client = tenant.registration.client()
    for _ in range(2):
        assert client.acquire_token_for_client([tenant.registration.scope])["error"] == "temporarily_unavailable"
    assert tenant.statuses() == [429]
    assert "access_token" in tenant.registration.token()
    assert tenant.statuses() == [429, 200]


@pytest.mark.emulator_only
def test_server_error_applies_to_exactly_its_count_of_requests(tenant):
    tenant.inject({"status": 503}, count=2)
    for _ in range(2):
        with pytest.raises(MsalServiceError, match="503"):
            tenant.registration.token()
    assert "access_token" in tenant.registration.token()
    assert tenant.statuses() == [503, 503, 200]


@pytest.mark.emulator_only
def test_dropped_connection_raises_and_is_not_repeated(tenant):
    tenant.inject({"dropConnection": True})
    with pytest.raises(requests.exceptions.ConnectionError):
        tenant.registration.token()
    assert "access_token" in tenant.registration.token()
    assert tenant.statuses() == [None, 200]


@pytest.mark.emulator_only
@pytest.mark.parametrize("capabilities", [None, ["cp1"]])
def test_retry_with_the_challenge_of_a_refusal_succeeds(tenant, capabilities):
    tenant.inject({"aadsts": 53003, "claims": json.dumps(CHALLENGE)})
    client = tenant.registration.client(capabilities=capabilities)
    scopes = [tenant.registration.scope]
    refused = client.acquire_token_for_client(scopes)
    assert refused["error"] == "invalid_grant"
    assert refused["error_codes"] == [53003]
    assert json.loads(refused["claims"]) == CHALLENGE
    assert "access_token" in client.acquire_token_for_client(scopes, claims_challenge=refused["claims"])
    first, second = tenant.token_requests()
    assert [first["status"], second["status"]] == [400, 200]
    assert "claims" in second["parameters"]


@pytest.mark.emulator_only
def test_secret_is_absent_from_the_request_log(tenant):
    tenant.registration.token()
    assert "client_secret" in tenant.token_requests()[0]["parameters"]
    assert tenant.secret not in json.dumps(tenant.control("GET", "/requests"))
