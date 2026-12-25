import json

import pytest

from browser import Browser
from emulator import API, GRAPH, REDIRECT_URI, USER
from test_tokens import validated

READ = ["api://orders/read"]


@pytest.mark.emulator_only
def test_client_refreshes_silently_for_two_resources_until_the_sessions_are_revoked(tenant):
    tenant.grant(API, "read")
    tenant.grant(GRAPH, "openid profile offline_access User.Read")
    client = tenant.registration.client()
    flow = client.initiate_auth_code_flow(READ, redirect_uri=REDIRECT_URI, response_mode="form_post")
    browser = Browser().open(flow["auth_uri"]).press("sign-in", account=USER)
    first = client.acquire_token_by_auth_code_flow(flow, browser.response_to(REDIRECT_URI))
    [account] = client.get_accounts()

    renewed = client.acquire_token_silent_with_error(READ, account=account, force_refresh=True)
    assert renewed["token_source"] == "identity_provider"
    assert renewed["access_token"] != first["access_token"]
    before, after = (validated(tenant.registration, result) for result in (first, renewed))
    assert after["sid"] == before["sid"]
    assert after["uti"] != before["uti"]

    other = client.acquire_token_silent_with_error(["User.Read"], account=account)
    assert "User.Read" in other["scope"].split()
    assert [entry["grantType"] for entry in tenant.token_requests()] == ["authorization_code", *["refresh_token"] * 2]

    [user] = tenant.created["users"]
    tenant.control("POST", f"/users/{user['id']}/revokeSignInSessions", {})
    refused = client.acquire_token_silent_with_error(READ, account=account, force_refresh=True)
    assert refused["error"] == "invalid_grant"
    assert refused["error_codes"] == [50173]

    log = json.dumps(tenant.control("GET", "/requests"))
    hidden = [token["access_token"] for token in (first, renewed, other)] + [first["refresh_token"]]
    assert not [secret for secret in hidden if secret in log]
    tenant.emulator.secrets.extend(hidden)
