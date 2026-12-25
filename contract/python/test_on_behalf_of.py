import json

import pytest

from browser import Browser
from emulator import API, GRAPH, REDIRECT_URI, USER
from test_tokens import validated

BILLING = "77777777-8888-4999-8aaa-bbbbbbbbbbbb"
ARCHIVE = "88888888-9999-4aaa-8bbb-cccccccccccc"
SECRET = "secret-of-every-api"
OIDC = "openid profile offline_access"


def add_apis(tenant):
    """Lets the API of the tenant call Billing, and Billing call Archive."""
    tenant.emulator.secrets.append(SECRET)
    credentials = {"passwordCredentials": [{"secretText": SECRET}]}
    tenant.control("PATCH", f"/applications/{API}", credentials)
    ids = tenant.principals
    for app_id, name in [(BILLING, "billing"), (ARCHIVE, "archive")]:
        api = {"requestedAccessTokenVersion": 2, "oauth2PermissionScopes": [{"value": "read"}]}
        application = {"appId": app_id, "displayName": name, "identifierUris": [f"api://{name}"], "api": api}
        tenant.control("POST", "/applications", {**application, **credentials})
        ids[app_id] = tenant.control("POST", "/servicePrincipals", {"appId": app_id})["id"]
    for client, resource, scope in [(API, BILLING, "read"), (BILLING, ARCHIVE, "read"), (API, GRAPH, OIDC)]:
        parties = {"clientId": ids[client], "resourceId": ids[resource]}
        tenant.control("POST", "/oauth2PermissionGrants", {**parties, "consentType": "AllPrincipals", "scope": scope})


def api_client(tenant, app_id):
    registration = tenant.registration
    registration.client_id, client_id = app_id, registration.client_id
    try:
        return registration.client(SECRET)
    finally:
        registration.client_id = client_id


def user_token(tenant):
    tenant.grant(API, "read")
    tenant.grant(GRAPH, OIDC)
    scopes = ["api://orders/read"]
    client = tenant.registration.client()
    flow = client.initiate_auth_code_flow(scopes, redirect_uri=REDIRECT_URI, response_mode="form_post")
    browser = Browser().open(flow["auth_uri"]).press("sign-in", account=USER)
    return client.acquire_token_by_auth_code_flow(flow, browser.response_to(REDIRECT_URI))


@pytest.mark.emulator_only
def test_chain_of_apis_keeps_the_user_and_each_api_finds_its_tokens_in_its_cache(tenant):
    add_apis(tenant)
    first = user_token(tenant)
    orders, billing = (api_client(tenant, app_id) for app_id in (API, BILLING))
    second = orders.acquire_token_on_behalf_of(first["access_token"], ["api://billing/read"])
    third = billing.acquire_token_on_behalf_of(second["access_token"], ["api://archive/read"])
    [user] = tenant.created["users"]
    start = validated(tenant.registration, first)
    for result, audience, client in [(second, BILLING, API), (third, ARCHIVE, BILLING)]:
        claims = validated(tenant.registration, result, audience)
        assert claims["azp"] == client
        assert claims["scp"] == "read"
        assert claims["oid"] == user["id"]
        assert claims["tid"] == tenant.id
        assert claims["sid"] == start["sid"]
    assert second["id_token_claims"]["aud"] == API
    assert "refresh_token" not in third

    count = len(tenant.token_requests())
    [account] = orders.get_accounts()
    cached = orders.acquire_token_silent(["api://billing/read"], account=account)
    assert cached["access_token"] == second["access_token"]
    assert len(tenant.token_requests()) == count
    renewed = orders.acquire_token_silent(["api://billing/read"], account=account, force_refresh=True)
    assert validated(tenant.registration, renewed, BILLING)["oid"] == user["id"]

    log = json.dumps(tenant.control("GET", "/requests"))
    hidden = [result["access_token"] for result in (first, second, third, renewed)] + [second["refresh_token"]]
    assert not [secret for secret in hidden if secret in log]
    tenant.emulator.secrets.extend(hidden)


@pytest.mark.emulator_only
def test_api_sees_why_an_assertion_is_refused(tenant):
    add_apis(tenant)
    token = user_token(tenant)["access_token"]
    app_only = tenant.registration.token()["access_token"]
    orders, billing = (api_client(tenant, app_id) for app_id in (API, BILLING))

    def refusal(client, assertion):
        result = client.acquire_token_on_behalf_of(assertion, ["api://billing/read"])
        return result["error"], result["error_codes"]

    assert refusal(orders, app_only) == ("unauthorized_client", [7000114])
    assert refusal(billing, token) == ("invalid_grant", [500131])
    tenant.control("POST", "/clock/advance", {"seconds": 2 * 60 * 60})
    assert refusal(orders, token) == ("invalid_grant", [500133])
    tenant.emulator.secrets.extend([token, app_only])
