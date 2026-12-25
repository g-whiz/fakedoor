import json

import pytest
import requests

from browser import Browser
from emulator import API, CLIENT, REDIRECT_URI, USER
from test_tokens import validated

SCOPES = ["api://orders/read"]


def flow_for(client, **options):
    return client.initiate_auth_code_flow(SCOPES, redirect_uri=REDIRECT_URI, response_mode="form_post", **options)


@pytest.mark.emulator_only
def test_person_signs_in_on_the_login_page_and_the_client_accepts_the_tokens(tenant):
    client = tenant.registration.client()
    flow = flow_for(client, max_age=300)
    browser = Browser().open(flow["auth_uri"]).press("sign-in", account=USER).press("accept")
    response = browser.response_to(REDIRECT_URI)
    result = client.acquire_token_by_auth_code_flow(flow, response)
    assert "access_token" in result, result
    identity = result["id_token_claims"]
    assert identity["preferred_username"] == USER
    assert identity["tid"] == tenant.id
    claims = validated(tenant.registration, result)
    assert claims["scp"] == "read"
    assert claims["email"] == USER
    assert claims["oid"] == identity["oid"]
    assert validated(tenant.registration, {"access_token": result["id_token"]}, CLIENT)["oid"] == identity["oid"]

    [account] = client.get_accounts()
    assert account["username"] == USER
    cached = client.acquire_token_silent(SCOPES, account=account)
    assert cached["access_token"] == result["access_token"]

    again = tenant.registration.client().acquire_token_by_auth_code_flow(flow, response)
    assert again["error_codes"] == [54005]
    log = json.dumps(tenant.control("GET", "/requests"))
    hidden = [response["code"], result["access_token"], result["id_token"], *browser.cookies]
    assert len(hidden) == 4
    assert not [secret for secret in hidden if secret in log]
    tenant.emulator.secrets.extend(hidden)


@pytest.mark.emulator_only
def test_auto_approve_signs_in_without_a_page_once_the_scopes_are_granted(tenant):
    tenant.auto_approve()
    client = tenant.registration.client()
    flow = flow_for(client)
    refused = client.acquire_token_by_auth_code_flow(flow, Browser().open(flow["auth_uri"]).response_to(REDIRECT_URI))
    assert refused["error"] == "interaction_required"
    assert refused["error_description"].startswith("AADSTS65001: ")

    tenant.grant(API, "read")
    tenant.grant("00000003-0000-0000-c000-000000000000", "openid profile offline_access")
    flow = flow_for(client)
    result = client.acquire_token_by_auth_code_flow(flow, Browser().open(flow["auth_uri"]).response_to(REDIRECT_URI))
    assert validated(tenant.registration, result)["scp"] == "read"
    assert result["id_token_claims"]["preferred_username"] == USER
    assert "refresh_token" not in result


@pytest.mark.emulator_only
def test_user_info_describes_the_user_of_the_id_token(tenant):
    client = tenant.registration.client()
    flow = client.initiate_auth_code_flow(["User.Read", "email"], redirect_uri=REDIRECT_URI, response_mode="form_post")
    browser = Browser().open(flow["auth_uri"]).press("sign-in", account=USER).press("accept")
    result = client.acquire_token_by_auth_code_flow(flow, browser.response_to(REDIRECT_URI))
    assert "access_token" in result, result
    discovery = requests.get(f"{tenant.registration.authority}/v2.0/.well-known/openid-configuration", timeout=10)
    header = {"Authorization": f"Bearer {result['access_token']}"}
    described = requests.get(discovery.json()["userinfo_endpoint"], headers=header, timeout=10).json()
    assert described["sub"] == result["id_token_claims"]["sub"]
    assert described["email"] == USER
