import jwt
import pytest
import requests

from browser import Browser
from emulator import API, CLIENT, GRAPH, REDIRECT_URI, USER
from test_tokens import validated


def key_id(result):
    return jwt.get_unverified_header(result["access_token"])["kid"]


@pytest.mark.emulator_only
def test_earlier_token_validates_after_one_rotation_and_fails_after_two(tenant):
    earlier = tenant.registration.token()
    tenant.control("POST", "/signingKeys/rotate", {})
    later = tenant.registration.token()
    assert key_id(later) != key_id(earlier)
    for result in [earlier, later]:
        assert validated(tenant.registration, result)["aud"] == API
    tenant.control("POST", "/signingKeys/rotate", {})
    with pytest.raises(jwt.PyJWKClientError, match="Unable to find a signing key"):
        validated(tenant.registration, earlier)
    assert validated(tenant.registration, later)["aud"] == API


def mint(tenant, **changes):
    token = tenant.control("POST", "/tokens", {"appId": CLIENT, "resource": "api://orders", **changes})["token"]
    tenant.emulator.secrets.append(token)
    return {"access_token": token}


@pytest.mark.emulator_only
def test_expired_minted_token_fails(tenant):
    with pytest.raises(jwt.ExpiredSignatureError):
        validated(tenant.registration, mint(tenant, claims={"exp": 1_700_000_000}))


@pytest.mark.emulator_only
def test_minted_token_with_a_key_that_is_not_published_fails(tenant):
    keys = tenant.control("GET", "/signingKeys")["value"]
    withdrawn = next(key["kid"] for key in keys if key["state"] == "withdrawn")
    with pytest.raises(jwt.PyJWKClientError, match="Unable to find a signing key"):
        validated(tenant.registration, mint(tenant, kid=withdrawn))


@pytest.mark.emulator_only
def test_client_refreshes_after_its_key_is_withdrawn_and_user_info_knows_the_same_user_in_a_minted_token(tenant):
    tenant.grant(API, "read")
    tenant.grant(GRAPH, "openid profile offline_access")
    client = tenant.registration.client()
    flow = client.initiate_auth_code_flow(["api://orders/read"], redirect_uri=REDIRECT_URI, response_mode="form_post")
    browser = Browser().open(flow["auth_uri"]).press("sign-in", account=USER)
    first = client.acquire_token_by_auth_code_flow(flow, browser.response_to(REDIRECT_URI))
    for _ in range(2):
        tenant.control("POST", "/signingKeys/rotate", {})
    [account] = client.get_accounts()
    renewed = client.acquire_token_silent_with_error(["api://orders/read"], account=account, force_refresh=True)
    assert key_id(renewed) != key_id(first)
    before = jwt.decode(first["access_token"], options={"verify_signature": False})
    assert validated(tenant.registration, renewed)["sid"] == before["sid"]

    [user] = tenant.created["users"]
    minted = mint(tenant, resource="https://graph.microsoft.com", userId=user["id"])
    discovery = requests.get(f"{tenant.registration.authority}/v2.0/.well-known/openid-configuration", timeout=10)
    header = {"Authorization": f"Bearer {minted['access_token']}"}
    described = requests.get(discovery.json()["userinfo_endpoint"], headers=header, timeout=10).json()
    assert described["sub"] == first["id_token_claims"]["sub"]
    tenant.emulator.secrets.extend([first["access_token"], renewed["access_token"], first["refresh_token"]])
