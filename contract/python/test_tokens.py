import os
import ssl

import jwt
import pytest
import requests

from emulator import API, Tenant


def validated(registration, result, audience=None):
    """Validates the token, by default one for the API, with nothing but the discovery document."""
    assert "access_token" in result, result
    url = f"{registration.authority}/v2.0/.well-known/openid-configuration"
    discovery = requests.get(url, timeout=10).json()
    context = ssl.create_default_context(cafile=os.environ["REQUESTS_CA_BUNDLE"])
    keys = jwt.PyJWKClient(discovery["jwks_uri"], ssl_context=context)
    token = result["access_token"]
    return jwt.decode(
        token,
        keys.get_signing_key_from_jwt(token).key,
        algorithms=["RS256"],
        audience=audience or registration.api_id,
        issuer=discovery["issuer"],
        options={"require": ["aud", "exp", "iat", "iss", "nbf"]},
    )


@pytest.mark.parametrize(("method", "azpacr"), [("secret", "1"), ("certificate", "2")])
def test_client_gets_an_app_only_token_that_a_library_validates_from_discovery(registration, method, azpacr):
    credential = {"secret": registration.secret, "certificate": registration.certificate.credential}[method]
    claims = validated(registration, registration.token(credential))
    assert claims["azp"] == registration.client_id
    assert claims["azpacr"] == azpacr
    assert claims["idtyp"] == "app"
    assert claims["ver"] == "2.0"
    assert claims["sub"] == claims["oid"]
    assert "scp" not in claims


@pytest.mark.emulator_only
def test_token_for_the_documented_api_has_the_issuer_and_the_lifetime_of_its_settings(tenant):
    result = tenant.registration.token()
    claims = validated(tenant.registration, result)
    assert claims["iss"] == f"{tenant.emulator.base}/{tenant.id}/v2.0"
    assert claims["aud"] == API
    assert result["expires_in"] == 3600
    assert claims["exp"] - claims["iat"] == 3600 + 300


@pytest.mark.emulator_only
def test_roles_lists_the_assigned_app_roles_and_is_absent_without_one(tenant):
    assert "roles" not in validated(tenant.registration, tenant.registration.token())
    role = tenant.assign_role()
    assert validated(tenant.registration, tenant.registration.token())["roles"] == [role]


@pytest.mark.emulator_only
def test_tenants_with_the_same_client_accept_only_their_own_secrets(emulator, certificate):
    first, second = Tenant(emulator, certificate), Tenant(emulator, certificate)
    for tenant, other in [(first, second), (second, first)]:
        assert "access_token" in tenant.registration.token()
        assert tenant.registration.token(other.secret)["error_codes"] == [7000215]
