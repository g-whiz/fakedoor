import re
import urllib.parse

import jwt
import pytest

from observations.sanitizer import Leak, Sanitizer
from observations.vocabulary import PUBLIC_TEXTS, WITHHELD

TENANT = "3f2b8c1e-9d4a-4b7c-8e21-5a6f7b8c9d0e"
OTHER = "7c1d2e3f-4a5b-4c6d-9e8f-0a1b2c3d4e5f"


@pytest.fixture
def sanitizer():
    made = Sanitizer()
    made.name("tenant-id", TENANT)
    made.name("tenant-name", "Contoso Bakery & Söhne")
    made.name("user-name", "Zoë Li")
    made.name("user-given-name", "Li")
    made.name("user-family-name", "李")
    made.name("tenant-label", "acme")
    made.name("secret", "x~8Q.short")
    return made


@pytest.mark.parametrize(
    ("text", "clean"),
    [
        (f"tenant '{TENANT.upper()}' not found", "tenant '{tenant-id}' not found"),
        ("CONTOSO BAKERY & SÖHNE", "{tenant-name}"),
        ("Contoso Bakery &amp; Söhne", "{tenant-name}"),
        (urllib.parse.quote_plus("Contoso Bakery & Söhne"), "{tenant-name}"),
        ("Contoso Bakery & S\\u00f6hne", "{tenant-name}"),
        ("Contoso Bakery & So\u0308hne", "{tenant-name}"),
        ("the user Li is valid", "the user {user-given-name} is valid"),
        ("the user 李 is alive", "the user {user-family-name} is alive"),
    ],
)
def test_known_value_becomes_its_placeholder(sanitizer, text, clean):
    assert sanitizer.replace(text) == clean


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        (TENANT, "GUID, known value, opaque value"),
        (OTHER, "GUID, opaque value"),
        ("the user 李", "known value"),
        ("%5a%6f%c3%ab%20%4c%69", "known value"),
        ("%7Bacme%7D", "known value"),
        ("%257Bacme%257D", "known value"),
        ("\\u007bacme\\u007d", "known value"),
        ("{acme}", "known value"),
        ("user@localhost", "email address"),
        ("contoso.example", "domain name"),
        ("198.51.100.4", "network address"),
        ("2001:db8::7", "network address"),
        ("IP:2001:db8:85a3:1:2:8a2e:370:7334, call", "network address"),
        ("x=2001%253Adb8%253A%253A7", "network address"),
        ("0A1B2C3D4E5F60718293", "opaque value"),
        ("8Q~abcDEF123_xyz", "opaque value"),
        ("abcdEFGHijklMNOPqr", "opaque value"),
        ("aB1-cD2-eF3-gH", "opaque value"),
        (1_766_600_000, "number"),
        ([["fine"], [OTHER]], "GUID, opaque value"),
    ],
)
def test_check_names_the_kind_of_a_private_value_and_not_the_value(sanitizer, value, kind):
    with pytest.raises(Leak) as refused:
        sanitizer.check([value])
    assert str(refused.value) == kind


def test_check_finds_a_token_that_nobody_registered(sanitizer):
    token = jwt.encode({"name": "somebody"}, "k" * 32, algorithm="HS256")
    with pytest.raises(Leak, match="opaque value"):
        sanitizer.check(token)


def test_check_accepts_everything_that_a_closed_set_holds(sanitizer):
    sanitizer.learn("user-name", "Token")
    sanitizer.check([re.sub(r"\{[^{}]+\}", WITHHELD, text) for text in PUBLIC_TEXTS])
    sanitizer.check([True, None, 7000215, "http://127.0.0.1"])


def test_expectation_takes_the_values_of_the_run(sanitizer):
    assert sanitizer.fill(["https://sts.windows.net/{tenant-id}/", 1]) == [f"https://sts.windows.net/{TENANT}/", 1]
