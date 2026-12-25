"""The emulator under test, and what a test registers in it."""

import dataclasses
import datetime
import json
import os
import socket
import subprocess
import threading
import uuid
from pathlib import Path

import msal
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

LOGIN_HOST = "login.microsoftonline.com"
CLIENT = "11111111-2222-3333-4444-555555555555"
API = "66666666-7777-8888-9999-aaaaaaaaaaaa"
GRAPH = "00000003-0000-0000-c000-000000000000"
SCOPE = "api://orders/.default"
REDIRECT_URI = "https://app.example/callback"
USER = "ada@alpha.test"
START_SECONDS = 20


def refuse_the_real_service(mode):
    """Fails unless no request for the login host can leave this computer."""
    try:
        found = {entry[4][0] for entry in socket.getaddrinfo(LOGIN_HOST, 443)}
    except socket.gaierror:
        found = set()
    expected = {"a": set(), "b": {os.environ.get("FAKEDOOR_ADDRESS", "127.0.0.1")}}[mode]
    if found != expected:
        raise RuntimeError(f"{LOGIN_HOST} resolves to {sorted(found)}, and mode {mode} needs {sorted(expected)}")


class Emulator:
    # Whether the test that runs has no mark that lets it use the control API.
    is_closed = False

    def __init__(self, mode, directory):
        refuse_the_real_service(mode)
        self.mode = mode
        self.secrets = []
        self.process = None
        if "FAKEDOOR_BASE_URL" in os.environ:
            self.base = os.environ["FAKEDOOR_BASE_URL"]
            self.ca_file = os.environ["FAKEDOOR_CA_FILE"]
            return
        self.ca_file = directory / "ca.pem"
        address = {"a": ["--bind", "127.0.0.1:0"], "b": ["--bind", "127.0.0.1:443", "--base-url", f"https://{LOGIN_HOST}"]}
        self.process = subprocess.Popen(
            [os.environ["FAKEDOOR_BINARY"], *address[mode], "--ca-file", self.ca_file],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self._lines = []
        self._reader = threading.Thread(target=lambda: self._lines.extend(self.process.stderr), daemon=True)
        self._reader.start()
        watchdog = threading.Timer(START_SECONDS, self.process.kill)
        watchdog.start()
        self.base = self.process.stdout.readline().strip()
        watchdog.cancel()
        if not self.base:
            self.stop()
            raise RuntimeError(f"the emulator did not start: {self._lines}")

    def stop(self):
        """Stops the process and returns everything that it wrote, or None for an emulator that runs elsewhere."""
        if self.process is None:
            return None
        self.process.terminate()
        try:
            self.process.wait(timeout=START_SECONDS)
            has_stopped = True
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            has_stopped = False
        self._reader.join(timeout=START_SECONDS)
        output = self.process.stdout.read() + "".join(self._lines)
        self.process.stdout.close()
        self.process.stderr.close()
        if not has_stopped:
            raise RuntimeError(f"the emulator did not stop in {START_SECONDS} s: {output}")
        return output

    def control(self, method, path, body=None):
        if self.is_closed:
            raise RuntimeError(f"{method} {path} uses the emulator itself, and the test is not marked emulator_only")
        response = requests.request(method, f"{self.base}/_fakedoor/v1{path}", json=body, timeout=10)
        if not response.ok:
            raise RuntimeError(f"{method} {path}: {response.status_code}: {response.text}")
        return response.json() if response.content else None


class Certificate:
    """A self-signed certificate that exists only for this run."""

    def __init__(self):
        key = rsa.generate_private_key(65537, 2048)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "contract test")])
        now = datetime.datetime.now(datetime.UTC)
        builder = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        builder = builder.serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
        certificate = builder.not_valid_after(now + datetime.timedelta(hours=1)).sign(key, hashes.SHA256())
        self.pem = certificate.public_bytes(serialization.Encoding.PEM).decode()
        self.private_key = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ).decode()

    @property
    def credential(self):
        return {"private_key": self.private_key, "public_certificate": self.pem}


@dataclasses.dataclass
class Registration:
    """A client application and an API in one tenant."""

    authority: str
    instance_discovery: bool | None
    secret: str
    certificate: Certificate
    client_id: str = CLIENT
    api_id: str = API
    scope: str = SCOPE

    def client(self, credential=None, capabilities=None):
        """Makes a client, which has nothing in its caches."""
        return msal.ConfidentialClientApplication(
            self.client_id,
            client_credential=credential or self.secret,
            authority=self.authority,
            instance_discovery=self.instance_discovery,
            client_capabilities=capabilities,
        )

    def token(self, credential=None):
        return self.client(credential).acquire_token_for_client([self.scope])


class Tenant:
    """A tenant with a client and with the documented example of an API."""

    def __init__(self, emulator, certificate, secret_end=None):
        self.emulator = emulator
        self.id = str(uuid.uuid4())
        self.secret = f"secret-{uuid.uuid4()}"
        emulator.secrets.append(self.secret)
        body = json.loads((Path(__file__).parent.parent / "registration.json").read_text())
        body["id"] = self.id
        body["applications"][0] |= {
            "passwordCredentials": [{"secretText": self.secret, "endDateTime": secret_end}],
            "keyCredentials": [{"key": certificate.pem}],
        }
        self.created = emulator.control("POST", "/tenants", body)
        self.registration = Registration(
            authority=f"{emulator.base}/{self.id}",
            instance_discovery=False if emulator.mode == "a" else None,
            secret=self.secret,
            certificate=certificate,
        )

    def control(self, method, path, body=None):
        return self.emulator.control(method, f"/tenants/{self.id}{path}", body)

    def token_requests(self):
        """The entries of the request log for the token endpoint."""
        return [entry for entry in self.control("GET", "/requests")["value"] if entry["path"].endswith("/token")]

    def inject(self, outcome, count=1):
        fault = {"match": {"endpoint": "token"}, "count": count, "outcome": outcome}
        self.control("POST", "/faults", fault)

    @property
    def principals(self):
        """The object ID of each service principal by its client ID."""
        return {p["appId"]: p["id"] for p in self.created["servicePrincipals"]}

    def auto_approve(self):
        self.control("PATCH", f"/applications/{CLIENT}", {"autoApproveUser": USER})

    def grant(self, resource, scope):
        """Grants the client a permission for every user."""
        parties = {"clientId": self.principals[CLIENT], "resourceId": self.principals[resource]}
        self.control("POST", "/oauth2PermissionGrants", {**parties, "consentType": "AllPrincipals", "scope": scope})

    def assign_role(self):
        principals = self.principals
        role = next(app for app in self.created["applications"] if app["appId"] == API)["appRoles"][0]
        assignment = {"principalId": principals[CLIENT], "resourceId": principals[API], "appRoleId": role["id"]}
        self.control("POST", "/appRoleAssignments", assignment)
        return role["value"]

    def statuses(self):
        """The HTTP status of each token request, or None when a fault dropped it."""
        return [entry.get("status") for entry in self.token_requests()]
