"""Microsoft's Graph library for Python against the emulator."""

import asyncio
from urllib.parse import urlsplit

import pytest
from azure.core.credentials import AccessToken
from azure.identity import ClientSecretCredential
from kiota_abstractions.base_request_configuration import RequestConfiguration
from kiota_authentication_azure.azure_identity_authentication_provider import AzureIdentityAuthenticationProvider
from msgraph import GraphRequestAdapter, GraphServiceClient
from msgraph.generated.models.o_data_errors.o_data_error import ODataError
from msgraph.generated.users.count.count_request_builder import CountRequestBuilder
from msgraph.generated.users.users_request_builder import UsersRequestBuilder
from msgraph_core import PageIterator
from msgraph_core.requests.batch_request_content import BatchRequestContent
from msgraph_core.requests.batch_request_item import BatchRequestItem

from browser import Browser
from emulator import CLIENT, GRAPH, LOGIN_HOST, REDIRECT_URI, USER

SCOPE = "https://graph.microsoft.com/.default"
READ_ALL_USERS = "df021288-bdef-4463-88db-98f22de89214"
ADDED = [f"user{number}@alpha.test" for number in range(4)]
UNKNOWN = "00000000-0000-4000-8000-000000000000"


def service(emulator, credential):
    """Makes the client that an application makes, which in mode b names no host."""
    if emulator.mode == "b":
        return GraphServiceClient(credential, [SCOPE])
    # The library compares the host of a request without its port.
    host = urlsplit(emulator.base).hostname
    adapter = GraphRequestAdapter(AzureIdentityAuthenticationProvider(credential, scopes=[SCOPE], allowed_hosts=[host]))
    adapter.base_url = f"{emulator.base}/v1.0"
    return GraphServiceClient(request_adapter=adapter)


def run(client, work):
    """Runs a coroutine and closes the connections of the client.

    The transport of msgraph-core does not pass a close on to the one that it wraps.
    """

    async def whole():
        try:
            return await work
        finally:
            await client.request_adapter._http_client._transport.transport.aclose()

    return asyncio.run(whole())


@pytest.fixture
def application(tenant):
    """A client with the application permission User.Read.All, in a tenant with five users."""
    for name in ADDED:
        tenant.control("POST", "/users", {"userPrincipalName": name, "displayName": name})
    principals = tenant.principals
    parties = {"principalId": principals[CLIENT], "resourceId": principals[GRAPH]}
    tenant.control("POST", "/appRoleAssignments", {**parties, "appRoleId": READ_ALL_USERS})
    is_mode_b = tenant.emulator.mode == "b"
    authority = LOGIN_HOST if is_mode_b else tenant.emulator.base
    credential = ClientSecretCredential(
        tenant.id, CLIENT, tenant.secret, authority=authority, disable_instance_discovery=not is_mode_b
    )
    return service(tenant.emulator, credential)


def advanced(query):
    configuration = RequestConfiguration(query_parameters=query)
    configuration.headers.add("ConsistencyLevel", "eventual")
    return configuration


def test_library_collects_every_page_of_an_advanced_query(application):
    async def names():
        query = UsersRequestBuilder.UsersRequestBuilderGetQueryParameters(
            filter="endswith(userPrincipalName,'@alpha.test')",
            orderby=["userPrincipalName desc"],
            select=["userPrincipalName"],
            count=True,
            top=2,
        )
        configuration = advanced(query)
        first = await application.users.get(request_configuration=configuration)
        assert len(first.value) == 2
        found = []
        pages = PageIterator(first, application.request_adapter)
        pages.headers = configuration.headers
        await pages.iterate(lambda user: found.append(user.user_principal_name) or True)
        return first.odata_count, found

    assert run(application, names()) == (5, [*reversed(ADDED), USER])


def test_library_counts_the_users_that_a_search_finds(application):
    query = CountRequestBuilder.CountRequestBuilderGetQueryParameters(search='"displayName:user1"')
    assert run(application, application.users.count.get(request_configuration=advanced(query))) == 1


def test_library_reads_the_answers_of_a_batch(application):
    async def answers():
        users = [application.users.by_user_id(key).to_get_request_information() for key in (USER, UNKNOWN)]
        items = [BatchRequestItem(request, id=name) for request, name in zip(users, ("known", "unknown"), strict=True)]
        batch = BatchRequestContent({item.id: item for item in items})
        return await application.batch.post(batch)

    response = run(application, answers())
    statuses = response.get_response_status_codes()
    assert statuses == {"known": 200, "unknown": 404}
    assert response.get_response_by_id("known").content_type.startswith("application/json")


def test_library_reads_the_code_and_the_identifiers_of_an_error(application):
    with pytest.raises(ODataError) as raised:
        run(application, application.users.by_user_id(UNKNOWN).get())
    assert raised.value.response_status_code == 404
    error = raised.value.error
    assert error.code == "Request_ResourceNotFound"
    assert UNKNOWN in error.message
    assert error.inner_error.request_id == raised.value.response_headers["request-id"]


@pytest.mark.emulator_only
def test_library_repeats_a_request_that_was_throttled(tenant, application):
    tenant.control("POST", "/faults", {"match": {"endpoint": "graph"}, "outcome": {"status": 429}})
    user = run(application, application.users.by_user_id(USER).get())
    assert user.user_principal_name == USER
    log = [entry["status"] for entry in tenant.control("GET", "/requests")["value"] if entry["path"].startswith("/v1.0/")]
    assert log == [429, 200]


@pytest.fixture
def person(tenant):
    """A client with the token that a sign-in of the user gave, with User.Read."""
    tenant.auto_approve()
    tenant.grant(GRAPH, "User.Read openid profile offline_access")
    client = tenant.registration.client()
    flow = client.initiate_auth_code_flow(["User.Read"], redirect_uri=REDIRECT_URI, response_mode="form_post")
    response = Browser().open(flow["auth_uri"]).response_to(REDIRECT_URI)
    result = client.acquire_token_by_auth_code_flow(flow, response)
    assert "access_token" in result, result

    class Credential:
        def get_token(self, *_scopes, **_options):
            return AccessToken(result["access_token"], result["id_token_claims"]["exp"])

    group = tenant.control("POST", "/groups", {"displayName": "Staff", "members": [tenant.created["users"][0]["id"]]})
    return service(tenant.emulator, Credential()), group["id"]


def test_library_reads_the_signed_in_user_and_the_type_of_each_membership(person):
    client, group = person

    async def read():
        return await client.me.get(), await client.me.member_of.get()

    user, memberships = run(client, read())
    assert user.user_principal_name == USER
    [membership] = memberships.value
    assert (type(membership).__name__, membership.id, membership.display_name) == ("Group", group, None)
