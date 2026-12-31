//! What happens to a tenant when its objects are deleted softly, restored, and
//! deleted for good.

use serde_json::{Value, json};

use super::Collection;
use crate::base_url::BaseUrl;
use crate::client_auth::BasicCredentials;
use crate::control::{ControlBody, ControlError, ControlErrorCode};
use crate::directory_role::DirectoryRole;
use crate::emulator::provisioning::RunMode;
use crate::emulator::{Emulator, Limits};
use crate::entropy::Entropy;
use crate::form::{Form, FormBody};
use crate::graph_permission::{ConsentBy, DelegatedGraphPermission, GraphPermissions};
use crate::graph_token::GraphTokenError;
use crate::id::Guid;
use crate::provisioning::{ProvisioningRun, Step, TargetOutcome};
use crate::reply::{Body, Reply, Request};
use crate::session::Browser;
use crate::tenant::change_log::ChangeKind;
use crate::tenant::directory::{ObjectDraft, ObjectType, TenantDirectory};
use crate::time::UnixTime;
use crate::userinfo::BearerToken;

const TENANT: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const OTHER_TENANT: &str = "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff";
const CLIENT: &str = "11111111-2222-3333-4444-555555555555";
const API: &str = "66666666-7777-8888-9999-aaaaaaaaaaaa";
const GRAPH: &str = "00000003-0000-0000-c000-000000000000";
const AGENT: &str = "33333333-3333-4333-8333-333333333333";
const GLOBAL_ADMINISTRATOR: &str = "62e90394-69f5-4237-9190-012177145e10";
const NO_ROLE: &str = "00000000-0000-0000-0000-000000000000";
const NOW: UnixTime = match UnixTime::from_seconds(1_800_000_000) {
    Some(now) => now,
    None => UnixTime::EPOCH,
};
const DAY: u64 = 24 * 60 * 60;

const ADA: u128 = 1;
const BEN: u128 = 2;
const TEAM: u128 = 3;
const OUTER: u128 = 4;
const CLIENT_OBJECT: u128 = 5;
const CLIENT_PRINCIPAL: u128 = 6;
const API_OBJECT: u128 = 7;
const API_PRINCIPAL: u128 = 8;

const COLLECTIONS: [Collection; 8] = [
    Collection::Users,
    Collection::Groups,
    Collection::Applications,
    Collection::ServicePrincipals,
    Collection::AppRoleAssignments,
    Collection::PermissionGrants,
    Collection::AgentIdentities,
    Collection::RoleAssignments,
];

fn guid(last: u128) -> Guid {
    Guid::from_u128(0xc000_0000_0000_4000_8000_0000_0000_0000 + last)
}

fn text(last: u128) -> String {
    guid(last).to_string()
}

fn seed(id: &str) -> Value {
    json!({"id": id, "domains": ["alpha.test"],
        "users": [
            {"id": text(ADA), "userPrincipalName": "ada@alpha.test"},
            {"id": text(BEN), "userPrincipalName": "ben@alpha.test"},
        ],
        "groups": [
            {"id": text(TEAM), "displayName": "Team", "members": [text(ADA)],
             "owners": [text(ADA), text(CLIENT_PRINCIPAL)]},
            {"id": text(OUTER), "displayName": "Outer", "members": [text(TEAM), text(BEN)]},
        ],
        "applications": [
            {"appId": CLIENT, "id": text(CLIENT_OBJECT), "displayName": "Web",
             "web": {"redirectUris": ["https://app.example/callback"]},
             "passwordCredentials": [{"secretText": "example-secret"}],
             "autoApproveUser": text(BEN), "owners": [text(ADA)]},
            {"appId": API, "id": text(API_OBJECT), "displayName": "Orders",
             "identifierUris": ["api://orders"], "groupMembershipClaims": "SecurityGroup",
             "api": {"oauth2PermissionScopes": [{"value": "read"}]}},
        ],
        "servicePrincipals": [
            {"appId": CLIENT, "id": text(CLIENT_PRINCIPAL), "owners": [text(ADA)]},
            {"appId": API, "id": text(API_PRINCIPAL)},
        ],
        "appRoleAssignments": [
            {"id": text(21), "principalId": text(ADA), "resourceId": text(API_PRINCIPAL),
             "appRoleId": NO_ROLE},
            {"id": text(22), "principalId": text(TEAM), "resourceId": text(API_PRINCIPAL),
             "appRoleId": NO_ROLE},
        ],
        "oauth2PermissionGrants": [
            {"id": text(23), "clientId": text(CLIENT_PRINCIPAL), "resourceId": text(API_PRINCIPAL),
             "consentType": "Principal", "principalId": text(ADA), "scope": "read"},
        ],
        "agentIdentities": [{"appId": AGENT, "id": text(24), "blueprintAppId": CLIENT}],
        "roleAssignments": [
            {"id": text(25), "principalId": text(ADA), "roleDefinitionId": GLOBAL_ADMINISTRATOR},
        ],
    })
}

fn emulator_with(limits: Limits) -> Emulator {
    let entropy = Entropy::from([7; 32]);
    let scopes = [("openid", 1), ("offline_access", 2)].map(|(name, id)| {
        let id = Some(Guid::from_u128(id));
        DelegatedGraphPermission::new(name, id, ConsentBy::User)
    });
    let emulator = Emulator::new(BaseUrl::localhost(8443), limits, &entropy)
        .with_graph_permissions(GraphPermissions::new(scopes, []));
    for tenant in [TENANT, OTHER_TENANT] {
        let mut seed = seed(tenant);
        if tenant == OTHER_TENANT {
            seed["domains"] = json!(["beta.test"]);
        }
        emulator
            .create_tenant(seed.to_string().as_bytes(), &entropy, NOW)
            .expect("the tenant is valid");
    }
    emulator
}

fn emulator() -> Emulator {
    emulator_with(Limits::default())
}

fn parsed(body: ControlBody) -> Value {
    serde_json::from_str(&body.into_string()).expect("the body is JSON")
}

/// Everything that the control API shows of a tenant.
fn snapshot(emulator: &Emulator, tenant: &str) -> Vec<Value> {
    let mut all: Vec<_> = COLLECTIONS
        .into_iter()
        .map(|collection| parsed(emulator.list(tenant, collection).expect("a list")))
        .collect();
    for group in [TEAM, OUTER] {
        let members = emulator.members(tenant, &text(group));
        all.push(members.map_or(Value::Null, parsed));
    }
    all.push(parsed(emulator.deleted_items(tenant).expect("a list")));
    all
}

fn directory<T>(
    emulator: &Emulator,
    run: impl FnOnce(&mut TenantDirectory<'_>) -> Result<T, ControlError>,
) -> Result<T, ControlError> {
    emulator.with_directory(TENANT, NOW, run)
}

fn delete(emulator: &Emulator, object: u128) {
    directory(emulator, |directory| directory.delete(guid(object))).expect("the object exists");
}

fn restore(emulator: &Emulator, object: u128) -> Result<(), ControlError> {
    directory(emulator, |directory| directory.restore(guid(object), None))
}

fn create(
    emulator: &Emulator,
    collection: Collection,
    body: &Value,
) -> Result<ControlBody, ControlError> {
    emulator.create(TENANT, collection, body.to_string().as_bytes(), NOW)
}

/// Fails unless `result` is an error with this code that names `field`.
#[track_caller]
fn assert_refused<T: std::fmt::Debug>(
    result: Result<T, ControlError>,
    code: ControlErrorCode,
    field: Option<&str>,
) {
    let error = result.expect_err("the change is refused");
    assert_eq!((error.code(), error.field()), (code, field), "{error}");
}

fn request(path: &'static str, query: Form) -> Request<'static> {
    Request {
        method: "POST",
        path,
        tenant: TENANT,
        query,
        client_request_id: None,
        address: None,
        now: NOW,
        fault: None,
    }
}

/// Signs Ben in without a page and returns the code.
fn code(emulator: &Emulator) -> String {
    let query = Form::parse(
        format!(
            "client_id={CLIENT}&redirect_uri=https%3A%2F%2Fapp.example%2Fcallback\
             &response_type=code&scope=openid%20offline_access"
        )
        .as_bytes(),
    );
    let reply = emulator.authorize(&request("/authorize", query), None, &Browser::default());
    let Body::Redirect(location) = reply.into_body() else {
        panic!("the user is approved without a page");
    };
    let (_, query) = location.split_once('?').expect("the address has a query");
    let code = Form::parse(query.as_bytes()).get("code").map(str::to_owned);
    code.unwrap_or_else(|| panic!("no code: {location}"))
}

/// Sends a grant as the web application.
fn token(emulator: &Emulator, grant: &str) -> Reply {
    let form = format!("client_id={CLIENT}&client_secret=example-secret&{grant}");
    let body = FormBody::Form(Form::parse(form.as_bytes()));
    let request = request("/token", Form::default());
    emulator.token(&request, &body, &BasicCredentials::default(), None)
}

fn redemption(code: &str) -> String {
    format!(
        "grant_type=authorization_code&code={code}\
         &redirect_uri=https%3A%2F%2Fapp.example%2Fcallback"
    )
}

#[test]
fn restored_object_has_everything_that_was_hidden_while_it_was_deleted() {
    let emulator = emulator();
    let extension = br#"{"extension_66666666777788889999aaaaaaaaaaaa_costCentre": "4711"}"#;
    let updated = emulator.update(TENANT, Collection::Users, &text(ADA), extension, NOW);
    assert!(updated.expect("valid").into_string().contains("4711"));
    let before = snapshot(&emulator, TENANT);
    let other = snapshot(&emulator, OTHER_TENANT);
    for (object, kind, hidden) in [
        (ADA, ObjectType::User, vec![21, 23, 25]),
        (TEAM, ObjectType::Group, vec![22]),
        (CLIENT_PRINCIPAL, ObjectType::ServicePrincipal, vec![23]),
        (
            API_PRINCIPAL,
            ObjectType::ServicePrincipal,
            vec![21, 22, 23],
        ),
    ] {
        delete(&emulator, object);
        let mut during = snapshot(&emulator, TENANT);
        let deleted = during.pop().expect("the list of the deleted objects");
        let during = Value::from(during).to_string();
        for id in hidden.into_iter().chain([object]) {
            assert!(!during.contains(&text(id)), "{object}, {id}: {during}");
        }
        let deleted = &deleted["value"];
        assert_eq!(deleted.as_array().map(Vec::len), Some(1));
        assert_eq!(deleted[0]["id"], text(object));
        assert_eq!(deleted[0]["@odata.type"], kind.odata_type());
        assert_eq!(deleted[0]["deletedDateTime"], "2027-01-15T08:00:00Z");
        if kind == ObjectType::Group {
            assert_eq!(deleted[0]["securityEnabled"], false);
        }
        assert_eq!(snapshot(&emulator, OTHER_TENANT), other);
        restore(&emulator, object).expect("nothing took its place");
        assert_eq!(snapshot(&emulator, TENANT), before, "{object}");
    }
}

#[test]
fn application_takes_its_service_principal_along_and_comes_back_without_it() {
    let emulator = emulator();
    let before = snapshot(&emulator, TENANT);
    delete(&emulator, API_OBJECT);
    let kinds = directory(&emulator, |directory| {
        Ok([API_OBJECT, API_PRINCIPAL].map(|id| directory.deleted_type(guid(id))))
    });
    let expected = [ObjectType::Application, ObjectType::ServicePrincipal].map(Some);
    assert_eq!(kinds, Ok(expected));
    let without_application = restore(&emulator, API_PRINCIPAL);
    assert_refused(
        without_application,
        ControlErrorCode::InvalidRequest,
        Some("appId"),
    );
    restore(&emulator, API_OBJECT).expect("the application is deleted");
    let principal = emulator.get(TENANT, Collection::ServicePrincipals, API);
    assert_refused(principal, ControlErrorCode::NotFound, None);
    restore(&emulator, API_PRINCIPAL).expect("the application exists");
    assert_eq!(snapshot(&emulator, TENANT), before);
}

#[test]
fn identifiers_of_a_deleted_object_stay_taken_until_the_permanent_delete() {
    let emulator = emulator();
    delete(&emulator, API_OBJECT);
    delete(&emulator, TEAM);
    let attempts = [
        (Collection::Groups, json!({"id": text(TEAM)}), "id"),
        (
            Collection::Applications,
            json!({"id": text(API_OBJECT)}),
            "id",
        ),
        (Collection::Applications, json!({"appId": API}), "appId"),
        (
            Collection::Applications,
            json!({"identifierUris": ["api://orders"]}),
            "identifierUris[0]",
        ),
        (
            Collection::AgentIdentities,
            json!({"appId": API, "blueprintAppId": CLIENT}),
            "appId",
        ),
    ];
    for (collection, body, field) in &attempts {
        let refused = create(&emulator, *collection, body);
        assert_refused(refused, ControlErrorCode::Conflict, Some(field));
    }
    for object in [TEAM, API_OBJECT] {
        directory(&emulator, |directory| directory.purge(guid(object))).expect("it is deleted");
    }
    let successor = json!({"appId": API, "id": text(API_OBJECT),
        "identifierUris": ["api://orders"]});
    for (collection, body) in [
        (Collection::Applications, successor),
        (Collection::Groups, json!({"id": text(TEAM)})),
        (
            Collection::ServicePrincipals,
            json!({"appId": API, "id": text(API_PRINCIPAL)}),
        ),
    ] {
        create(&emulator, collection, &body).expect("the identifiers are free");
    }
    let assignments = parsed(
        emulator
            .list(TENANT, Collection::AppRoleAssignments)
            .expect("a list"),
    );
    assert_eq!(
        assignments["value"],
        json!([]),
        "the successor inherits none"
    );
    let group = parsed(
        emulator
            .get(TENANT, Collection::Groups, &text(TEAM))
            .expect("a group"),
    );
    assert_eq!(group["owners"], json!([]));
}

#[test]
fn successor_of_a_purged_user_has_no_role_and_owns_nothing() {
    let emulator = emulator();
    delete(&emulator, ADA);
    directory(&emulator, |directory| directory.purge(guid(ADA))).expect("the user is deleted");
    let user = json!({"id": text(ADA), "userPrincipalName": "ada@alpha.test"});
    create(&emulator, Collection::Users, &user).expect("the ID is free");
    let roles = directory(&emulator, |directory| Ok(directory.roles(guid(ADA))));
    assert_eq!(roles, Ok(Vec::new()));
    for collection in [Collection::Applications, Collection::ServicePrincipals] {
        let object = emulator.get(TENANT, collection, CLIENT);
        let object = parsed(object.expect("the object exists"));
        assert_eq!(object["owners"], json!([]));
    }
}

#[test]
fn deleted_service_principal_gives_way_to_a_new_one() {
    let emulator = emulator();
    delete(&emulator, API_PRINCIPAL);
    let new = json!({"appId": API, "id": text(30)});
    create(&emulator, Collection::ServicePrincipals, &new).expect("the application has none");
    let refused = restore(&emulator, API_PRINCIPAL);
    assert_refused(refused, ControlErrorCode::Conflict, Some("appId"));

    let without_scope = br#"{"api": {"oauth2PermissionScopes": []}}"#;
    let update = || emulator.update(TENANT, Collection::Applications, API, without_scope, NOW);
    let field = Some("api.oauth2PermissionScopes");
    assert_refused(update(), ControlErrorCode::Conflict, field);
    directory(&emulator, |directory| directory.purge(guid(API_PRINCIPAL))).expect("it is deleted");
    update().expect("no grant can come back");
}

#[test]
fn user_can_come_back_under_another_name() {
    let emulator = emulator();
    delete(&emulator, ADA);
    let successor = json!({"userPrincipalName": "ada@alpha.test"});
    create(&emulator, Collection::Users, &successor).expect("the name is free");
    let field = Some("userPrincipalName");
    assert_refused(restore(&emulator, ADA), ControlErrorCode::Conflict, field);
    let rename = |object, name: &str| {
        let name = Some(name.to_owned());
        directory(&emulator, |directory| directory.restore(guid(object), name))
    };
    assert_refused(rename(ADA, "ada"), ControlErrorCode::InvalidRequest, field);
    rename(ADA, "countess@alpha.test").expect("the name is free");
    let user = parsed(
        emulator
            .get(TENANT, Collection::Users, &text(ADA))
            .expect("the user is back"),
    );
    assert_eq!(user["userPrincipalName"], "countess@alpha.test");
    delete(&emulator, TEAM);
    let group = rename(TEAM, "team@alpha.test");
    assert_refused(group, ControlErrorCode::InvalidRequest, field);
}

#[test]
fn every_type_is_gone_for_good_after_30_days_of_the_emulated_clock() {
    let emulator = emulator();
    for object in [ADA, TEAM, CLIENT_OBJECT, API_PRINCIPAL] {
        delete(&emulator, object);
    }
    let advance = |seconds: u64| {
        let body = json!({"seconds": seconds}).to_string();
        let advanced = emulator.advance_clock(TENANT, body.as_bytes(), NOW);
        advanced.expect("the clock can move");
        let deleted = parsed(emulator.deleted_items(TENANT).expect("a list"));
        deleted["value"].as_array().map(Vec::len)
    };
    assert_eq!(advance(30 * DAY - 1), Some(5));
    assert_eq!(advance(1), Some(0));
    for object in [ADA, TEAM, CLIENT_OBJECT, CLIENT_PRINCIPAL, API_PRINCIPAL] {
        let body = json!({"id": text(object)});
        create(&emulator, Collection::Groups, &body).expect("the ID is free");
    }
}

#[test]
fn control_api_deletes_a_softly_deleted_object_for_good() {
    let emulator = emulator();
    for object in [TEAM, API_PRINCIPAL, CLIENT_OBJECT] {
        delete(&emulator, object);
    }
    for (collection, id) in [
        (Collection::Groups, text(TEAM)),
        (Collection::ServicePrincipals, API.to_owned()),
        (Collection::Applications, CLIENT.to_owned()),
    ] {
        let delete = || emulator.delete(TENANT, collection, &id, NOW);
        delete().expect("the object can be deleted");
        assert_refused(delete(), ControlErrorCode::NotFound, None);
    }
    let deleted = parsed(emulator.deleted_items(TENANT).expect("a list"));
    assert_eq!(deleted["value"], json!([]));
}

#[test]
fn codes_and_refresh_tokens_of_an_application_work_again_after_its_restore() {
    let emulator = emulator();
    let principals = emulator.list(TENANT, Collection::ServicePrincipals);
    let principals = parsed(principals.expect("a list"));
    let graph = principals["value"]
        .as_array()
        .and_then(|all| all.iter().find(|one| one["appId"] == GRAPH))
        .expect("every tenant has Microsoft Graph");
    let consent = json!({"clientId": text(CLIENT_PRINCIPAL), "resourceId": graph["id"],
        "consentType": "AllPrincipals", "scope": "openid offline_access"});
    create(&emulator, Collection::PermissionGrants, &consent).expect("the grant is valid");
    let issued = token(&emulator, &redemption(&code(&emulator)));
    let Body::Json(issued) = issued.into_body() else {
        panic!("the answer is JSON");
    };
    let issued: Value = serde_json::from_str(&issued).expect("the answer is JSON");
    let refresh_token = issued["refresh_token"].as_str().expect("a refresh token");
    let grants = [
        redemption(&code(&emulator)),
        format!("grant_type=refresh_token&refresh_token={refresh_token}"),
        "grant_type=client_credentials&scope=api%3A%2F%2Forders%2F.default".to_owned(),
    ];
    delete(&emulator, CLIENT_OBJECT);
    for grant in &grants {
        let refused = token(&emulator, grant);
        assert_eq!(refused.aadsts_code(), Some(700_016), "{grant}");
    }
    for object in [CLIENT_OBJECT, CLIENT_PRINCIPAL] {
        restore(&emulator, object).expect("the object is deleted");
    }
    for grant in &grants {
        let answer = token(&emulator, grant);
        assert_eq!(answer.status(), Some(200), "{grant}");
    }
}

#[test]
fn deleted_api_is_an_unknown_resource() {
    let emulator = emulator();
    delete(&emulator, API_OBJECT);
    let grant = "grant_type=client_credentials&scope=api%3A%2F%2Forders%2F.default";
    let refused = token(&emulator, grant);
    assert_eq!(refused.aadsts_code(), Some(500_011));
}

#[test]
fn token_shows_no_deleted_group() {
    let emulator = emulator();
    let has_groups = || {
        let mint = json!({"appId": CLIENT, "resource": API, "userId": text(ADA)});
        let minted = emulator.mint_token(TENANT, mint.to_string().as_bytes(), NOW);
        let minted = parsed(minted.expect("the token is valid"));
        let token = minted["token"].as_str().expect("a token");
        let claims = token.split('.').nth(1).expect("the claims");
        let claims =
            base64::Engine::decode(&base64::prelude::BASE64_URL_SAFE_NO_PAD, claims.as_bytes());
        let claims: Value =
            serde_json::from_slice(&claims.expect("base64")).expect("the claims are JSON");
        claims["groups"].clone()
    };
    assert_eq!(has_groups(), json!([text(TEAM), text(OUTER)]));
    delete(&emulator, OUTER);
    assert_eq!(has_groups(), json!([text(TEAM)]));
    restore(&emulator, OUTER).expect("the group is deleted");
    delete(&emulator, TEAM);
    assert_eq!(
        has_groups(),
        Value::Null,
        "the way to the outer group is cut"
    );
}

#[test]
fn agent_identity_of_a_deleted_blueprint_stays_but_gets_no_token() {
    let emulator = emulator();
    let mint = json!({"appId": AGENT, "resource": GRAPH, "claims": {"roles": ["User.Read.All"]}});
    let minted = emulator.mint_token(TENANT, mint.to_string().as_bytes(), NOW);
    let minted = parsed(minted.expect("the token is valid"));
    let earlier = BearerToken::new(minted["token"].as_str().expect("a token").to_owned());
    let refusal = || {
        let exchange = emulator.graph_exchange(&earlier, NOW);
        exchange.caller().err()
    };
    assert_eq!(refusal(), None);
    delete(&emulator, CLIENT_OBJECT);
    assert_eq!(refusal(), Some(GraphTokenError::UnknownClient));
    let agent = emulator.get(TENANT, Collection::AgentIdentities, AGENT);
    agent.expect("the agent identity stays");
    let mint = json!({"appId": AGENT, "resource": API}).to_string();
    let mint = || emulator.mint_token(TENANT, mint.as_bytes(), NOW);
    assert_refused(mint(), ControlErrorCode::InvalidRequest, Some("appId"));
    for object in [CLIENT_OBJECT, CLIENT_PRINCIPAL] {
        restore(&emulator, object).expect("the object is deleted");
    }
    mint().expect("the blueprint is back");
    assert_eq!(refusal(), None);
}

const JOB: &[u8] = br#"{"tenantUrl": "https://app.example", "secretToken": "hunter2"}"#;

#[test]
fn provisioning_job_rests_while_its_application_or_service_principal_is_deleted() {
    let emulator = emulator();
    let put = || emulator.put_provisioning(TENANT, CLIENT, JOB);
    put().expect("the job is valid");
    let start = || emulator.start_provisioning(TENANT, CLIENT, RunMode::Cycle, b"");
    for object in [CLIENT_OBJECT, CLIENT_PRINCIPAL] {
        drop(start().expect("the job is idle"));
        delete(&emulator, object);
        assert_refused(start(), ControlErrorCode::NotFound, None);
        assert_refused(put(), ControlErrorCode::NotFound, None);
        for object in [CLIENT_OBJECT, CLIENT_PRINCIPAL] {
            let is_deleted = directory(&emulator, |directory| {
                Ok(directory.deleted_type(guid(object)))
            });
            if is_deleted.expect("the tenant exists").is_some() {
                restore(&emulator, object).expect("the object is deleted");
            }
        }
    }
    let kept = parsed(
        emulator
            .provisioning(TENANT, CLIENT)
            .expect("the job is back"),
    );
    assert_eq!(kept["tenantUrl"], "https://app.example");
}

#[test]
fn provisioning_job_runs_with_the_successor_of_a_deleted_service_principal() {
    let emulator = emulator();
    delete(&emulator, CLIENT_PRINCIPAL);
    let new = json!({"appId": CLIENT, "id": text(30)});
    create(&emulator, Collection::ServicePrincipals, &new).expect("the application has none");
    let job = emulator.put_provisioning(TENANT, CLIENT, JOB);
    job.expect("the job is valid");
    let run = emulator.start_provisioning(TENANT, CLIENT, RunMode::Cycle, b"");
    run.expect("the job runs");
}

fn nothing_found() -> Value {
    json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": 0, "Resources": []})
}

/// Answers `run` until it wants to send a request with `method`, which it
/// leaves open.
fn advance_to(emulator: &Emulator, run: &mut ProvisioningRun, method: &str) {
    while let Step::Send(request) = run.next_step() {
        if request.method() == method {
            return;
        }
        emulator.store_provisioning(run).expect("the job runs");
        answer(run, 200, &nothing_found());
    }
    panic!("the run ended without a {method}");
}

fn answer(run: &mut ProvisioningRun, status: u16, body: &Value) {
    let outcome = TargetOutcome::Response {
        status,
        retry_after: None,
        body: body.to_string().into_bytes(),
    };
    run.consume(outcome).expect("a request is outstanding");
}

#[test]
fn job_keeps_what_its_run_learned_before_the_application_was_deleted() {
    for object in [CLIENT_OBJECT, CLIENT_PRINCIPAL] {
        let emulator = emulator();
        let assignment = json!({"principalId": text(TEAM), "resourceId": text(CLIENT_PRINCIPAL),
            "appRoleId": NO_ROLE});
        create(&emulator, Collection::AppRoleAssignments, &assignment).expect("it is new");
        let assignment = json!({"principalId": text(ADA), "resourceId": text(CLIENT_PRINCIPAL),
            "appRoleId": NO_ROLE});
        create(&emulator, Collection::AppRoleAssignments, &assignment).expect("it is new");
        emulator
            .put_provisioning(TENANT, CLIENT, JOB)
            .expect("the job is valid");
        let start = || emulator.start_provisioning(TENANT, CLIENT, RunMode::Cycle, b"");
        let mut run = start().expect("the job is idle");
        advance_to(&emulator, &mut run, "POST");
        delete(&emulator, object);
        answer(&mut run, 201, &json!({"id": "target-1"}));
        assert!(matches!(run.next_step(), Step::Send(_)), "work is left");
        let store = emulator.store_provisioning(&mut run);
        assert_refused(store, ControlErrorCode::NotFound, None);
        assert!(matches!(run.next_step(), Step::Done), "nothing is sent");

        restore(&emulator, object).expect("the object is deleted");
        if object == CLIENT_OBJECT {
            restore(&emulator, CLIENT_PRINCIPAL).expect("it is deleted too");
        }
        let report = emulator.provisioning_report(TENANT, CLIENT, "1");
        let report = parsed(report.expect("the report is kept"));
        assert_eq!(report["result"], "stopped");
        assert_eq!(report["stopReason"], "application_deleted");
        assert_eq!(report["objects"][0]["targetId"], "target-1");
        assert_eq!(report["objects"][1]["error"]["code"], "application_deleted");
        let mut next = start().expect("the job is idle");
        let mut targets = Vec::new();
        while let Step::Send(request) = next.next_step() {
            targets.push(request.target().to_owned());
            if targets.len() == 2 {
                break;
            }
            answer(&mut next, 200, &nothing_found());
        }
        assert_eq!(targets[1], "/Users/target-1", "the link is kept");
    }
}

#[test]
fn report_of_a_run_that_ended_while_the_application_was_deleted_is_kept() {
    let emulator = emulator();
    emulator
        .put_provisioning(TENANT, CLIENT, JOB)
        .expect("the job is valid");
    let run = emulator.start_provisioning(TENANT, CLIENT, RunMode::TestConnection, b"");
    let run = run.expect("the job is idle");
    delete(&emulator, CLIENT_PRINCIPAL);
    let finished = emulator.finish_provisioning(run);
    assert_refused(finished, ControlErrorCode::NotFound, None);
    restore(&emulator, CLIENT_PRINCIPAL).expect("it is deleted");
    let report = emulator.provisioning_report(TENANT, CLIENT, "1");
    report.expect("the report is kept");
}

#[test]
fn owners_can_be_added_and_removed_one_by_one() {
    let emulator = emulator();
    let owners = || {
        let group = emulator.get(TENANT, Collection::Groups, &text(TEAM));
        parsed(group.expect("the group exists"))["owners"].clone()
    };
    let add = |object, owner| {
        directory(&emulator, |directory| {
            directory.add_owner(guid(object), guid(owner))
        })
    };
    let remove = |owner| {
        directory(&emulator, |directory| {
            directory.remove_owner(guid(TEAM), guid(owner))
        })
    };
    assert_refused(add(TEAM, ADA), ControlErrorCode::Conflict, Some("id"));
    assert_refused(
        add(TEAM, OUTER),
        ControlErrorCode::InvalidRequest,
        Some("id"),
    );
    assert_refused(add(BEN, ADA), ControlErrorCode::NotFound, None);
    add(TEAM, BEN).expect("a user can own a group");
    remove(CLIENT_PRINCIPAL).expect("it is an owner");
    assert_refused(remove(CLIENT_PRINCIPAL), ControlErrorCode::NotFound, None);
    assert_eq!(owners(), json!([text(ADA), text(BEN)]));

    delete(&emulator, ADA);
    let new = json!({"owners": [text(CLIENT_PRINCIPAL)]}).to_string();
    emulator
        .update(TENANT, Collection::Groups, &text(TEAM), new.as_bytes(), NOW)
        .expect("the owners are valid");
    assert_eq!(owners(), json!([text(CLIENT_PRINCIPAL)]));
    restore(&emulator, ADA).expect("the user is deleted");
    let expected = json!([text(ADA), text(CLIENT_PRINCIPAL)]);
    assert_eq!(owners(), expected, "a hidden owner is not replaced");
}

#[test]
fn owners_and_members_share_one_limit() {
    let emulator = emulator();
    let users: Vec<_> = (0..1000).map(|number| text(1000 + number)).collect();
    for id in &users {
        let user = json!({"id": id, "userPrincipalName": format!("{id}@alpha.test")});
        create(&emulator, Collection::Users, &user).expect("the user is new");
    }
    for _ in 0..99 {
        let group = json!({"members": users});
        create(&emulator, Collection::Groups, &group).expect("the group is new");
    }
    let held_by_the_seed = 7;
    let rest = &users[..users.len() - held_by_the_seed];
    let owned = |owners: &[String]| json!({"owners": owners});
    let ids: Vec<_> = (0..1000).map(|number| guid(1000 + number)).collect();
    let several = directory(&emulator, |directory| {
        directory.add_members(guid(OUTER), &ids)
    });
    assert_refused(several, ControlErrorCode::LimitExceeded, None);
    let full = create(&emulator, Collection::Groups, &owned(&users));
    assert_refused(full, ControlErrorCode::LimitExceeded, None);
    create(&emulator, Collection::Groups, &owned(rest)).expect("there is room");
    let add_owner = directory(&emulator, |directory| {
        directory.add_owner(guid(OUTER), guid(ADA))
    });
    assert_refused(add_owner, ControlErrorCode::LimitExceeded, None);
    let add_member = directory(&emulator, |directory| {
        directory.add_member(guid(OUTER), guid(ADA))
    });
    assert_refused(add_member, ControlErrorCode::LimitExceeded, None);
    let swap = json!({"owners": [text(BEN)]}).to_string();
    emulator
        .update(
            TENANT,
            Collection::Applications,
            CLIENT,
            swap.as_bytes(),
            NOW,
        )
        .expect("one owner takes the place of another");
}

#[test]
fn deleted_objects_count_against_the_limit() {
    let held_by_the_seed = 14;
    let emulator = emulator_with(Limits::default().with_objects_per_tenant(held_by_the_seed));
    delete(&emulator, TEAM);
    let group = json!({"displayName": "New"});
    let refused = create(&emulator, Collection::Groups, &group);
    assert_refused(refused, ControlErrorCode::LimitExceeded, None);
    directory(&emulator, |directory| directory.purge(guid(TEAM))).expect("it is deleted");
    create(&emulator, Collection::Groups, &group).expect("there is room");
}

#[test]
fn change_log_names_what_changed_in_order_and_nothing_else() {
    let emulator = emulator();
    let start = directory(&emulator, |directory| Ok(directory.last_change())).expect("a number");
    let user = json!({"id": text(30), "userPrincipalName": "new@alpha.test"});
    create(&emulator, Collection::Users, &user).expect("the user is new");
    let update = |body: Value| {
        let body = body.to_string();
        let updated = emulator.update(TENANT, Collection::Users, &text(30), body.as_bytes(), NOW);
        updated.expect("the change is valid");
    };
    update(json!({"city": "Toronto", "manager": text(BEN), "userType": "Member"}));
    update(json!({"city": "Toronto"}));
    let changes = directory(&emulator, |directory| {
        directory.add_member(guid(TEAM), guid(30))?;
        directory.remove_member(guid(TEAM), guid(30))?;
        directory.add_owner(guid(API_OBJECT), guid(30))?;
        directory.remove_owner(guid(API_OBJECT), guid(30))?;
        directory.delete(guid(BEN))?;
        directory.restore(guid(BEN), Some("benjamin@alpha.test".to_owned()))?;
        directory.delete(guid(BEN))?;
        directory.purge(guid(BEN))?;
        let changes = directory.changes_since(start).expect("the log is complete");
        assert!(changes.is_sorted_by_key(|change| change.sequence()));
        assert!(changes.iter().all(|change| change.time() == NOW));
        let last = changes.last().expect("a change").sequence();
        assert_eq!(directory.changes_since(last), Some(Vec::new()));
        Ok(changes
            .into_iter()
            .map(|change| (change.object_type(), change.object(), change.kind().clone()))
            .collect::<Vec<_>>())
    });
    let updated =
        |names: &[&str]| ChangeKind::Updated(names.iter().map(|&one| one.into()).collect());
    let (new, ben) = (guid(30), guid(BEN));
    let expected = [
        (ObjectType::User, new, ChangeKind::Created),
        (ObjectType::User, new, updated(&["city", "manager"])),
        (ObjectType::Group, guid(TEAM), ChangeKind::MemberAdded(new)),
        (
            ObjectType::Group,
            guid(TEAM),
            ChangeKind::MemberRemoved(new),
        ),
        (
            ObjectType::Application,
            guid(API_OBJECT),
            ChangeKind::OwnerAdded(new),
        ),
        (
            ObjectType::Application,
            guid(API_OBJECT),
            ChangeKind::OwnerRemoved(new),
        ),
        (ObjectType::User, ben, ChangeKind::Deleted),
        (ObjectType::User, ben, ChangeKind::Restored),
        (
            ObjectType::User,
            ben,
            updated(&["mailNickname", "userPrincipalName"]),
        ),
        (ObjectType::User, ben, ChangeKind::Deleted),
        (ObjectType::User, ben, ChangeKind::DeletedPermanently),
        (ObjectType::User, new, updated(&["manager"])),
        (
            ObjectType::Application,
            guid(CLIENT_OBJECT),
            updated(&["autoApproveUser"]),
        ),
    ];
    assert_eq!(changes.expect("every change is valid"), expected);
}

#[test]
fn draft_changes_only_an_object_of_its_type() {
    let emulator = emulator();
    let before = snapshot(&emulator, TENANT);
    let objects = [
        (ObjectType::User, ADA),
        (ObjectType::Group, TEAM),
        (ObjectType::Application, CLIENT_OBJECT),
        (ObjectType::ServicePrincipal, CLIENT_PRINCIPAL),
    ];
    for (kind, _) in objects {
        let body: &[u8] = match kind {
            ObjectType::User | ObjectType::Group | ObjectType::Application => {
                br#"{"displayName": "Other"}"#
            }
            ObjectType::ServicePrincipal => br#"{"appRoleAssignmentRequired": true}"#,
        };
        for (other, object) in objects {
            if other == kind {
                continue;
            }
            let draft = ObjectDraft::parse(kind, body).expect("the body is valid");
            let result = directory(&emulator, |directory| directory.update(guid(object), draft));
            assert_refused(result, ControlErrorCode::NotFound, None);
        }
    }
    assert_eq!(snapshot(&emulator, TENANT), before);
}

#[test]
fn group_with_a_taken_id_is_refused_for_the_id_and_not_for_its_members() {
    let emulator = emulator();
    let again = json!({"id": text(TEAM), "members": [text(ADA)]});
    let refused = create(&emulator, Collection::Groups, &again);
    assert_refused(refused, ControlErrorCode::Conflict, Some("id"));
}

#[test]
fn creation_time_of_a_request_is_ignored() {
    let emulator = emulator();
    let time = "2020-01-01T00:00:00Z";
    let assignment = json!({"principalId": text(BEN), "resourceId": text(API_PRINCIPAL),
        "appRoleId": NO_ROLE, "createdDateTime": time});
    for (collection, body) in [
        (
            Collection::Users,
            json!({"userPrincipalName": "new@alpha.test", "createdDateTime": time}),
        ),
        (Collection::Groups, json!({"createdDateTime": time})),
        (Collection::Applications, json!({"createdDateTime": time})),
        (Collection::AppRoleAssignments, assignment),
    ] {
        let created = parsed(create(&emulator, collection, &body).expect("the time is valid"));
        assert_eq!(created["createdDateTime"], "2027-01-15T08:00:00Z", "{body}");
    }
}

#[test]
fn kept_start_is_accepted_after_the_clock_of_the_computer_was_set_back() {
    let emulator = emulator();
    let read = emulator.get(TENANT, Collection::Applications, CLIENT);
    let read = parsed(read.expect("the application exists"));
    let earlier = UnixTime::from_seconds(1_800_000_000 - DAY).expect("a time");
    let body = read.to_string();
    let changed = emulator.update(
        TENANT,
        Collection::Applications,
        CLIENT,
        body.as_bytes(),
        earlier,
    );
    assert_eq!(parsed(changed.expect("nothing changes")), read);
}

#[test]
fn draft_prints_nothing_that_a_client_sent() {
    let body = br#"{"displayName": "PRIVATE KEY", "createdDateTime": "PRIVATE KEY"}"#;
    let draft = ObjectDraft::parse(ObjectType::User, body).expect("the body has known names");
    assert_eq!(
        format!("{draft:?}"),
        "ObjectDraft { object_type: User, .. }"
    );
}

#[test]
fn new_secret_is_returned_once_by_a_create_and_by_an_update() {
    let emulator = emulator();
    let draft = || {
        let body = br#"{"passwordCredentials": [{}]}"#;
        ObjectDraft::parse(ObjectType::Application, body).expect("the body is valid")
    };
    let secret = |body| {
        parsed(body)["passwordCredentials"][0]["secretText"]
            .as_str()
            .map(str::len)
    };
    let shown = directory(&emulator, |directory| {
        let (id, created) = directory.create(draft())?;
        let read = directory.object(id)?;
        let updated = directory.update(id, draft())?;
        Ok([created, read, updated, directory.object(id)?].map(secret))
    });
    assert_eq!(shown, Ok([Some(40), None, Some(40), None]));
}

#[test]
fn several_members_are_added_together_or_not_at_all() {
    let emulator = emulator();
    let before = snapshot(&emulator, TENANT);
    let add = |members: &[u128]| {
        let members: Vec<_> = members.iter().copied().map(guid).collect();
        directory(&emulator, |directory| {
            directory.add_members(guid(TEAM), &members)
        })
    };
    for (members, code) in [
        ([BEN, ADA], ControlErrorCode::Conflict),
        ([BEN, BEN], ControlErrorCode::Conflict),
        ([BEN, TEAM], ControlErrorCode::InvalidRequest),
        ([BEN, API_OBJECT], ControlErrorCode::InvalidRequest),
    ] {
        assert_refused(add(&members), code, Some("members[1].id"));
        assert_eq!(snapshot(&emulator, TENANT), before);
    }
    add(&[BEN, OUTER]).expect("both can join");
    let members = parsed(emulator.members(TENANT, &text(TEAM)).expect("a list")).to_string();
    for id in [ADA, BEN, OUTER] {
        assert!(members.contains(&text(id)), "{members}");
    }
}

#[test]
fn members_are_not_added_to_a_group_that_is_unknown_or_deleted() {
    let emulator = emulator();
    let before = snapshot(&emulator, TENANT);
    delete(&emulator, TEAM);
    for group in [TEAM, 99] {
        let added = directory(&emulator, |directory| {
            directory.add_members(guid(group), &[guid(BEN)])
        });
        assert_refused(added, ControlErrorCode::NotFound, None);
    }
    restore(&emulator, TEAM).expect("the group is deleted");
    assert_eq!(snapshot(&emulator, TENANT), before);
}

#[test]
fn times_come_from_the_emulated_clock() {
    let emulator = emulator();
    let advance = json!({"seconds": DAY}).to_string();
    let advanced = emulator.advance_clock(TENANT, advance.as_bytes(), NOW);
    advanced.expect("the clock can move");
    let shown = |body: ControlBody, name: &str| parsed(body)[name].clone();
    let group = create(&emulator, Collection::Groups, &json!({}));
    let next_day = "2027-01-16T08:00:00Z";
    let created = shown(group.expect("the group is new"), "createdDateTime");
    assert_eq!(created, next_day);
    let (deleted, logged) = directory(&emulator, |directory| {
        let start = directory.last_change();
        directory.delete(guid(TEAM))?;
        let changes = directory.changes_since(start).expect("the log is complete");
        let time = changes[0].time().to_rfc3339();
        Ok((directory.deleted_objects(ObjectType::Group), time))
    })
    .expect("the group exists");
    let deleted = shown(deleted, "value");
    assert_eq!(deleted[0]["deletedDateTime"], next_day);
    assert_eq!(logged, next_day);
}

#[test]
fn deleted_objects_are_listed_by_their_type() {
    let emulator = emulator();
    let expected = [
        (ObjectType::User, ADA),
        (ObjectType::Group, TEAM),
        (ObjectType::Application, CLIENT_OBJECT),
        (ObjectType::ServicePrincipal, CLIENT_PRINCIPAL),
    ];
    for object in [ADA, TEAM, CLIENT_OBJECT] {
        delete(&emulator, object);
    }
    for (kind, object) in expected {
        let listed = directory(&emulator, |directory| Ok(directory.deleted_objects(kind)));
        let listed = parsed(listed.expect("the tenant exists"));
        assert_eq!(
            listed["value"].as_array().map(Vec::len),
            Some(1),
            "{kind:?}"
        );
        assert_eq!(listed["value"][0]["id"], text(object));
    }
}

#[test]
fn deleted_user_stays_the_one_who_approves_but_no_application_can_choose_them() {
    let emulator = emulator();
    delete(&emulator, BEN);
    let read = parsed(
        emulator
            .get(TENANT, Collection::Applications, CLIENT)
            .expect("the application exists"),
    );
    assert_eq!(read["autoApproveUser"], text(BEN));
    let update = |app_id, body: &Value| {
        let body = body.to_string();
        emulator.update(
            TENANT,
            Collection::Applications,
            app_id,
            body.as_bytes(),
            NOW,
        )
    };
    let again = update(CLIENT, &read).expect("nothing changes");
    assert_eq!(parsed(again), read);
    let choice = update(API, &json!({"autoApproveUser": text(BEN)}));
    assert_refused(
        choice,
        ControlErrorCode::InvalidRequest,
        Some("autoApproveUser"),
    );
}

#[test]
fn permanent_delete_is_logged_for_the_deleted_objects_that_lose_a_reference() {
    let emulator = emulator();
    let manager = json!({"manager": text(BEN)}).to_string();
    emulator
        .update(
            TENANT,
            Collection::Users,
            &text(ADA),
            manager.as_bytes(),
            NOW,
        )
        .expect("the manager exists");
    let changes = directory(&emulator, |directory| {
        for object in [CLIENT_OBJECT, ADA, BEN] {
            directory.delete(guid(object))?;
        }
        let start = directory.last_change();
        directory.purge(guid(BEN))?;
        let changes: Vec<_> = directory
            .changes_since(start)
            .expect("the log is complete")
            .iter()
            .map(|change| (change.object(), change.kind().clone()))
            .collect();
        for object in [CLIENT_OBJECT, ADA] {
            directory.restore(guid(object), None)?;
        }
        let application = parsed(directory.object(guid(CLIENT_OBJECT))?);
        assert_eq!(application["autoApproveUser"], Value::Null);
        let user = parsed(directory.object(guid(ADA))?);
        assert_eq!(user["manager"], Value::Null);
        Ok(changes)
    });
    let expected = vec![
        (guid(BEN), ChangeKind::DeletedPermanently),
        (guid(ADA), ChangeKind::Updated(vec!["manager".into()])),
        (
            guid(CLIENT_OBJECT),
            ChangeKind::Updated(vec!["autoApproveUser".into()]),
        ),
    ];
    assert_eq!(changes, Ok(expected));
}

#[test]
fn change_log_has_each_member_owner_and_object_of_one_request() {
    let emulator = emulator();
    let start = directory(&emulator, |directory| Ok(directory.last_change())).expect("a number");
    let group = json!({"id": text(30), "members": [text(ADA)], "owners": [text(ADA)]});
    create(&emulator, Collection::Groups, &group).expect("the group is new");
    let update = |collection, id: &str, body: &Value| {
        let updated = emulator.update(TENANT, collection, id, body.to_string().as_bytes(), NOW);
        parsed(updated.expect("the change is valid"))
    };
    let swap = json!({"owners": [text(BEN)]});
    update(Collection::Groups, &text(30), &swap);
    let application = emulator.get(TENANT, Collection::Applications, CLIENT);
    let application = parsed(application.expect("the application exists"));
    let key_id = &application["passwordCredentials"][0]["keyId"];
    let secret = json!({"passwordCredentials": [{"keyId": key_id,
        "startDateTime": application["passwordCredentials"][0]["startDateTime"],
        "secretText": "example-second"}]});
    update(Collection::Applications, CLIENT, &secret);
    let changes = directory(&emulator, |directory| {
        directory.delete(guid(API_OBJECT))?;
        directory.purge(guid(API_OBJECT))?;
        let changes = directory.changes_since(start).expect("the log is complete");
        Ok(changes
            .iter()
            .map(|change| (change.object(), change.kind().clone()))
            .collect::<Vec<_>>())
    });
    let new = guid(30);
    let expected = vec![
        (new, ChangeKind::Created),
        (new, ChangeKind::MemberAdded(guid(ADA))),
        (new, ChangeKind::OwnerAdded(guid(ADA))),
        (new, ChangeKind::OwnerRemoved(guid(ADA))),
        (new, ChangeKind::OwnerAdded(guid(BEN))),
        (
            guid(CLIENT_OBJECT),
            ChangeKind::Updated(vec!["passwordCredentials".into()]),
        ),
        (guid(API_PRINCIPAL), ChangeKind::Deleted),
        (guid(API_OBJECT), ChangeKind::Deleted),
        (guid(API_OBJECT), ChangeKind::DeletedPermanently),
        (guid(API_PRINCIPAL), ChangeKind::DeletedPermanently),
    ];
    assert_eq!(changes, Ok(expected));
}

#[test]
fn change_log_names_an_extension_property_that_is_set_or_removed() {
    let emulator = emulator();
    let start = directory(&emulator, |directory| Ok(directory.last_change())).expect("a number");
    let name = "extension_66666666777788889999aaaaaaaaaaaa_costCentre";
    for value in [json!("4711"), json!("4711"), json!(null)] {
        let body = json!({name: value}).to_string();
        let updated = emulator.update(TENANT, Collection::Users, &text(ADA), body.as_bytes(), NOW);
        updated.expect("the change is valid");
    }
    let changes = directory(&emulator, |directory| {
        let changes = directory.changes_since(start).expect("the log is complete");
        Ok(changes
            .iter()
            .map(|change| change.kind().clone())
            .collect::<Vec<_>>())
    });
    let update = ChangeKind::Updated(vec![name.into()]);
    assert_eq!(changes, Ok(vec![update.clone(), update]));
}

#[test]
fn number_of_a_change_belongs_to_one_change_log() {
    let emulator = emulator();
    let mut ids = Vec::new();
    for entropy in [1, 2] {
        let tenant = json!({"id": text(40), "seed": 7}).to_string();
        emulator
            .create_tenant(tenant.as_bytes(), &Entropy::from([entropy; 32]), NOW)
            .expect("the tenant is new");
        let id = emulator.with_directory(&text(40), NOW, |directory| {
            let last = directory.last_change();
            assert_eq!(directory.changes_since(last), Some(Vec::new()));
            assert_eq!(directory.changes_since(last + 1), None);
            Ok(directory.change_log_id())
        });
        ids.push(id.expect("the tenant exists"));
        emulator.delete_tenant(&text(40)).expect("it exists");
    }
    assert_ne!(ids[0], ids[1]);
}

#[test]
fn role_of_a_user_rests_while_the_user_is_deleted() {
    let emulator = emulator();
    let roles = |object| {
        let roles = directory(&emulator, |directory| Ok(directory.roles(guid(object))));
        roles.expect("the tenant exists")
    };
    let role = [DirectoryRole::GlobalAdministrator];
    assert_eq!(roles(ADA), role);
    assert_eq!(roles(BEN), []);
    delete(&emulator, ADA);
    assert_eq!(roles(ADA), []);
    restore(&emulator, ADA).expect("the user is deleted");
    assert_eq!(roles(ADA), role);
}
