use hyper::Method;
use serde_json::{Value, json};

use crate::agent::{AGENT, seed_with_agent};
use crate::code::{ADA, claims, tokens};
use crate::mint::mint;
use crate::support::{API, CLIENT, TENANT, TestServer};
use crate::token::parts;

const NO_ROLE: &str = "00000000-0000-0000-0000-000000000000";

pub(crate) fn group(number: usize) -> String {
    format!("90000000-0000-4000-8000-{number:012}")
}

/// Assigns the groups with these numbers to the application in `principal`.
fn assignments(principal: &str, groups: impl Iterator<Item = usize>) -> Value {
    groups
        .map(|number| {
            json!({"principalId": group(number), "resourceId": principal, "appRoleId": NO_ROLE})
        })
        .collect()
}

async fn set(server: &TestServer, application: &str, setting: &str) {
    let path = format!("/applications/{application}");
    let body = json!({"groupMembershipClaims": setting});
    let answer = server.client.change(Method::PATCH, &path, &body).await;
    assert_eq!(answer.json()["groupMembershipClaims"], setting);
}

#[tokio::test]
async fn each_token_has_the_groups_that_its_own_audience_asks_for() {
    let principal = "80000000-0000-4000-8000-000000000001";
    let mut seed = seed_with_agent();
    let tenant = &mut seed["tenants"][0];
    tenant["groups"] = json!([
        {"id": group(1), "displayName": "Direct", "members": [ADA, group(3)]},
        {"id": group(2), "displayName": "Direct and assigned", "members": [ADA]},
        {"id": group(3), "displayName": "Nested in a circle", "members": [group(1)]},
        {"id": group(4), "displayName": "Of nobody"},
    ]);
    tenant["servicePrincipals"][0]["id"] = json!(principal);
    tenant["appRoleAssignments"] = assignments(principal, 2..=4);
    let server = TestServer::seeded(&seed).await;
    let security = json!([group(1), group(2), group(3)]);
    let assigned = json!([group(2)]);
    for (client, api, in_id_token, in_access_token) in [
        ("None", "All", &Value::Null, &security),
        ("SecurityGroup", "None", &security, &Value::Null),
        (
            "ApplicationGroup",
            "ApplicationGroup",
            &assigned,
            &Value::Null,
        ),
    ] {
        set(&server, CLIENT, client).await;
        set(&server, API, api).await;
        let answer = tokens(&server, &[], &[]).await;
        assert_eq!(&claims(&answer, "id_token")["groups"], in_id_token);
        assert_eq!(&claims(&answer, "access_token")["groups"], in_access_token);
        for (request, expected) in [
            (json!({"userId": ADA}), in_access_token),
            (json!({"appId": AGENT, "userId": ADA}), in_access_token),
            (json!({"appId": AGENT, "agentUserId": ADA}), in_access_token),
            (json!({"appId": AGENT}), &Value::Null),
        ] {
            let [_, minted] = parts(&mint(&server.client, request.clone()).await);
            assert_eq!(&minted["groups"], expected, "{request}");
        }
    }
}

#[tokio::test]
async fn more_than_200_groups_are_replaced_by_a_place_to_ask_for_them() {
    let principal = "80000000-0000-4000-8000-000000000001";
    let mut seed = seed_with_agent();
    let tenant = &mut seed["tenants"][0];
    tenant["groups"] = (1..=201)
        .map(|number| {
            let members = if number == 201 {
                json!([])
            } else {
                json!([ADA])
            };
            json!({"id": group(number), "displayName": "Many", "members": members})
        })
        .collect();
    tenant["servicePrincipals"][0]["id"] = json!(principal);
    tenant["appRoleAssignments"] = assignments(principal, 1..=201);
    let server = TestServer::seeded(&seed).await;
    set(&server, CLIENT, "ApplicationGroup").await;
    set(&server, API, "SecurityGroup").await;

    let answer = tokens(&server, &[], &[]).await;
    let all: Value = (1..=200).map(group).collect();
    for token in ["id_token", "access_token"] {
        let found = claims(&answer, token);
        assert_eq!(found["groups"], all, "{token}");
        assert_eq!(found["_claim_names"], Value::Null, "{token}");
        assert_eq!(found["_claim_sources"], Value::Null, "{token}");
    }

    let members = format!("/groups/{}/members", group(201));
    let endpoint = format!("https://graph.windows.net/{TENANT}/users/{ADA}/getMemberObjects");
    let last = group(200);
    for (member, token) in [(last.as_str(), "access_token"), (ADA, "id_token")] {
        let body = json!({"id": member});
        server.client.change(Method::POST, &members, &body).await;
        let answer = tokens(&server, &[], &[]).await;
        let found = claims(&answer, token);
        assert_eq!(found["groups"], Value::Null, "{token}");
        assert_eq!(found["_claim_names"], json!({"groups": "src1"}), "{token}");
        assert_eq!(
            found["_claim_sources"],
            json!({"src1": {"endpoint": endpoint}}),
            "{token}"
        );
    }
    let issued = claims(&tokens(&server, &[], &[]).await, "access_token");
    let without = json!({});
    for (request, expected) in [
        (json!({"userId": ADA}), &issued),
        (json!({"appId": AGENT, "userId": ADA}), &issued),
        (json!({"appId": AGENT, "agentUserId": ADA}), &issued),
        (json!({"appId": AGENT}), &without),
    ] {
        let [_, minted] = parts(&mint(&server.client, request.clone()).await);
        for name in ["groups", "_claim_names", "_claim_sources"] {
            assert_eq!(minted.get(name), expected.get(name), "{request}: {name}");
        }
    }
}
