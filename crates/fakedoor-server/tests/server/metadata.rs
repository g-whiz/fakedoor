use fakedoor_server::Config;
use hyper::{Method, StatusCode};
use serde_json::json;

use crate::code::assert_refused;
use crate::support::{TENANT, TestServer, seed};

#[tokio::test]
async fn discovery_document_has_the_fields_of_the_real_one_in_their_order() {
    let server = TestServer::seeded(&seed()).await;
    let base = &server.base;
    let host = base.strip_prefix("https://").expect("the base is https");
    let expected = [
        r#"{"token_endpoint":"{base}/{tid}/oauth2/v2.0/token","#,
        r#""token_endpoint_auth_methods_supported":["client_secret_post","private_key_jwt","client_secret_basic","self_signed_tls_client_auth"],"#,
        r#""jwks_uri":"{base}/{tid}/discovery/v2.0/keys","response_modes_supported":["query","fragment","form_post"],"subject_types_supported":["pairwise"],"#,
        r#""id_token_signing_alg_values_supported":["RS256"],"response_types_supported":["code","id_token","code id_token","id_token token"],"#,
        r#""scopes_supported":["openid","profile","email","offline_access"],"issuer":"{base}/{tid}/v2.0","request_uri_parameter_supported":false,"userinfo_endpoint":"{base}/oidc/userinfo","#,
        r#""authorization_endpoint":"{base}/{tid}/oauth2/v2.0/authorize","device_authorization_endpoint":"{base}/{tid}/oauth2/v2.0/devicecode","#,
        r#""http_logout_supported":true,"frontchannel_logout_supported":true,"end_session_endpoint":"{base}/{tid}/oauth2/v2.0/logout","#,
        r#""claims_supported":["sub","iss","cloud_instance_name","cloud_instance_host_name","cloud_graph_host_name","msgraph_host","aud","exp","iat","auth_time","acr","nonce","preferred_username","name","tid","ver","at_hash","c_hash","email"],"#,
        r#""kerberos_endpoint":"{base}/{tid}/kerberos","mtls_endpoint_aliases":{"token_endpoint":"{base}/{tid}/oauth2/v2.0/token"},"#,
        r#""tls_client_certificate_bound_access_tokens":true,"tenant_region_scope":"NA","#,
        r#""cloud_instance_name":"microsoftonline.com","cloud_graph_host_name":"graph.windows.net","msgraph_host":"{host}","rbac_url":"https://pas.windows.net"}"#,
    ]
    .concat()
    .replace("{base}", base)
    .replace("{tid}", TENANT)
    .replace("{host}", host);

    for tenant in [TENANT, "ALPHA.test"] {
        let path = format!("/{tenant}/v2.0/.well-known/openid-configuration");
        let answer = server.client.get(&path).await;
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(answer.text, expected);
        assert_eq!(
            answer.header("cache-control"),
            Some("max-age=86400, private")
        );
        assert_eq!(answer.header("access-control-allow-origin"), Some("*"));
    }
}

#[tokio::test]
async fn discovery_for_an_application_repeats_its_id_in_the_key_set_address() {
    let server = TestServer::seeded(&seed()).await;
    let path = format!("/{TENANT}/v2.0/.well-known/openid-configuration?appid=a%26b");
    let document = server.client.get(&path).await.json();
    assert_eq!(
        document["jwks_uri"],
        format!("{}/{TENANT}/discovery/v2.0/keys?appid=a%26b", server.base)
    );
}

#[tokio::test]
async fn unknown_tenant_is_reported_with_the_error_of_the_real_service() {
    let server = TestServer::seeded(&seed()).await;
    for tenant in ["99999999-bbbb-4ccc-8ddd-eeeeeeeeeeee", "beta.test"] {
        let path = format!("/{tenant}/discovery/v2.0/keys");
        let answer = server.client.get(&path).await;
        assert_refused(&answer, "invalid_tenant", 90002);
        assert_eq!(answer.header("cache-control"), Some("private"));
        assert_eq!(answer.header("x-ms-clientdata"), None);
    }
}

#[tokio::test]
async fn key_set_publishes_two_keys_without_an_algorithm() {
    let server = TestServer::seeded(&seed()).await;
    let path = format!("/{TENANT}/discovery/v2.0/keys");
    let answer = server.client.get(&path).await;
    let set = answer.json();
    let keys = set["keys"].as_array().expect("the set has keys");
    let value = |key: usize, name: &str| {
        keys[key][name]
            .as_str()
            .unwrap_or_else(|| panic!("{name} is text"))
            .to_owned()
    };
    let expected = [0, 1].map(|key| {
        let [id, modulus, certificate] = ["kid", "n", "x5c"].map(|name| match name {
            "x5c" => keys[key]["x5c"][0]
                .as_str()
                .expect("there is a certificate")
                .to_owned(),
            _ => value(key, name),
        });
        assert_eq!(modulus.len(), 342);
        format!(
            r#"{{"kty":"RSA","use":"sig","kid":"{id}","x5t":"{id}","n":"{modulus}","e":"AQAB","x5c":["{certificate}"],"cloud_instance_name":"microsoftonline.com","issuer":"{}/{TENANT}/v2.0"}}"#,
            server.base
        )
    });
    assert_ne!(value(0, "kid"), value(1, "kid"));
    assert_eq!(
        answer.text,
        format!(r#"{{"keys":[{}]}}"#, expected.join(","))
    );
}

#[tokio::test]
async fn malformed_or_repeated_parameter_of_a_metadata_endpoint_is_an_error() {
    let server = TestServer::seeded(&seed()).await;
    for path in [
        "v2.0/.well-known/openid-configuration",
        "discovery/v2.0/keys",
    ] {
        for query in ["appid=a&appid=b", "appid=%zz"] {
            let path = format!("/{TENANT}/{path}?{query}");
            let answer = server.client.get(&path).await;
            assert_eq!(answer.json()["error"], "invalid_grant", "{path}");
            assert_refused(&answer, "invalid_grant", 9_002_313);
        }
    }
}

#[tokio::test]
async fn instance_discovery_lists_the_own_host_first() {
    let server = TestServer::seeded(&seed()).await;
    let path = format!(
        "/common/discovery/instance?api-version=1.1&authorization_endpoint={}/{TENANT}/oauth2/v2.0/authorize",
        server.base
    );
    let document = server.client.get(&path).await.json();
    assert_eq!(
        document["tenant_discovery_endpoint"],
        format!(
            "{}/{TENANT}/v2.0/.well-known/openid-configuration",
            server.base
        )
    );
    assert_eq!(document["api-version"], "1.1");
    let clouds = document["metadata"].as_array().expect("there are clouds");
    assert_eq!(clouds.len(), 6);
    assert_eq!(
        clouds[0],
        json!({"preferred_network": "localhost", "preferred_cache": "localhost", "aliases": ["localhost"]})
    );
}

#[tokio::test]
async fn instance_discovery_in_the_place_of_the_real_host_adds_no_entry() {
    let config = Config::default().with_base_url(
        "https://login.microsoftonline.com"
            .parse()
            .expect("the URL is valid"),
    );
    let server = TestServer::start(config).await;
    let path = "/common/discovery/instance?api-version=1.0&authorization_endpoint=https://login.windows.net/common/oauth2/v2.0/authorize";
    let document = server.client.get(path).await.json();
    assert_eq!(document["metadata"].as_array().map(Vec::len), Some(5));
    assert_eq!(
        document["tenant_discovery_endpoint"],
        "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration"
    );
}

#[tokio::test]
async fn instance_discovery_refuses_unknown_hosts_and_versions() {
    let server = TestServer::seeded(&seed()).await;
    let known = "authorization_endpoint=https://login.microsoftonline.com/common";
    for (query, error, code) in [
        (
            "api-version=1.1&authorization_endpoint=https://other.example/common".to_owned(),
            "invalid_instance",
            Some(50049),
        ),
        (
            "api-version=1.1".to_owned(),
            "invalid_request",
            Some(900_144),
        ),
        (format!("api-version=2.0&{known}"), "invalid_request", None),
        (known.to_owned(), "invalid_request", None),
        (
            format!("api-version=1.1&{known}&{known}"),
            "invalid_grant",
            Some(9_002_313),
        ),
    ] {
        let path = format!("/common/discovery/instance?{query}");
        let answer = server.client.get(&path).await;
        if let Some(code) = code {
            assert_refused(&answer, error, code);
            continue;
        }
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{query}");
        assert_eq!(answer.json()["error"], error, "{query}");
        assert_eq!(answer.json()["error_codes"], json!([]), "{query}");
    }
}

#[tokio::test]
async fn endpoints_that_are_not_emulated_name_their_path() {
    let server = TestServer::seeded(&seed()).await;
    for path in [
        format!("/{TENANT}/oauth2/token"),
        format!("/{TENANT}/oauth2/v2.0/devicecode"),
        "/common/v2.0/.well-known/openid-configuration".to_owned(),
        "/organizations/discovery/v2.0/keys".to_owned(),
        format!("/{TENANT}/saml2/x"),
        format!("/{TENANT}/users/{TENANT}/getMemberObjects"),
    ] {
        let answer = server.client.get(&path).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{path}");
        let error = answer.json();
        assert_eq!(error["error"], "invalid_request");
        assert_eq!(error["error_codes"], json!([]));
        assert_eq!(error.get("error_uri"), None);
        let text = error["error_description"]
            .as_str()
            .expect("there is a text");
        assert!(
            text.starts_with(&format!(
                "fakedoor does not emulate path '{path}'. Trace ID: "
            )),
            "{text}"
        );
    }
}

#[tokio::test]
async fn unknown_paths_and_methods_get_an_empty_error_and_use_up_no_fault() {
    let server = TestServer::seeded(&seed()).await;
    let unknown = server.client.get(&format!("/{TENANT}/nothing")).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    let path = format!("/{TENANT}/discovery/v2.0/keys");
    let faults = format!("/tenants/{TENANT}/faults");
    let fault = json!({"match": {"endpoint": "keys"}, "outcome": {"status": 500}});
    server.client.control(Method::POST, &faults, &fault).await;
    for method in [Method::POST, Method::HEAD] {
        let refused = server.client.send(method, &path, &[], "").await;
        assert_eq!(refused.status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(refused.header("allow"), Some("GET, OPTIONS"));
    }
    let preflight = server.client.send(Method::OPTIONS, &path, &[], "").await;
    assert_eq!((preflight.status, &*preflight.text), (StatusCode::OK, ""));
    for (name, value) in [("origin", "*"), ("methods", "GET, OPTIONS")] {
        let name = format!("access-control-allow-{name}");
        assert_eq!(preflight.header(&name), Some(value), "{name}");
    }
    let after = server.client.get(&path).await;
    assert_eq!(after.status, StatusCode::INTERNAL_SERVER_ERROR);
    let long = server.client.get(&format!("/{}", "a".repeat(9000))).await;
    assert_eq!(long.status, StatusCode::URI_TOO_LONG);
    assert_eq!(server.client.get(&path).await.status, StatusCode::OK);
}

#[tokio::test]
async fn only_a_host_other_than_localhost_makes_browsers_keep_to_https() {
    let always = Some("max-age=31536000; includeSubDomains");
    let of_graph = Some("max-age=31536000");
    for (base_url, graph_url, expected) in [
        (
            "https://localhost:8443",
            "https://localhost:8443",
            [None; 2],
        ),
        ("https://entra.localhost", "https://graph.test", [None; 2]),
        (
            "https://entra.test:8443",
            "https://graph.localhost",
            [None; 2],
        ),
        (
            "https://entra.test:8443",
            "https://graph.test",
            [always, of_graph],
        ),
        (
            "https://notlocalhost:8443",
            "https://graph.test",
            [always, of_graph],
        ),
    ] {
        let config = Config::default()
            .with_seed(seed().to_string().into_bytes())
            .with_base_url(base_url.parse().expect("the URL is valid"))
            .with_graph_base_url(graph_url.parse().expect("the URL is valid"));
        let server = TestServer::start(config).await;
        let keys = format!("/{TENANT}/discovery/v2.0/keys");
        for (path, expected) in [keys.as_str(), "/v1.0/me"].into_iter().zip(expected) {
            let answer = server.client.get(path).await;
            let header = answer.header("strict-transport-security");
            assert_eq!(header, expected, "{base_url} {graph_url} {path}");
        }
    }
}
