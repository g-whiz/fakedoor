use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512, RSA_PSS_SHA256, RSA_PSS_SHA384,
    RSA_PSS_SHA512, RsaKeyPair,
};
use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use hyper::{Method, StatusCode};
use rcgen::{CertificateParams, KeyPair, PKCS_RSA_SHA256, RsaKeySize};
use serde_json::{Value, json};

use crate::support::{Answer, CLIENT, Client, SECRET, TENANT, TestServer, seed};

const HOUR: u64 = 3600;
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after 1970")
        .as_secs()
}

/// A self-signed certificate with its private key.
struct Certificate {
    key: RsaKeyPair,
    pem: String,
    der: Vec<u8>,
}

impl Certificate {
    /// Creates a certificate that is valid from now for one hour.
    fn valid() -> Self {
        Self::between(now(), now() + HOUR)
    }

    fn between(start: u64, end: u64) -> Self {
        let pair = KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_2048)
            .expect("the key can be generated");
        let mut params = CertificateParams::default();
        params.not_before = (UNIX_EPOCH + Duration::from_secs(start)).into();
        params.not_after = (UNIX_EPOCH + Duration::from_secs(end)).into();
        let certificate = params.self_signed(&pair).expect("the key can sign");
        Self {
            key: RsaKeyPair::from_pkcs8(&pair.serialize_der()).expect("the key is RSA"),
            pem: certificate.pem(),
            der: certificate.der().to_vec(),
        }
    }

    fn sha1(&self) -> Vec<u8> {
        let hash = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &self.der);
        hash.as_ref().to_vec()
    }

    fn sha256(&self) -> Vec<u8> {
        digest::digest(&digest::SHA256, &self.der).as_ref().to_vec()
    }

    fn x5t(&self) -> String {
        BASE64_URL_SAFE_NO_PAD.encode(self.sha1())
    }

    fn sign(&self, header: &Value, claims: &Value) -> String {
        let encode = |part: &Value| BASE64_URL_SAFE_NO_PAD.encode(part.to_string());
        let signed = format!("{}.{}", encode(header), encode(claims));
        let algorithm = match header["alg"].as_str() {
            Some("RS384") => &RSA_PKCS1_SHA384,
            Some("RS512") => &RSA_PKCS1_SHA512,
            Some("PS256") => &RSA_PSS_SHA256,
            Some("PS384") => &RSA_PSS_SHA384,
            Some("PS512") => &RSA_PSS_SHA512,
            _ => &RSA_PKCS1_SHA256,
        };
        let mut signature = vec![0; self.key.public_modulus_len()];
        self.key
            .sign(
                algorithm,
                &SystemRandom::new(),
                signed.as_bytes(),
                &mut signature,
            )
            .expect("the key can sign");
        format!("{signed}.{}", BASE64_URL_SAFE_NO_PAD.encode(signature))
    }
}

/// The usual seed, in which the client has `credentials` and no secret.
async fn server_with(credentials: Value) -> TestServer {
    let mut seed = seed();
    let client = &mut seed["tenants"][0]["applications"][0];
    client["passwordCredentials"] = json!([]);
    client["keyCredentials"] = credentials;
    TestServer::seeded(&seed).await
}

fn claims(server: &TestServer) -> Value {
    json!({
        "aud": format!("{}/{TENANT}/oauth2/v2.0/token", server.base),
        "iss": CLIENT,
        "sub": CLIENT,
        "exp": now() + 600,
    })
}

fn request(assertion: &str) -> String {
    format!(
        "grant_type=client_credentials&client_id={CLIENT}&client_assertion_type={ASSERTION_TYPE}&client_assertion={assertion}&scope=api://orders/.default"
    )
}

async fn send(client: &Client, assertion: &str) -> Answer {
    client.token(TENANT, &request(assertion)).await
}

fn error_codes(answer: &Answer) -> Value {
    answer.json()["error_codes"].clone()
}

#[tokio::test]
async fn each_certificate_authenticates_with_every_algorithm_and_form_of_thumbprint() {
    let [first, second] = [Certificate::valid(), Certificate::valid()];
    let server = server_with(json!([
        {"key": format!("Bag Attributes\n    localKeyID: 01\n{}# end\n", first.pem), "endDateTime": null},
        {"key": BASE64_STANDARD.encode(&second.der), "endDateTime": "9999-01-01T00:00:00Z"},
    ]))
    .await;
    for certificate in [&first, &second] {
        let sha256 = certificate.sha256();
        for header in [
            json!({"alg": "RS256", "x5t": certificate.x5t()}),
            json!({"alg": "RS384", "x5t": BASE64_STANDARD.encode(certificate.sha1())}),
            json!({"alg": "RS512", "x5t#S256": BASE64_URL_SAFE_NO_PAD.encode(&sha256)}),
            json!({"alg": "PS256", "x5t#S256": BASE64_STANDARD.encode(&sha256), "kid": "any"}),
            json!({"alg": "PS384", "kid": certificate.x5t()}),
            json!({"alg": "PS512", "kid": BASE64_STANDARD.encode(&sha256), "x5c": ["any"]}),
        ] {
            let assertion = certificate.sign(&header, &claims(&server));
            let answer = send(&server.client, &assertion).await;
            assert_eq!(answer.status, StatusCode::OK, "{header}: {}", answer.text);
        }
    }
}

#[tokio::test]
async fn token_names_the_certificate_as_the_method_and_an_assertion_works_twice() {
    let certificate = Certificate::valid();
    let server = server_with(json!([{"key": certificate.pem}])).await;
    let mut claims = claims(&server);
    claims["aud"] = json!(format!("{}/alpha.test/oauth2/v2.0/token", server.base));
    claims["nbf"] = json!(now() + 200);
    claims["jti"] = json!("same");
    let header = json!({"alg": "RS256", "x5t": certificate.x5t()});
    let assertion = certificate.sign(&header, &claims);
    for (scope, claim) in [
        ("api://orders", "azpacr"),
        ("https://graph.microsoft.com", "appidacr"),
    ] {
        let body = request(&assertion).replace("api://orders", scope);
        let answer = server.client.token(TENANT, &body).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
        let token = answer.json()["access_token"].to_string();
        let payload = token.split('.').nth(1).expect("a token has three parts");
        let payload = BASE64_URL_SAFE_NO_PAD.decode(payload).expect("base64url");
        let payload: Value = serde_json::from_slice(&payload).expect("JSON");
        assert_eq!(payload[claim], "2");
    }
}

#[tokio::test]
async fn each_fault_of_an_assertion_gives_its_own_code_and_the_first_check_wins() {
    let [certificate, other] = [Certificate::valid(), Certificate::valid()];
    let server = server_with(json!([{"key": certificate.pem}])).await;
    let valid_claims = claims(&server);
    let header = json!({"alg": "RS256", "x5t": certificate.x5t()});
    let bad_claims = json!({"iss": "x", "aud": "x", "exp": 1});
    let changed = |name: &str, value: Value| {
        let mut claims = valid_claims.clone();
        claims[name] = value;
        certificate.sign(&header, &claims)
    };
    let two_thumbprints = json!({
        "alg": "RS256",
        "x5t": certificate.x5t(),
        "x5t#S256": BASE64_STANDARD.encode(other.sha256()),
    });
    for (case, assertion, code) in [
        ("no JWT", "x.y".to_owned(), 50027),
        (
            "claims that are no object",
            certificate.sign(&header, &json!([])),
            50027,
        ),
        (
            "an algorithm without a private key",
            certificate.sign(&json!({"alg": "HS256"}), &bad_claims),
            5_002_738,
        ),
        (
            "no thumbprint",
            certificate.sign(&json!({"alg": "RS256"}), &bad_claims),
            5_002_723,
        ),
        (
            "the key of another certificate",
            other.sign(&header, &bad_claims),
            700_027,
        ),
        (
            "a certificate that is not registered",
            other.sign(&json!({"alg": "RS256", "x5t": other.x5t()}), &valid_claims),
            700_027,
        ),
        (
            "thumbprints of two certificates",
            certificate.sign(&two_thumbprints, &valid_claims),
            700_027,
        ),
        ("another issuer", changed("iss", json!("x")), 700_021),
        (
            "another subject, which comes before the audience",
            certificate.sign(&header, &json!({"iss": CLIENT, "aud": "x"})),
            700_021,
        ),
        (
            "the issuer as the audience",
            changed("aud", json!(format!("{}/{TENANT}/v2.0", server.base))),
            700_023,
        ),
        (
            "the shared address as the audience",
            changed(
                "aud",
                json!(format!("{}/common/oauth2/v2.0/token", server.base)),
            ),
            700_023,
        ),
        (
            "an array as the audience",
            changed("aud", json!([valid_claims["aud"]])),
            700_023,
        ),
        ("no expiry", changed("exp", Value::Null), 700_024),
        (
            "a start in the future",
            changed("nbf", json!(now() + 400)),
            700_024,
        ),
    ] {
        let answer = send(&server.client, &assertion).await;
        assert_eq!(error_codes(&answer), json!([code]), "{case}");
        let (status, error) = if code == 50027 {
            (StatusCode::BAD_REQUEST, "invalid_request")
        } else {
            (StatusCode::UNAUTHORIZED, "invalid_client")
        };
        assert_eq!(answer.status, status, "{case}");
        assert_eq!(answer.json()["error"], error, "{case}");
    }
}

#[tokio::test]
async fn parameters_around_an_assertion_have_their_own_codes() {
    let certificate = Certificate::valid();
    let server = server_with(json!([{"key": certificate.pem}])).await;
    let header = json!({"alg": "RS256", "x5t": certificate.x5t()});
    let valid = request(&certificate.sign(&header, &claims(&server)));
    for (body, code) in [
        (valid.replace("jwt-bearer", "saml2-bearer"), 90023),
        (
            valid.replace("client_assertion=", "client_assertion=&x="),
            7_000_216,
        ),
        (
            format!(
                "grant_type=client_credentials&client_id={CLIENT}&client_secret={SECRET}&scope=x"
            ),
            7_000_215,
        ),
    ] {
        let answer = server.client.token(TENANT, &body).await;
        assert_eq!(error_codes(&answer), json!([code]), "{}", answer.text);
    }
}

#[tokio::test]
async fn expired_assertion_error_names_the_times_that_it_can_read() {
    let certificate = Certificate::valid();
    let server = server_with(json!([{"key": certificate.pem}])).await;
    let header = json!({"alg": "RS256", "x5t": certificate.x5t()});
    for (not_before, expiry, expected) in [
        (
            json!(1_700_000_000),
            json!(1_700_000_600.5),
            "from 2023-11-14T22:13:20Z, expiry time of assertion 2023-11-14T22:23:20Z. Review",
        ),
        (
            json!("soon"),
            Value::Null,
            "from unknown, expiry time of assertion unknown. Review",
        ),
    ] {
        let mut claims = claims(&server);
        claims["nbf"] = not_before;
        claims["exp"] = expiry;
        let answer = send(&server.client, &certificate.sign(&header, &claims)).await;
        assert_eq!(error_codes(&answer), json!([700_024]));
        assert!(answer.text.contains(expected), "{}", answer.text);
    }
}

#[tokio::test]
async fn assertion_that_requires_an_extension_is_refused() {
    let certificate = Certificate::valid();
    let server = server_with(json!([{"key": certificate.pem}])).await;
    let header = json!({"alg": "RS256", "x5t": certificate.x5t(), "crit": ["exp"], "exp": 1});
    let answer = send(&server.client, &certificate.sign(&header, &claims(&server))).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    let expected = "fakedoor does not emulate client_assertion with the header crit";
    assert!(answer.text.contains(expected), "{}", answer.text);
}

#[tokio::test]
async fn assertion_can_end_at_any_time_in_the_future() {
    let certificate = Certificate::valid();
    let server = server_with(json!([{"key": certificate.pem}])).await;
    let header = json!({"alg": "RS256", "x5t": certificate.x5t()});
    for expiry in [json!((now() + 600) * 1000), json!(1e300)] {
        let mut claims = claims(&server);
        claims["exp"] = expiry;
        let answer = send(&server.client, &certificate.sign(&header, &claims)).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    }
}

#[tokio::test]
async fn certificate_or_credential_that_is_out_of_date_is_refused() {
    let day = 24 * HOUR;
    let expired = Certificate::between(now() - 2 * day, now() - day);
    let future = Certificate::between(now() + day, now() + 2 * day);
    let ended = Certificate::valid();
    let server = server_with(json!([
        {"key": expired.pem},
        {"key": future.pem},
        {"key": ended.pem, "endDateTime": "2026-01-01T00:00:00Z"},
    ]))
    .await;
    for certificate in [expired, future, ended] {
        let header = json!({"alg": "RS256", "x5t": certificate.x5t()});
        let assertion = certificate.sign(&header, &claims(&server));
        let answer = send(&server.client, &assertion).await;
        assert_eq!(error_codes(&answer), json!([700_027]));
    }
}

#[tokio::test]
async fn emulated_clock_has_no_effect_on_an_assertion_or_its_certificate() {
    let certificate = Certificate::valid();
    let server = server_with(json!([{"key": certificate.pem}])).await;
    let path = format!("/tenants/{TENANT}/clock/advance");
    let advance = json!({"seconds": 24 * HOUR});
    let advanced = server.client.control(Method::POST, &path, &advance).await;
    assert_eq!(advanced.status, StatusCode::OK);
    let header = json!({"alg": "RS256", "x5t": certificate.x5t()});
    let assertion = certificate.sign(&header, &claims(&server));
    let answer = send(&server.client, &assertion).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
}

#[tokio::test]
async fn control_api_shows_thumbprints_and_replaces_certificates() {
    let [first, second] = [Certificate::valid(), Certificate::valid()];
    let server = server_with(json!([{"key": first.pem}])).await;
    let path = format!("/tenants/{TENANT}/applications/{CLIENT}");
    let change =
        json!({"keyCredentials": [{"key": second.pem, "endDateTime": "2030-01-01T00:00:00Z"}]});
    let changed = server.client.control(Method::PATCH, &path, &change).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.text);
    let shown = server.client.get(&format!("/_fakedoor/v1{path}")).await;
    for answer in [changed, shown] {
        assert_eq!(
            answer.json()["keyCredentials"],
            json!([{
                "x5t": second.x5t(),
                "x5t#S256": BASE64_URL_SAFE_NO_PAD.encode(second.sha256()),
                "endDateTime": "2030-01-01T00:00:00Z",
            }])
        );
    }
    let cleared = json!({"keyCredentials": null});
    let answer = server.client.control(Method::PATCH, &path, &cleared).await;
    assert_eq!(answer.json()["keyCredentials"], json!([]));
}

#[tokio::test]
async fn text_that_is_no_usable_certificate_is_refused_without_repeating_it() {
    let server = TestServer::seeded(&seed()).await;
    let certificate = Certificate::valid();
    let elliptic = KeyPair::generate().expect("the key can be generated");
    let of_elliptic_key = CertificateParams::default()
        .self_signed(&elliptic)
        .expect("the key can sign");
    let path = format!("/tenants/{TENANT}/applications");
    let one = "expected one X.509 certificate, as PEM text or as DER in base64";
    for (credentials, status, message) in [
        (
            json!([{"key": elliptic.serialize_pem()}]),
            400,
            format!("keyCredentials[0].key: {one}"),
        ),
        (
            json!([{"key": format!("{}{}", certificate.pem, certificate.pem)}]),
            400,
            format!("keyCredentials[0].key: {one}"),
        ),
        (
            json!([{"key": format!("{}{}", certificate.pem, elliptic.serialize_pem())}]),
            400,
            format!("keyCredentials[0].key: {one}"),
        ),
        (
            json!([{"key": of_elliptic_key.pem()}]),
            400,
            "keyCredentials[0].key: expected a certificate with a key of 2048 to 8192 bits and the type rsaEncryption"
                .to_owned(),
        ),
        (
            json!([{"key": certificate.pem}, {"key": certificate.pem}]),
            409,
            "keyCredentials[1].key: the certificate appears twice".to_owned(),
        ),
        (
            json!([{"endDateTime": null}]),
            400,
            "keyCredentials[0]: missing field `key`".to_owned(),
        ),
    ] {
        let application = json!({"keyCredentials": credentials});
        let answer = server
            .client
            .control(Method::POST, &path, &application)
            .await;
        assert_eq!(answer.status.as_u16(), status, "{}", answer.text);
        assert_eq!(answer.json()["error"]["message"], message);
    }
}
