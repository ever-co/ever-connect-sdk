//! The behaviour items of the client against a recording local server: the egress guard, no
//! redirects, the token lifecycle (one retry on 401, none on `credential_revoked`), the headers,
//! refusals before any I/O, 304, problem mapping, timeouts and body limits.
#![cfg(feature = "client")]
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ever_connect_sdk::client::{
    Answer, CallInput, ClientOptions, Error, EverPlatformClient, SDK_VERSION,
};
use ever_connect_sdk::keys::Ed25519Signer;
use ever_connect_sdk::stats::SignedStatsReport;
use serde_json::json;
use support::{Recorded, Reply, Server};

const INSTANCE: &str = "01JNE7V9J03J6XQ2WN8H0Z88R5";
const LINK: &str = "01JHGF4PAY0P5JJ7J2A56VSRZM";
const TOKEN: &str = "evit_secret-token-value-0003";

fn options(url: &str) -> ClientOptions {
    let mut o = ClientOptions::new(url, "gauzy", "1.2.3");
    o.signer = Some(Arc::new(Ed25519Signer::from_seed(&[11; 32])));
    o.registry_instance_id = Some(Arc::new(|| Some(INSTANCE.to_owned())));
    o.root_keys_file = None;
    o
}

/// A platform that issues tokens and answers everything else with `answer`.
fn platform(answer: impl Fn(&Recorded) -> Reply + Send + Sync + 'static) -> Server {
    Server::start(move |r| {
        if r.path == "/v1/instances/token" {
            Reply::json(
                200,
                &json!({"access_token": TOKEN, "token_type": "Bearer", "expires_in": 3600}),
            )
        } else {
            answer(r)
        }
    })
}

fn paths(server: &Server) -> Vec<String> {
    server.calls().into_iter().map(|c| c.path).collect()
}

#[tokio::test]
async fn http_is_refused_unless_the_host_is_local() {
    let error = EverPlatformClient::new(ClientOptions::new("http://api.ever.test", "gauzy", "1"))
        .unwrap_err();
    assert_eq!(
        error,
        Error::EgressRefused {
            code: "insecure_base_url"
        }
    );
    for ok in [
        "http://localhost:8080",
        "http://127.0.0.1",
        "http://10.1.2.3",
        "http://172.20.0.1",
        "http://192.168.1.1",
        "http://mock.localhost",
        "http://[::1]:9",
        "https://api.ever.test",
    ] {
        assert!(
            EverPlatformClient::new(ClientOptions::new(ok, "gauzy", "1")).is_ok(),
            "{ok}"
        );
    }
    assert!(
        EverPlatformClient::new(ClientOptions::new("http://172.32.0.1", "gauzy", "1")).is_err()
    );
    assert!(
        EverPlatformClient::new(ClientOptions::new("https://api.ever.test", "nobody", "1"))
            .is_err()
    );
}

#[tokio::test]
async fn a_path_parameter_cannot_leave_the_operation_path() {
    let server = platform(|_| Reply::empty(204));
    let client = EverPlatformClient::new(options(&server.url)).unwrap();
    client
        .call(
            "instanceUnlinkTenantLink",
            CallInput {
                path: vec![("link", "../../../v1/other")],
                ..CallInput::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        paths(&server).last().unwrap(),
        "/v1/instances/me/tenant-links/..%2F..%2F..%2Fv1%2Fother"
    );
}

#[tokio::test]
async fn a_redirect_is_not_followed() {
    let server = platform(|_| Reply::empty(302).header("location", "https://elsewhere.test/"));
    let client = EverPlatformClient::new(options(&server.url)).unwrap();
    assert_eq!(
        client.legal().await.unwrap_err(),
        Error::EgressRefused { code: "redirect" }
    );
    assert_eq!(
        client.integrations().await.unwrap_err(),
        Error::EgressRefused { code: "redirect" }
    );
    // The legal texts once; the token, then the integrations once: no second request anywhere.
    assert_eq!(
        paths(&server),
        [
            "/v1/connect/legal",
            "/v1/instances/token",
            "/v1/instances/me/integrations"
        ]
    );
}

#[tokio::test]
async fn the_token_is_lazy_and_bound_to_the_registry_id() {
    let server = platform(|_| Reply::json(200, &json!({"instance": {}})));
    let client = EverPlatformClient::new(options(&server.url)).unwrap();
    assert!(server.calls().is_empty());
    client.integrations().await.unwrap();
    client.integrations().await.unwrap();
    let calls = server.calls();
    assert_eq!(
        paths(&server),
        [
            "/v1/instances/token",
            "/v1/instances/me/integrations",
            "/v1/instances/me/integrations"
        ]
    );
    let body: serde_json::Value = serde_json::from_slice(&calls[0].body).unwrap();
    assert_eq!(body["grant_type"], "client_credentials");
    let assertion = body["client_assertion"].as_str().unwrap();
    let claims: serde_json::Value = serde_json::from_slice(
        &base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            assertion.split('.').nth(1).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["iss"], INSTANCE);
    assert_eq!(claims["aud"], format!("{}/v1/instances/token", server.url));
    assert_eq!(calls[1].headers["authorization"], format!("Bearer {TOKEN}"));
}

#[tokio::test]
async fn without_a_registry_id_nothing_is_sent() {
    let server = platform(|_| Reply::json(200, &json!({})));
    let mut o = options(&server.url);
    o.registry_instance_id = Some(Arc::new(|| None));
    let client = EverPlatformClient::new(o).unwrap();
    assert_eq!(
        client.integrations().await.unwrap_err(),
        Error::NotConnected
    );
    assert!(server.calls().is_empty());
}

#[tokio::test]
async fn a_401_gets_a_new_token_and_exactly_one_retry() {
    let n = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&n);
    let server = platform(move |_| {
        if seen.fetch_add(1, Ordering::SeqCst) < 2 {
            Reply::json(401, &json!({"code": "unauthenticated"}))
        } else {
            Reply::json(200, &json!({}))
        }
    });
    let client = EverPlatformClient::new(options(&server.url)).unwrap();
    let Error::Problem(p) = client.integrations().await.unwrap_err() else {
        panic!()
    };
    assert_eq!((p.status, p.code.as_str()), (401, "unauthenticated"));
    assert_eq!(
        paths(&server),
        [
            "/v1/instances/token",
            "/v1/instances/me/integrations",
            "/v1/instances/token",
            "/v1/instances/me/integrations"
        ]
    );
}

#[tokio::test]
async fn credential_revoked_is_never_retried() {
    let server = platform(|_| {
        Reply::json(
            401,
            &json!({"code": "credential_revoked", "detail": "credential_revoked: disconnected"}),
        )
    });
    let client = EverPlatformClient::new(options(&server.url)).unwrap();
    let Error::Problem(p) = client.integrations().await.unwrap_err() else {
        panic!()
    };
    assert_eq!(p.code, "credential_revoked");
    assert_eq!(server.calls().len(), 2);
}

/// An App names its own product (`app:<app id>`) in the `User-Agent`; any other name is refused
/// before a request is made.
#[tokio::test]
async fn an_app_names_its_own_product_in_the_user_agent() {
    let server = platform(|_| Reply::json(200, &json!({})));
    let mut app = options(&server.url);
    app.product = format!("app:{INSTANCE}");
    app.product_version = "1.4.0".to_owned();
    let client = EverPlatformClient::new(app).unwrap();
    client
        .heartbeat(&json!({"version": "1.4.0"}))
        .await
        .unwrap();
    assert_eq!(
        server.calls().last().unwrap().headers["user-agent"],
        format!("ever-connect-sdk/{SDK_VERSION} (app:{INSTANCE}/1.4.0)")
    );
    for product in [
        "app:".to_owned(),
        format!("app:{}", INSTANCE.to_lowercase()),
        format!("app:{INSTANCE}0"),
        "app:81JNE7V9J03J6XQ2WN8H0Z88R5".to_owned(),
        "app:01JNE7V9J03J6XQ2WN8H0Z88RU".to_owned(),
        INSTANCE.to_owned(),
        "apps".to_owned(),
    ] {
        let mut refused = options(&server.url);
        refused.product = product.clone();
        assert!(
            matches!(
                EverPlatformClient::new(refused),
                Err(Error::InvalidOptions(_))
            ),
            "{product}"
        );
    }
    assert_eq!(server.calls().len(), 2);
}

#[tokio::test]
async fn headers_conditional_reads_and_link_ids() {
    let server = platform(|r| {
        if r.path.ends_with("/entitlement") {
            Reply::empty(304)
        } else {
            Reply::json(202, &json!({}))
        }
    });
    let client = EverPlatformClient::new(options(&server.url)).unwrap();
    let body = json!({"items": [{"meter_key": "instances.connected", "quantity": 1, "period": "2026-11"}]});
    client.report_usage(LINK, &body, "idem-0001").await.unwrap();
    let usage = server.calls().last().unwrap().clone();
    assert_eq!(
        usage.headers["user-agent"],
        format!("ever-connect-sdk/{SDK_VERSION} (gauzy/1.2.3)")
    );
    assert_eq!(
        usage.headers["accept"],
        "application/json, application/problem+json"
    );
    assert_eq!(usage.headers["x-request-id"].len(), 36);
    assert_eq!(usage.headers["content-type"], "application/json");
    assert_eq!(usage.headers["idempotency-key"], "idem-0001");
    assert_eq!(usage.headers["ever-link-id"], LINK);
    assert!(!usage.headers.contains_key("cookie"));
    assert_eq!(
        client.entitlement(Some(7)).await.unwrap(),
        Answer::NotModified
    );
    assert_eq!(
        server.calls().last().unwrap().headers["if-none-match"],
        "\"7\""
    );
}

#[tokio::test]
async fn refusals_happen_before_any_io() {
    let server = platform(|_| Reply::json(200, &json!({})));
    let client = EverPlatformClient::new(options(&server.url)).unwrap();
    let err = client
        .call("instanceDisconnect", CallInput::default())
        .await
        .unwrap_err();
    assert_eq!(
        err,
        Error::Validation {
            code: "idempotency_key_required",
            errors: Vec::new()
        }
    );
    let err = client
        .heartbeat(&json!({"version": "1.0.0", "surprise": true}))
        .await
        .unwrap_err();
    assert_eq!(
        err,
        Error::Validation {
            code: "invalid_body",
            errors: vec![("/surprise".into(), "unknown_field")]
        }
    );
    let err = client
        .call(
            "instanceGetIntegrations",
            CallInput {
                query: vec![("secret", "x".into())],
                ..CallInput::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_parameter");
    let err = client
        .lookup(
            "not-a-link",
            &json!({"salt_version": 1, "hashes": ["0".repeat(64)]}),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_parameter");
    let big = SignedStatsReport {
        body: vec![b' '; 16_385],
        headers: Vec::new(),
    };
    assert_eq!(
        client.send_stats_report(&big).await.unwrap_err().code(),
        "body_too_large"
    );
    let op = json!({"op": "upsert", "kind": "app", "external_id": "x", "external_version": 1, "data": {"name": "x".repeat(4096)}});
    let huge = json!({"ops": vec![op; 500]});
    assert!(
        client
            .call(
                "instanceMirrorApps",
                CallInput {
                    body: Some(&huge),
                    ..CallInput::default()
                }
            )
            .await
            .is_err()
    );
    assert!(server.calls().is_empty());
}

#[tokio::test]
async fn problems_are_mapped() {
    let server = platform(|r| {
        if r.path == "/v1/connect/legal" {
            Reply::json(429, &json!({"code": "rate_limited", "detail": "rate_limited: slow down", "instance": "req-1", "retry_after_s": 30})).header("retry-after", "12")
        } else {
            Reply {
                status: 502,
                headers: Vec::new(),
                body: b"<html>bad gateway</html>".to_vec(),
                delay_ms: 0,
                streamed: false,
            }
        }
    });
    let client = EverPlatformClient::new(options(&server.url)).unwrap();
    let Error::Problem(p) = client.legal().await.unwrap_err() else {
        panic!()
    };
    assert_eq!(
        (
            p.status,
            p.code.as_str(),
            p.detail.as_deref(),
            p.instance.as_deref(),
            p.retry_after_s
        ),
        (
            429,
            "rate_limited",
            Some("rate_limited: slow down"),
            Some("req-1"),
            Some(12)
        )
    );
    let Error::Problem(p) = client.lookup_salt().await.unwrap_err() else {
        panic!()
    };
    assert_eq!((p.status, p.code.as_str()), (502, "unknown"));
    assert_eq!(p.last_id, None);
}

#[tokio::test]
async fn resync_required_keeps_the_cursor_to_continue_from() {
    const CURSOR: &str = "01JNE7V9J03J6XQ2WN8H0Z88R9.17";
    // The answer of the feed read, chosen by the `after` cursor the test sends.
    let server = platform(|r| {
        let problem = |status: u16, extra: serde_json::Value| {
            let mut body = json!({"type": "about:blank", "title": "Gone", "status": status});
            body.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            Reply::json(status, &body)
        };
        let after = r
            .path
            .split("after=")
            .nth(1)
            .unwrap_or("")
            .split('&')
            .next()
            .unwrap_or("");
        match after {
            "with" => problem(410, json!({"code": "resync_required", "last_id": CURSOR})),
            "missing" => problem(410, json!({"code": "resync_required"})),
            "empty" => problem(410, json!({"code": "resync_required", "last_id": ""})),
            "number" => problem(410, json!({"code": "resync_required", "last_id": 17})),
            "other" => problem(410, json!({"code": "gone", "last_id": CURSOR})),
            _ => problem(404, json!({"code": "resync_required", "last_id": CURSOR})),
        }
    });
    let client = EverPlatformClient::new(options(&server.url)).unwrap();
    let read = |after: &'static str| {
        let client = &client;
        async move {
            match client.events(Some(after), Some(0)).await.unwrap_err() {
                Error::Problem(p) => p,
                other => panic!("{other:?}"),
            }
        }
    };
    let p = read("with").await;
    assert_eq!(
        (p.status, p.code.as_str(), p.last_id.as_deref()),
        (410, "resync_required", Some(CURSOR))
    );
    // No position named, an empty one, or one that is not a string: read the feed from its start.
    for after in ["missing", "empty", "number"] {
        let p = read(after).await;
        assert_eq!(
            (p.code.as_str(), p.last_id),
            ("resync_required", None),
            "{after}"
        );
    }
    // Only `410 resync_required` carries a cursor, even when another problem's body has the member.
    let p = read("other").await;
    assert_eq!((p.status, p.code.as_str(), p.last_id), (410, "gone", None));
    let p = read("elsewhere").await;
    assert_eq!((p.status, p.last_id), (404, None));
}

#[tokio::test]
async fn a_read_past_its_deadline_is_a_timeout() {
    let server = platform(|_| Reply::json(200, &json!({})).delayed(1500));
    let mut o = options(&server.url);
    o.read_timeout = Duration::from_millis(200);
    let client = EverPlatformClient::new(o).unwrap();
    assert_eq!(
        client.legal().await.unwrap_err(),
        Error::Timeout { timeout_ms: 200 }
    );
}

#[tokio::test]
async fn overrides_are_honoured_for_a_local_base_url_only() {
    let mut o = ClientOptions::new("https://api.ever.test", "gauzy", "1");
    o.issuer = Some("https://elsewhere.test".into());
    o.root_keys = vec![ever_connect_sdk::manifest::RootKey {
        kid: "test-root-9".into(),
        x: "A".repeat(43),
        iss: None,
    }];
    o.root_keys_file = None;
    let client = EverPlatformClient::new(o).unwrap();
    assert_eq!(client.issuer(), "https://api.ever.test");
    assert!(!client.root_keys().iter().any(|k| k.kid == "test-root-9"));
    let mut o = ClientOptions::new("http://127.0.0.1:4010", "gauzy", "1");
    o.issuer = Some("https://mock-platform.test".into());
    o.root_keys = vec![ever_connect_sdk::manifest::RootKey {
        kid: "test-root-9".into(),
        x: "A".repeat(43),
        iss: None,
    }];
    o.root_keys_file = None;
    let client = EverPlatformClient::new(o).unwrap();
    assert_eq!(client.issuer(), "https://mock-platform.test");
    assert!(client.root_keys().iter().any(|k| k.kid == "test-root-9"));
}

#[tokio::test]
async fn an_answer_over_the_limit_is_refused_by_its_length_or_while_it_is_read() {
    let limit = 4 * 1024 * 1024;
    for streamed in [false, true] {
        let server = platform(move |_| Reply::bytes(vec![b' '; limit + 1], streamed));
        let client = EverPlatformClient::new(options(&server.url)).unwrap();
        assert_eq!(
            client.legal().await.unwrap_err(),
            Error::ResponseTooLarge { limit_bytes: limit },
            "streamed: {streamed}"
        );
    }
    let server = platform(|_| Reply::json(200, &json!({"documents": []})));
    let client = EverPlatformClient::new(options(&server.url)).unwrap();
    assert!(client.legal().await.is_ok());
}

mod refreshing {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, Ordering};

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::{Signer as _, SigningKey};
    use ever_connect_sdk::client::{Error, EverPlatformClient};
    use ever_connect_sdk::entitlement::EntitlementErrorCode;
    use ever_connect_sdk::keyset::KeySet;
    use ever_connect_sdk::manifest::{RootKey, VerifyKeyManifestOptions, keys_sha256};
    use serde_json::{Value, json};
    use sha2::{Digest as _, Sha256};

    use super::{Reply, options, platform};

    pub(super) const ISSUER: &str = "https://mock-platform.test";

    pub(super) fn fixtures() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts/fixtures")
    }
    pub(super) fn fixture(p: &str) -> Value {
        serde_json::from_slice(&std::fs::read(fixtures().join(p)).unwrap()).unwrap()
    }

    /// The fixture manifest without `test-entitlement-2`, signed by the TEST root 100 s earlier.
    fn older_manifest_without_ent_2() -> Value {
        manifest_signed_at(1_793_613_600 - 100, Some("test-entitlement-2"))
    }

    /// The fixture manifest's keys (without `without`), signed by the TEST root at `iat`.
    pub(super) fn manifest_signed_at(iat: i64, without: Option<&str>) -> Value {
        let valid = fixture("keys/manifest.valid.json");
        let keys = Value::Array(
            valid["keys"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|k| without.is_none_or(|kid| k["kid"] != kid))
                .cloned()
                .collect(),
        );
        let payload = json!({"iss": ISSUER, "iat": iat, "exp": iat + 2_592_000, "keys_sha256": keys_sha256(&keys).unwrap(), "root_kid": "test-root-1"});
        let header = json!({"alg": "EdDSA", "kid": "test-root-1", "typ": "ever-key-manifest+jwt"});
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(payload.to_string())
        );
        let seed: [u8; 32] = Sha256::digest("ever-connect-sdk/test-root/1").into();
        let signature = SigningKey::from_bytes(&seed).sign(input.as_bytes());
        json!({"manifest": format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes())), "keys": keys})
    }

    pub(super) fn case(name: &str) -> String {
        fixture("entitlement/structured.json")["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap()["jws"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    #[tokio::test]
    async fn an_unknown_kid_refreshes_the_key_set_once_and_verifies_again() {
        let now = Arc::new(AtomicI64::new(1_793_613_600));
        let server = platform(|r| {
            assert_eq!(r.path, "/.well-known/ever-keys.json");
            Reply::json(200, &fixture("keys/manifest.valid.json"))
        });
        let mut o = options(&server.url);
        o.issuer = Some(ISSUER.into());
        o.root_keys_file = Some(fixtures().join("keys/roots.json"));
        let clock = Arc::clone(&now);
        o.clock = Some(Arc::new(move || clock.load(Ordering::SeqCst)));
        let client = EverPlatformClient::new(o).unwrap();
        let roots: Vec<RootKey> = fixture("keys/roots.json")["keys"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(RootKey::from_jwk)
            .collect();
        let before = KeySet::verify(
            &older_manifest_without_ent_2(),
            &VerifyKeyManifestOptions {
                issuer: ISSUER,
                unsafe_root_keys: Some(&roots),
                now: Some(now.load(Ordering::SeqCst)),
            },
        )
        .unwrap();
        let document = case("baseline/re-signed-ent-2");

        // Inside 10 minutes of the fetch the set is not fetched again: the unknown id is final.
        now.fetch_add(60, Ordering::SeqCst);
        let Err(Error::Entitlement(e)) = client
            .verify_entitlement_refreshing(&document, &before, None, None)
            .await
        else {
            panic!()
        };
        assert_eq!(e.code, EntitlementErrorCode::UnknownKid);
        assert!(server.calls().is_empty());

        now.fetch_add(541, Ordering::SeqCst);
        let (verified, next) = client
            .verify_entitlement_refreshing(&document, &before, None, None)
            .await
            .unwrap();
        assert_eq!(verified.kid, "test-entitlement-2");
        let next = next.unwrap();
        assert!(next.has("test-entitlement-2"));
        assert_eq!(server.calls().len(), 1);

        // A key id the refreshed set does not list either: final, no second fetch.
        now.fetch_add(60, Ordering::SeqCst);
        let Err(Error::Entitlement(e)) = client
            .verify_entitlement_refreshing(&case("keys/attacker-own-kid"), &next, None, None)
            .await
        else {
            panic!()
        };
        assert_eq!(e.code, EntitlementErrorCode::UnknownKid);
        assert_eq!(server.calls().len(), 1);
    }
}

mod manifest_expiry {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, Ordering};

    use ever_connect_sdk::client::{Error, EverPlatformClient};
    use ever_connect_sdk::entitlement::{EntitlementErrorCode, EntitlementStatus};
    use ever_connect_sdk::keyset::KeySet;
    use ever_connect_sdk::manifest::{RootKey, VerifyKeyManifestOptions};

    use super::refreshing::{ISSUER, case, fixture, fixtures, manifest_signed_at};
    use super::{Reply, options, platform};

    #[tokio::test]
    async fn an_expired_manifest_is_refreshed_and_the_document_verified_again() {
        const NOW: i64 = 1_793_613_600;
        // A manifest that expires 50 s after NOW; the server serves the fixture manifest (iat NOW).
        let older = manifest_signed_at(NOW - 2_592_000 + 50, None);
        let now = Arc::new(AtomicI64::new(NOW + 60));
        let server = platform(|_| Reply::json(200, &fixture("keys/manifest.valid.json")));
        let mut o = options(&server.url);
        o.issuer = Some(ISSUER.into());
        o.root_keys_file = Some(fixtures().join("keys/roots.json"));
        let clock = Arc::clone(&now);
        o.clock = Some(Arc::new(move || clock.load(Ordering::SeqCst)));
        let client = EverPlatformClient::new(o).unwrap();
        let roots: Vec<RootKey> = fixture("keys/roots.json")["keys"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(RootKey::from_jwk)
            .collect();
        let before = KeySet::verify(
            &older,
            &VerifyKeyManifestOptions {
                issuer: ISSUER,
                unsafe_root_keys: Some(&roots),
                now: Some(NOW - 10),
            },
        )
        .unwrap();
        let document = case("baseline/instance");
        let Err(Error::Entitlement(e)) = client.verify_entitlement(&document, &before, None, None)
        else {
            panic!()
        };
        assert_eq!(e.code, EntitlementErrorCode::ManifestExpired);
        let (verified, next) = client
            .verify_entitlement_refreshing(&document, &before, None, None)
            .await
            .unwrap();
        assert_eq!(verified.status, EntitlementStatus::Valid);
        assert_eq!(next.unwrap().manifest().issued_at(), NOW);
        assert_eq!(server.calls().len(), 1);
    }
}

mod entitlement_reads {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

    use ever_connect_sdk::client::{Error, EverPlatformClient};
    use serde_json::json;

    use super::{LINK, Reply, options, platform};

    fn document() -> Reply {
        Reply::json(
            200,
            &json!({"document": "x.y.z", "seq": 3, "expires_at": "2026-11-08T10:00:00Z"}),
        )
    }

    #[tokio::test]
    async fn a_read_the_bucket_would_refuse_is_held_back_and_each_link_has_its_own_bucket() {
        let now = Arc::new(AtomicI64::new(1_793_613_600));
        let server = platform(|_| document());
        let mut o = options(&server.url);
        let clock = Arc::clone(&now);
        o.clock = Some(Arc::new(move || clock.load(Ordering::SeqCst)));
        let client = EverPlatformClient::new(o).unwrap();
        let reads = || {
            server
                .calls()
                .iter()
                .filter(|c| c.path == "/v1/instances/me/entitlement")
                .count()
        };
        for _ in 0..6 {
            client.entitlement(None).await.unwrap();
        }
        assert_eq!(
            client.entitlement(None).await.unwrap_err(),
            Error::RateLimited { retry_after_s: 600 }
        );
        assert_eq!(reads(), 6);
        client.link_entitlement(LINK, None).await.unwrap();
        now.fetch_add(599, Ordering::SeqCst);
        assert_eq!(
            client.entitlement(None).await.unwrap_err(),
            Error::RateLimited { retry_after_s: 1 }
        );
        now.fetch_add(1, Ordering::SeqCst);
        client.entitlement(None).await.unwrap();
        assert_eq!(reads(), 7);
        assert_eq!(
            client.entitlement(None).await.unwrap_err(),
            Error::RateLimited { retry_after_s: 600 }
        );
    }

    #[tokio::test]
    async fn a_429_holds_the_path_back_for_its_retry_after() {
        let now = Arc::new(AtomicI64::new(1_793_613_600));
        let limited = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&limited);
        let server = platform(move |_| {
            if flag.load(Ordering::SeqCst) {
                Reply::json(429, &json!({"code": "rate_limited"})).header("retry-after", "120")
            } else {
                document()
            }
        });
        let mut o = options(&server.url);
        let clock = Arc::clone(&now);
        o.clock = Some(Arc::new(move || clock.load(Ordering::SeqCst)));
        let client = EverPlatformClient::new(o).unwrap();
        let Err(Error::Problem(p)) = client.entitlement(None).await else {
            panic!()
        };
        assert_eq!(p.status, 429);
        limited.store(false, Ordering::SeqCst);
        assert_eq!(
            client.entitlement(None).await.unwrap_err(),
            Error::RateLimited { retry_after_s: 120 }
        );
        now.fetch_add(120, Ordering::SeqCst);
        assert!(client.entitlement(None).await.is_ok());
    }
}
