// SPDX-License-Identifier: MIT

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use base64::Engine as _;
use clawmesh_types::{
    Action, ActionOutcome, CommitRequest, DomainWhitelist, EvidenceRecord, JobResult, PlanRequest,
};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use tower::ServiceExt;
use uuid::Uuid;

fn sign_request(
    signing_key: &SigningKey,
    fingerprint: &str,
    method: Method,
    path: &str,
    body: Vec<u8>,
) -> Request<Body> {
    let ts = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let nonce = Uuid::new_v4().to_string();

    let content_type = if body.is_empty() {
        ""
    } else {
        "application/json"
    };
    let msg =
        clawmesh_types::signing_message(method.as_str(), path, &ts, &nonce, content_type, &body);
    let sig = signing_key.sign(&msg);
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());

    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("X-ClawMesh-Fingerprint", fingerprint)
        .header("X-ClawMesh-Timestamp", ts)
        .header("X-ClawMesh-Nonce", nonce)
        .header("X-ClawMesh-Signature", sig_b64);

    if !content_type.is_empty() {
        builder = builder.header("content-type", content_type);
    }

    builder.body(Body::from(body)).unwrap()
}

fn mk_plan_request(
    target_url: &str,
    actions: Vec<Action>,
    whitelist: Option<DomainWhitelist>,
) -> PlanRequest {
    PlanRequest {
        schema_version: Some(1),
        target_url: target_url.to_string(),
        actions: actions.into_iter().map(Into::into).collect(),
        whitelist,
        continue_on_error: true,
    }
}

async fn test_state_and_router() -> (clawmesh_worker::AppState, axum::Router) {
    let home = std::env::temp_dir().join(format!("clawmesh-test-{}", Uuid::new_v4()));
    tokio::fs::create_dir_all(&home).await.unwrap();

    let config = clawmesh_worker::Config::load_from_home_dir(home)
        .await
        .unwrap();
    let state = clawmesh_worker::AppState::new(std::sync::Arc::new(config))
        .await
        .unwrap();
    let router = clawmesh_worker::router(state.clone());
    (state, router)
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut key_block = [0_u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let mut hasher = Sha256::new();
        hasher.update(key);
        let digest = hasher.finalize();
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36_u8; BLOCK_LEN];
    let mut opad = [0x5c_u8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

async fn pair_peer(router: &axum::Router, peer_signing: &SigningKey) -> String {
    let peer_pub_hex = hex::encode(peer_signing.verifying_key().as_bytes());

    let pair_req = Request::builder()
        .method(Method::POST)
        .uri("/pair")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&serde_json::json!({
                "device_name": "peer-device",
                "public_key": peer_pub_hex,
            }))
            .unwrap(),
        ))
        .unwrap();

    let pair_resp = router.clone().oneshot(pair_req).await.unwrap();
    assert!(pair_resp.status().is_success());
    let pair_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(pair_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let peer_fp = pair_json["their_fingerprint"].as_str().unwrap().to_string();

    let confirm_req = sign_request(
        peer_signing,
        &peer_fp,
        Method::POST,
        "/pair/confirm",
        b"{}".to_vec(),
    );
    let confirm_resp = router.clone().oneshot(confirm_req).await.unwrap();
    assert!(confirm_resp.status().is_success());

    peer_fp
}

#[tokio::test]
async fn jobs_endpoint_lists_evidence_jobs() {
    let (state, router) = test_state_and_router().await;

    let job_id = format!("job_{}", Uuid::new_v4());
    state
        .evidence
        .write_job_evidence(
            &job_id,
            &[ActionOutcome {
                action: Action::Snapshot,
                ok: true,
                summary: "ok".to_string(),
            }],
            &state.identity.signing_key,
        )
        .await
        .unwrap();

    let req = sign_request(
        &state.identity.signing_key,
        &state.identity.fingerprint,
        Method::GET,
        "/jobs",
        Vec::new(),
    );
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let rows: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
    assert!(rows.iter().any(|r| r["job_id"] == job_id));
}

#[tokio::test]
async fn pair_confirm_requires_challenge_when_configured() {
    let home = std::env::temp_dir().join(format!("clawmesh-test-{}", Uuid::new_v4()));
    tokio::fs::create_dir_all(&home).await.unwrap();
    tokio::fs::write(home.join("config.yml"), "pair_challenge_secret: secret\n")
        .await
        .unwrap();

    let config = clawmesh_worker::Config::load_from_home_dir(home)
        .await
        .unwrap();
    let state = clawmesh_worker::AppState::new(std::sync::Arc::new(config))
        .await
        .unwrap();
    let router = clawmesh_worker::router(state.clone());

    let peer_signing = SigningKey::generate(&mut OsRng);
    let peer_pub_hex = hex::encode(peer_signing.verifying_key().as_bytes());

    let pair_req = Request::builder()
        .method(Method::POST)
        .uri("/pair")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&serde_json::json!({
                "device_name": "peer-device",
                "public_key": peer_pub_hex,
            }))
            .unwrap(),
        ))
        .unwrap();

    let pair_resp = router.clone().oneshot(pair_req).await.unwrap();
    assert!(pair_resp.status().is_success());
    let pair_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(pair_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let peer_fp = pair_json["their_fingerprint"].as_str().unwrap().to_string();
    let challenge = pair_json["pair_challenge"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(!challenge.trim().is_empty());

    // Legacy confirm body should be rejected.
    let legacy_confirm = sign_request(
        &peer_signing,
        &peer_fp,
        Method::POST,
        "/pair/confirm",
        b"{}".to_vec(),
    );
    let legacy_resp = router.clone().oneshot(legacy_confirm).await.unwrap();
    assert_eq!(legacy_resp.status(), StatusCode::BAD_REQUEST);

    let msg = format!("{challenge}|{peer_fp}");
    let digest = hmac_sha256(b"secret", msg.as_bytes());
    let digest_b64 = base64::engine::general_purpose::STANDARD.encode(digest);
    let body = serde_json::to_vec(&serde_json::json!({
        "device_name": "peer-device",
        "public_key": hex::encode(peer_signing.verifying_key().as_bytes()),
        "pair_challenge": challenge,
        "pair_challenge_hmac_b64": digest_b64,
    }))
    .unwrap();

    let confirm_req = sign_request(&peer_signing, &peer_fp, Method::POST, "/pair/confirm", body);
    let confirm_resp = router.clone().oneshot(confirm_req).await.unwrap();
    assert!(confirm_resp.status().is_success());
}

#[tokio::test]
async fn signed_request_rejects_tampered_body() {
    let (state, router) = test_state_and_router().await;

    let req_body = serde_json::to_vec(&mk_plan_request(
        "https://example.com",
        vec![Action::Snapshot],
        None,
    ))
    .unwrap();

    let mut req = sign_request(
        &state.identity.signing_key,
        &state.identity.fingerprint,
        Method::POST,
        "/job/plan",
        req_body,
    );

    *req.body_mut() =
        Body::from(br#"{"target_url":"https://evil.com","actions":["Snapshot"]}"#.to_vec());

    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn request_body_limit_rejects_large_payload() {
    let (state, router) = test_state_and_router().await;

    let mut hot = (*state.hot_config.load()).as_ref().clone();
    hot.max_request_body_bytes = 32;
    state.hot_config.store(std::sync::Arc::new(hot));

    let req = sign_request(
        &state.identity.signing_key,
        &state.identity.fingerprint,
        Method::POST,
        "/job/plan",
        vec![b'a'; 1024],
    );
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 413);

    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error_code"], "BODY_TOO_LARGE");
}

#[tokio::test]
async fn nonce_reuse_is_rejected() {
    let (state, router) = test_state_and_router().await;

    let body = serde_json::to_vec(&mk_plan_request(
        "https://example.com",
        vec![Action::Snapshot],
        None,
    ))
    .unwrap();

    let ts = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let nonce = Uuid::new_v4().to_string();
    let msg = clawmesh_types::signing_message(
        Method::POST.as_str(),
        "/job/plan",
        &ts,
        &nonce,
        "application/json",
        &body,
    );
    let sig = state.identity.signing_key.sign(&msg);
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());

    let mk = || {
        Request::builder()
            .method(Method::POST)
            .uri("/job/plan")
            .header("content-type", "application/json")
            .header("X-ClawMesh-Fingerprint", &state.identity.fingerprint)
            .header("X-ClawMesh-Timestamp", &ts)
            .header("X-ClawMesh-Nonce", &nonce)
            .header("X-ClawMesh-Signature", &sig_b64)
            .body(Body::from(body.clone()))
            .unwrap()
    };

    let resp1 = router.clone().oneshot(mk()).await.unwrap();
    assert!(resp1.status().is_success());

    let resp2 = router.oneshot(mk()).await.unwrap();
    assert_eq!(resp2.status(), 401);
}

#[tokio::test]
async fn timestamp_outside_tolerance_is_rejected() {
    let (state, router) = test_state_and_router().await;

    let body = serde_json::to_vec(&mk_plan_request(
        "https://example.com",
        vec![Action::Snapshot],
        None,
    ))
    .unwrap();

    let ts = (time::OffsetDateTime::now_utc() - time::Duration::seconds(120))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let nonce = Uuid::new_v4().to_string();

    let msg = clawmesh_types::signing_message(
        Method::POST.as_str(),
        "/job/plan",
        &ts,
        &nonce,
        "application/json",
        &body,
    );
    let sig = state.identity.signing_key.sign(&msg);
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());

    let req = Request::builder()
        .method(Method::POST)
        .uri("/job/plan")
        .header("content-type", "application/json")
        .header("X-ClawMesh-Fingerprint", &state.identity.fingerprint)
        .header("X-ClawMesh-Timestamp", &ts)
        .header("X-ClawMesh-Nonce", &nonce)
        .header("X-ClawMesh-Signature", &sig_b64)
        .body(Body::from(body))
        .unwrap();

    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn plan_commit_flow_works_for_layer_b() {
    let (state, router) = test_state_and_router().await;

    let plan_body = serde_json::to_vec(&mk_plan_request(
        "https://example.com/login",
        vec![
            Action::Open {
                url: "https://example.com/login".to_string(),
                timeout_ms: None,
            },
            Action::Click {
                selector: "#login".to_string(),
                timeout_ms: None,
            },
        ],
        Some(DomainWhitelist {
            domains: vec!["example.com".to_string()],
        }),
    ))
    .unwrap();

    let plan_req = sign_request(
        &state.identity.signing_key,
        &state.identity.fingerprint,
        Method::POST,
        "/job/plan",
        plan_body,
    );
    let plan_resp = router.clone().oneshot(plan_req).await.unwrap();
    assert!(plan_resp.status().is_success());

    let plan_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(plan_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(plan_json["commit_required"], true);
    let plan_id = plan_json["plan_id"].as_str().unwrap().to_string();
    let plan_hash = plan_json["plan_hash"].as_str().unwrap().to_string();

    let commit_body = serde_json::to_vec(&CommitRequest { plan_id, plan_hash }).unwrap();
    let commit_req = sign_request(
        &state.identity.signing_key,
        &state.identity.fingerprint,
        Method::POST,
        "/job/commit",
        commit_body,
    );
    let commit_resp = router.oneshot(commit_req).await.unwrap();
    assert!(commit_resp.status().is_success());
}

#[tokio::test]
async fn layer_b_requires_whitelist() {
    let (state, router) = test_state_and_router().await;

    let plan_body = serde_json::to_vec(&mk_plan_request(
        "https://example.com",
        vec![Action::Click {
            selector: "#x".to_string(),
            timeout_ms: None,
        }],
        None,
    ))
    .unwrap();

    let plan_req = sign_request(
        &state.identity.signing_key,
        &state.identity.fingerprint,
        Method::POST,
        "/job/plan",
        plan_body,
    );
    let resp = router.oneshot(plan_req).await.unwrap();
    assert_eq!(resp.status(), 403);
}

#[tokio::test]
async fn layer_b_rejects_open_to_non_whitelisted_domain() {
    let (state, router) = test_state_and_router().await;

    let plan_body = serde_json::to_vec(&mk_plan_request(
        "https://example.com/login",
        vec![
            Action::Open {
                url: "https://evil.com".to_string(),
                timeout_ms: None,
            },
            Action::Click {
                selector: "#login".to_string(),
                timeout_ms: None,
            },
        ],
        Some(DomainWhitelist {
            domains: vec!["example.com".to_string()],
        }),
    ))
    .unwrap();

    let plan_req = sign_request(
        &state.identity.signing_key,
        &state.identity.fingerprint,
        Method::POST,
        "/job/plan",
        plan_body,
    );

    let resp = router.oneshot(plan_req).await.unwrap();
    assert_eq!(resp.status(), 403);
}

#[tokio::test]
async fn layer_c_is_hard_disabled_by_default() {
    let (state, router) = test_state_and_router().await;

    let plan_body = serde_json::to_vec(&mk_plan_request(
        "https://example.com",
        vec![Action::EvaluateScript {
            script: "return 1".to_string(),
        }],
        Some(DomainWhitelist {
            domains: vec!["example.com".to_string()],
        }),
    ))
    .unwrap();

    let plan_req = sign_request(
        &state.identity.signing_key,
        &state.identity.fingerprint,
        Method::POST,
        "/job/plan",
        plan_body,
    );
    let resp = router.oneshot(plan_req).await.unwrap();
    assert_eq!(resp.status(), 403);
}

#[tokio::test]
async fn pairing_flow_allows_peer_requests_after_confirm() {
    let (_state, router) = test_state_and_router().await;

    let peer_signing = SigningKey::generate(&mut OsRng);
    let peer_fp = pair_peer(&router, &peer_signing).await;

    let plan_body = serde_json::to_vec(&mk_plan_request(
        "https://example.com",
        vec![Action::Snapshot],
        None,
    ))
    .unwrap();
    let peer_plan_req = sign_request(
        &peer_signing,
        &peer_fp,
        Method::POST,
        "/job/plan",
        plan_body,
    );
    let peer_plan_resp = router.oneshot(peer_plan_req).await.unwrap();
    assert!(peer_plan_resp.status().is_success());
}

#[tokio::test]
async fn revoke_removes_peer_and_blocks_requests() {
    let (state, router) = test_state_and_router().await;

    let peer_signing = SigningKey::generate(&mut OsRng);
    let peer_fp = pair_peer(&router, &peer_signing).await;

    let plan_body = serde_json::to_vec(&mk_plan_request(
        "https://example.com",
        vec![Action::Snapshot],
        None,
    ))
    .unwrap();

    let peer_plan_req = sign_request(
        &peer_signing,
        &peer_fp,
        Method::POST,
        "/job/plan",
        plan_body.clone(),
    );
    let peer_plan_resp = router.clone().oneshot(peer_plan_req).await.unwrap();
    assert!(peer_plan_resp.status().is_success());

    let revoke_req = sign_request(
        &state.identity.signing_key,
        &state.identity.fingerprint,
        Method::DELETE,
        &format!("/device/{peer_fp}"),
        Vec::new(),
    );
    let revoke_resp = router.clone().oneshot(revoke_req).await.unwrap();
    assert!(revoke_resp.status().is_success());

    let peer_plan_req2 = sign_request(
        &peer_signing,
        &peer_fp,
        Method::POST,
        "/job/plan",
        plan_body,
    );
    let peer_plan_resp2 = router.oneshot(peer_plan_req2).await.unwrap();
    assert_eq!(peer_plan_resp2.status(), 401);
}

#[tokio::test]
async fn device_revoke_is_local_only() {
    let (_state, router) = test_state_and_router().await;

    let peer_signing = SigningKey::generate(&mut OsRng);
    let peer_fp = pair_peer(&router, &peer_signing).await;

    let revoke_req = sign_request(
        &peer_signing,
        &peer_fp,
        Method::DELETE,
        &format!("/device/{peer_fp}"),
        Vec::new(),
    );
    let revoke_resp = router.oneshot(revoke_req).await.unwrap();
    assert_eq!(revoke_resp.status(), 403);
}

#[tokio::test]
async fn job_plan_dry_run_creates_plan_for_layer_a() {
    let (state, router) = test_state_and_router().await;

    let body = serde_json::to_vec(&mk_plan_request(
        "https://example.com",
        vec![Action::Snapshot],
        None,
    ))
    .unwrap();

    let plan_req = sign_request(
        &state.identity.signing_key,
        &state.identity.fingerprint,
        Method::POST,
        "/job/plan?dry_run=1",
        body,
    );
    let resp = router.oneshot(plan_req).await.unwrap();
    assert!(resp.status().is_success());

    let plan_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        plan_json["plan_id"]
            .as_str()
            .unwrap_or("")
            .starts_with("plan_")
    );
    assert_eq!(plan_json["commit_required"].as_bool(), Some(true));
    assert!(plan_json["immediate"].is_null());
}

#[tokio::test]
async fn job_plan_executes_immediately_for_layer_a_without_dry_run() {
    let (state, router) = test_state_and_router().await;

    let body = serde_json::to_vec(&mk_plan_request(
        "https://example.com",
        vec![Action::Snapshot],
        None,
    ))
    .unwrap();

    let plan_req = sign_request(
        &state.identity.signing_key,
        &state.identity.fingerprint,
        Method::POST,
        "/job/plan",
        body,
    );
    let resp = router.oneshot(plan_req).await.unwrap();
    assert!(resp.status().is_success());

    let plan_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(plan_json["commit_required"].as_bool(), Some(false));
    assert!(plan_json["immediate"].is_object());
}

#[tokio::test]
async fn plan_rejects_unsupported_schema_version() {
    let (state, router) = test_state_and_router().await;

    let body = serde_json::to_vec(&serde_json::json!({
        "schema_version": 2,
        "target_url": "https://example.com",
        "actions": ["Snapshot"],
    }))
    .unwrap();

    let req = sign_request(
        &state.identity.signing_key,
        &state.identity.fingerprint,
        Method::POST,
        "/job/plan",
        body,
    );
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        json["error_code"].as_str(),
        Some("SCHEMA_VERSION_UNSUPPORTED")
    );
}

#[tokio::test]
async fn audit_tail_hard_caps_limit() {
    let (state, router) = test_state_and_router().await;

    for i in 0..1100 {
        state
            .audit
            .write(
                &state.identity.signing_key,
                Some(&state.identity.fingerprint),
                "GET",
                "/health",
                true,
                &format!("m{i}"),
            )
            .await;
    }

    let req = sign_request(
        &state.identity.signing_key,
        &state.identity.fingerprint,
        Method::GET,
        "/audit?limit=99999",
        Vec::new(),
    );
    let resp = router.oneshot(req).await.unwrap();
    assert!(resp.status().is_success());

    let entries: Vec<serde_json::Value> = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(entries.len(), 1000);
}

#[tokio::test]
async fn key_rotate_updates_peer_fingerprint_and_key() {
    let (_state, router) = test_state_and_router().await;

    let old_signing = SigningKey::generate(&mut OsRng);
    let old_fp = pair_peer(&router, &old_signing).await;

    let new_signing = SigningKey::generate(&mut OsRng);
    let new_pub_hex = hex::encode(new_signing.verifying_key().as_bytes());

    let body = serde_json::to_vec(&serde_json::json!({
        "new_public_key": new_pub_hex,
    }))
    .unwrap();

    let rotate_req = sign_request(&old_signing, &old_fp, Method::POST, "/key/rotate", body);
    let rotate_resp = router.clone().oneshot(rotate_req).await.unwrap();
    assert!(rotate_resp.status().is_success());
    let rotate_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(rotate_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        rotate_json["old_fingerprint"].as_str(),
        Some(old_fp.as_str())
    );
    let new_fp = rotate_json["new_fingerprint"]
        .as_str()
        .expect("missing new_fingerprint")
        .to_string();
    assert_ne!(new_fp, old_fp);

    // Old fingerprint should no longer be authorized.
    let plan_body = serde_json::to_vec(&mk_plan_request(
        "https://example.com",
        vec![Action::Snapshot],
        None,
    ))
    .unwrap();
    let old_req = sign_request(
        &old_signing,
        &old_fp,
        Method::POST,
        "/job/plan",
        plan_body.clone(),
    );
    let old_resp = router.clone().oneshot(old_req).await.unwrap();
    assert_eq!(old_resp.status(), 401);

    let new_req = sign_request(&new_signing, &new_fp, Method::POST, "/job/plan", plan_body);
    let new_resp = router.oneshot(new_req).await.unwrap();
    assert!(new_resp.status().is_success());
}

#[tokio::test]
async fn key_rotate_is_idempotent_for_same_key() {
    let (_state, router) = test_state_and_router().await;

    let signing = SigningKey::generate(&mut OsRng);
    let fp = pair_peer(&router, &signing).await;
    let pub_hex = hex::encode(signing.verifying_key().as_bytes());

    let body = serde_json::to_vec(&serde_json::json!({
        "new_public_key": pub_hex,
    }))
    .unwrap();

    let rotate_req = sign_request(&signing, &fp, Method::POST, "/key/rotate", body);
    let rotate_resp = router.oneshot(rotate_req).await.unwrap();
    assert!(rotate_resp.status().is_success());

    let rotate_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(rotate_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rotate_json["rotated"].as_bool(), Some(false));
    assert_eq!(rotate_json["old_fingerprint"].as_str(), Some(fp.as_str()));
    assert_eq!(rotate_json["new_fingerprint"].as_str(), Some(fp.as_str()));
}

#[tokio::test]
async fn key_rotate_rejects_invalid_key_material() {
    let (_state, router) = test_state_and_router().await;

    let signing = SigningKey::generate(&mut OsRng);
    let fp = pair_peer(&router, &signing).await;

    let body = serde_json::to_vec(&serde_json::json!({
        "new_public_key": "not-hex",
    }))
    .unwrap();

    let rotate_req = sign_request(&signing, &fp, Method::POST, "/key/rotate", body);
    let rotate_resp = router.oneshot(rotate_req).await.unwrap();
    assert_eq!(rotate_resp.status(), 400);
}

#[tokio::test]
async fn screenshot_endpoint_serves_png() {
    let (state, router) = test_state_and_router().await;

    let plan_body = serde_json::to_vec(&mk_plan_request(
        "https://example.com",
        vec![
            Action::Open {
                url: "https://example.com".to_string(),
                timeout_ms: None,
            },
            Action::Screenshot {
                full_page: Some(true),
                clip: None,
            },
        ],
        None,
    ))
    .unwrap();

    let plan_req = sign_request(
        &state.identity.signing_key,
        &state.identity.fingerprint,
        Method::POST,
        "/job/plan",
        plan_body,
    );
    let plan_resp = router.clone().oneshot(plan_req).await.unwrap();
    assert!(plan_resp.status().is_success());
    let plan_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(plan_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let job_id = plan_json["immediate"]["job_id"].as_str().unwrap();

    let screenshot_req = sign_request(
        &state.identity.signing_key,
        &state.identity.fingerprint,
        Method::GET,
        &format!("/job/{job_id}/screenshot"),
        Vec::new(),
    );
    let screenshot_resp = router.oneshot(screenshot_req).await.unwrap();
    assert!(screenshot_resp.status().is_success());
    assert_eq!(
        screenshot_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("image/png")
    );

    let bytes = axum::body::to_bytes(screenshot_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(bytes.len() >= 8);
    assert_eq!(&bytes[..4], b"\x89PNG");
}

#[tokio::test]
async fn devices_endpoint_lists_peers() {
    let (state, router) = test_state_and_router().await;

    let req = sign_request(
        &state.identity.signing_key,
        &state.identity.fingerprint,
        Method::GET,
        "/devices",
        Vec::new(),
    );
    let resp = router.oneshot(req).await.unwrap();
    assert!(resp.status().is_success());

    let json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();

    assert_eq!(
        json["self_fingerprint"].as_str().unwrap(),
        state.identity.fingerprint
    );
    assert!(json["peers"].is_array());
}

#[tokio::test]
async fn full_pair_commit_evidence_audit_rotate_and_plan_again() {
    #[derive(Debug, Deserialize)]
    struct AuditEntry {
        prev_hash: Option<String>,
        hash: Option<String>,
        signature: Option<String>,
    }

    let (state, router) = test_state_and_router().await;

    // Pair a peer, then run a Layer B job through plan+commit.
    let old_signing = SigningKey::generate(&mut OsRng);
    let old_fp = pair_peer(&router, &old_signing).await;

    let whitelist = Some(DomainWhitelist {
        domains: vec!["example.com".to_string()],
    });
    let plan_body = serde_json::to_vec(&mk_plan_request(
        "https://example.com",
        vec![
            Action::Open {
                url: "https://example.com".to_string(),
                timeout_ms: None,
            },
            Action::Click {
                selector: "#login".to_string(),
                timeout_ms: None,
            },
            Action::Snapshot,
        ],
        whitelist,
    ))
    .unwrap();

    let plan_req = sign_request(&old_signing, &old_fp, Method::POST, "/job/plan", plan_body);
    let plan_resp = router.clone().oneshot(plan_req).await.unwrap();
    assert!(plan_resp.status().is_success());
    let plan_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(plan_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(plan_json["commit_required"].as_bool(), Some(true));
    assert!(plan_json["immediate"].is_null());

    let plan_id = plan_json["plan_id"].as_str().unwrap().to_string();
    let plan_hash = plan_json["plan_hash"].as_str().unwrap().to_string();
    let plan_job_id = plan_json["job_id"]
        .as_str()
        .expect("plan response must include job_id")
        .to_string();

    // Subscribe to the job stream before committing so we can observe progress.
    let stream_req = sign_request(
        &old_signing,
        &old_fp,
        Method::GET,
        &format!("/job/{plan_job_id}/stream"),
        Vec::new(),
    );
    let (stream_ready_tx, stream_ready_rx) = tokio::sync::oneshot::channel::<()>();
    let stream_router = router.clone();
    let stream_task = tokio::spawn(async move {
        let resp = stream_router.clone().oneshot(stream_req).await.unwrap();
        assert!(resp.status().is_success());
        let _ = stream_ready_tx.send(());
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
    });
    let _ = stream_ready_rx.await;

    let commit_body = serde_json::to_vec(&CommitRequest { plan_id, plan_hash }).unwrap();
    let commit_req = sign_request(
        &old_signing,
        &old_fp,
        Method::POST,
        "/job/commit",
        commit_body,
    );
    let commit_resp = router.clone().oneshot(commit_req).await.unwrap();
    assert!(commit_resp.status().is_success());
    let job: JobResult = serde_json::from_slice(
        &axum::body::to_bytes(commit_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(job.job_id, plan_job_id, "commit must preserve plan job_id");

    let stream_bytes = stream_task.await.unwrap();
    let stream_text = String::from_utf8_lossy(&stream_bytes);
    let mut got_step = false;
    let mut got_done = false;
    for chunk in stream_text.split("\n\n") {
        let chunk = chunk.trim();
        if chunk.is_empty() {
            continue;
        }
        // Ignore keep-alive comments.
        if chunk.starts_with(':') {
            continue;
        }
        let mut data_lines: Vec<&str> = Vec::new();
        for line in chunk.lines() {
            if let Some(rest) = line.strip_prefix("data:") {
                data_lines.push(rest.trim_start());
            }
        }
        if data_lines.is_empty() {
            continue;
        }
        let json = data_lines.join("\n");
        let ev: serde_json::Value = serde_json::from_str(&json).unwrap();
        match ev.get("type").and_then(|v| v.as_str()) {
            Some("step") => {
                got_step = true;
                assert!(ev.get("seq").is_some());
            }
            Some("done") => {
                got_done = true;
                let got_id = ev
                    .get("job")
                    .and_then(|j| j.get("job_id"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                assert_eq!(got_id, job.job_id);
            }
            Some("error") => panic!("unexpected stream error event: {ev:?}"),
            _ => {}
        }
    }
    assert!(got_step, "expected at least one step event in stream");
    assert!(got_done, "expected done event in stream");

    // Fetch evidence and verify basic invariants + signatures.
    let ev_req = sign_request(
        &old_signing,
        &old_fp,
        Method::GET,
        &format!("/job/{}/evidence", job.job_id),
        Vec::new(),
    );
    let ev_resp = router.clone().oneshot(ev_req).await.unwrap();
    assert!(ev_resp.status().is_success());
    let records: Vec<EvidenceRecord> = serde_json::from_slice(
        &axum::body::to_bytes(ev_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(!records.is_empty());
    assert_eq!(
        records.last().unwrap().hash,
        job.evidence_head_hash,
        "evidence_head_hash must match the last record hash"
    );

    let mut prev_hash: Option<String> = None;
    for (idx, r) in records.iter().enumerate() {
        assert_eq!(r.job_id, job.job_id);
        assert_eq!(r.seq as usize, idx);
        assert_eq!(r.prev_hash, prev_hash);

        let sig_b64 = r.signature.as_deref().expect("missing evidence signature");
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(sig_b64.as_bytes())
            .unwrap();
        assert_eq!(sig_bytes.len(), 64);
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes.try_into().unwrap());
        assert!(
            state
                .identity
                .verifying_key
                .verify_strict(r.hash.as_bytes(), &sig)
                .is_ok(),
            "evidence signature must verify (idx={idx})"
        );

        prev_hash = Some(r.hash.clone());
    }

    // Fetch audit tail and verify signatures + internal chain continuity.
    let audit_req = sign_request(
        &old_signing,
        &old_fp,
        Method::GET,
        "/audit?limit=100",
        Vec::new(),
    );
    let audit_resp = router.clone().oneshot(audit_req).await.unwrap();
    assert!(audit_resp.status().is_success());
    let audit_entries: Vec<AuditEntry> = serde_json::from_slice(
        &axum::body::to_bytes(audit_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(!audit_entries.is_empty());

    let mut prev: Option<String> = None;
    for (idx, e) in audit_entries.iter().enumerate() {
        if idx == 0 {
            assert!(e.prev_hash.is_none(), "fresh log should start a new chain");
        } else {
            assert_eq!(e.prev_hash, prev);
        }
        let hash = e.hash.as_deref().expect("missing audit hash");
        let sig_b64 = e.signature.as_deref().expect("missing audit signature");
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(sig_b64.as_bytes())
            .unwrap();
        assert_eq!(sig_bytes.len(), 64);
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes.try_into().unwrap());
        assert!(
            state
                .identity
                .verifying_key
                .verify_strict(hash.as_bytes(), &sig)
                .is_ok(),
            "audit signature must verify (idx={idx})"
        );
        prev = Some(hash.to_string());
    }

    // Rotate the peer key, then ensure the new key works and the old one stops working.
    let new_signing = SigningKey::generate(&mut OsRng);
    let new_pub_hex = hex::encode(new_signing.verifying_key().as_bytes());
    let rotate_body =
        serde_json::to_vec(&serde_json::json!({ "new_public_key": new_pub_hex })).unwrap();
    let rotate_req = sign_request(
        &old_signing,
        &old_fp,
        Method::POST,
        "/key/rotate",
        rotate_body,
    );
    let rotate_resp = router.clone().oneshot(rotate_req).await.unwrap();
    assert!(rotate_resp.status().is_success());
    let rotate_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(rotate_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let new_fp = rotate_json["new_fingerprint"].as_str().unwrap().to_string();

    let body = serde_json::to_vec(&mk_plan_request(
        "https://example.com",
        vec![Action::Snapshot],
        None,
    ))
    .unwrap();

    let old_req = sign_request(
        &old_signing,
        &old_fp,
        Method::POST,
        "/job/plan",
        body.clone(),
    );
    let old_resp = router.clone().oneshot(old_req).await.unwrap();
    assert_eq!(old_resp.status(), 401);

    let new_req = sign_request(&new_signing, &new_fp, Method::POST, "/job/plan", body);
    let new_resp = router.oneshot(new_req).await.unwrap();
    assert!(new_resp.status().is_success());
}
