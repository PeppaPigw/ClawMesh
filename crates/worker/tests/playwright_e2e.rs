// SPDX-License-Identifier: MIT

use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::http::{Method, Request};
use base64::Engine as _;
use clawmesh_types::{Action, PlanRequest};
use ed25519_dalek::Signer;
use sha2::Digest as _;
use tower::ServiceExt;
use uuid::Uuid;

fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = sha2::Sha256::new();
    let mut buf = [0_u8; 1024 * 128];
    loop {
        let n = std::io::Read::read(&mut f, &mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn browser_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("CLAWMESH_TEST_BROWSER_PATH") {
        let p = PathBuf::from(p);
        if p.exists() {
            return Some(p);
        }
    }
    let mac = PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome");
    if mac.exists() {
        return Some(mac);
    }
    None
}

fn copy_agent_browser_template(dst: &Path) -> Result<(), String> {
    let template = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../cli/clawmesh_cli/agent_browser")
        .canonicalize()
        .map_err(|e| e.to_string())?;
    for name in ["package.json", "package-lock.json", "runner.mjs"] {
        let src = template.join(name);
        if !src.exists() {
            return Err(format!("missing template file: {}", src.display()));
        }
        std::fs::write(
            dst.join(name),
            std::fs::read(src).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn npm_ci(dir: &Path) -> Result<(), String> {
    let status = std::process::Command::new("npm")
        .arg("ci")
        .arg("--ignore-scripts")
        .current_dir(dir)
        .status()
        .map_err(|e| format!("run npm: {e}"))?;
    if !status.success() {
        return Err(format!("npm ci failed: {status}"));
    }
    Ok(())
}

fn sign_request(
    signing_key: &ed25519_dalek::SigningKey,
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

#[tokio::test]
#[ignore]
async fn playwright_execute_open_snapshot_smoke() {
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let Some(browser) = browser_path() else {
            eprintln!("SKIP: no browser found (set CLAWMESH_TEST_BROWSER_PATH)");
            return;
        };
        let browser_sha = sha256_file_hex(&browser).unwrap();

        let home =
            std::env::temp_dir().join(format!("clawmesh-playwright-test-{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&home).await.unwrap();

        let agent_dir = home.join("agent-browser");
        tokio::fs::create_dir_all(&agent_dir).await.unwrap();
        copy_agent_browser_template(&agent_dir).unwrap();
        npm_ci(&agent_dir).unwrap();

        let config_yml = format!(
            r#"
bind: "127.0.0.1:9340"
plan_ttl_seconds: 300
nonce_ttl_seconds: 600
timestamp_tolerance_seconds: 30
layer_c_enabled: false
executor: "playwright"
node_binary: "node"
agent_browser_dir: "{}"
browser_path: "{}"
browser_allowed_sha256:
  - "{}"
"#,
            agent_dir.to_string_lossy(),
            browser.to_string_lossy(),
            browser_sha
        );
        tokio::fs::write(home.join("config.yml"), config_yml)
            .await
            .unwrap();

        let config = clawmesh_worker::Config::load_from_home_dir(home)
            .await
            .unwrap();
        let state = clawmesh_worker::AppState::new(std::sync::Arc::new(config))
            .await
            .unwrap();
        let router = clawmesh_worker::router(state.clone());

        let body = serde_json::to_vec(&PlanRequest {
            schema_version: Some(1),
            target_url: "https://example.com".to_string(),
            actions: vec![
                Action::Open {
                    url: "https://example.com".to_string(),
                    timeout_ms: None,
                }
                .into(),
                Action::Snapshot.into(),
            ],
            whitelist: None,
            continue_on_error: true,
        })
        .unwrap();

        let req = sign_request(
            &state.identity.signing_key,
            &state.identity.fingerprint,
            Method::POST,
            "/job/plan",
            body,
        );

        let resp = router.oneshot(req).await.unwrap();
        assert!(resp.status().is_success());
    })
    .await
    .unwrap();
}
