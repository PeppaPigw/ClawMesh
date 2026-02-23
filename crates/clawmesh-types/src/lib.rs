// SPDX-License-Identifier: MIT

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

/// Build the canonical message bytes that are signed for every request.
///
/// Format (bytes):
/// `METHOD \n PATH \n TIMESTAMP \n NONCE \n CONTENT_TYPE \n BODY_BYTES`
///
/// Notes:
/// - `method` is treated case-insensitively and canonicalized to uppercase.
/// - `path` must include the query string when present (e.g. `/job/plan?x=1`).
/// - `content_type` is canonicalized to lowercase and should match the HTTP `Content-Type` header
///   exactly (after trimming).
pub fn signing_message(
    method: &str,
    path: &str,
    ts: &str,
    nonce: &str,
    content_type: &str,
    body: &[u8],
) -> Vec<u8> {
    let content_type = content_type.trim();
    let mut msg = Vec::with_capacity(
        method.len() + path.len() + ts.len() + nonce.len() + content_type.len() + body.len() + 9,
    );
    // Canonicalize for cross-language compatibility: treat HTTP method as uppercase.
    msg.extend(method.as_bytes().iter().map(|b| b.to_ascii_uppercase()));
    msg.extend_from_slice(b"\n");
    msg.extend_from_slice(path.as_bytes());
    msg.extend_from_slice(b"\n");
    msg.extend_from_slice(ts.as_bytes());
    msg.extend_from_slice(b"\n");
    msg.extend_from_slice(nonce.as_bytes());
    msg.extend_from_slice(b"\n");
    // Canonicalize `Content-Type` to lowercase: media type tokens are case-insensitive and
    // normalizing helps cross-language / proxy interoperability.
    msg.extend(
        content_type
            .as_bytes()
            .iter()
            .map(|b| b.to_ascii_lowercase()),
    );
    msg.extend_from_slice(b"\n");
    msg.extend_from_slice(body);
    msg
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Ord, PartialOrd)]
#[serde(rename_all = "UPPERCASE")]
pub enum Layer {
    A,
    B,
    C,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScreenshotClip {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub enum Action {
    Open {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
    Snapshot,
    GetText {
        selector: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
    Screenshot {
        full_page: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        clip: Option<ScreenshotClip>,
    },
    GetAttribute {
        selector: String,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
    GetTitle,
    GetUrl,
    GetCookies,
    ListElements,
    Click {
        selector: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
    Type {
        selector: String,
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
    Scroll {
        x: i32,
        y: i32,
    },
    Select {
        selector: String,
        value: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
    Hover {
        selector: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
    WaitForSelector {
        selector: String,
        timeout_ms: Option<u64>,
    },
    GoBack,
    GoForward,
    WaitForNavigation {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait_until: Option<String>,
    },
    EvaluateScript {
        script: String,
    },
    GetLocalStorage {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<String>,
    },
    CustomPlaywright {
        name: String,
        args: JsonValue,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomainWhitelist {
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<u8>,
    pub target_url: String,
    pub actions: Vec<PlanStep>,
    #[serde(default)]
    pub whitelist: Option<DomainWhitelist>,
    #[serde(default = "default_continue_on_error")]
    pub continue_on_error: bool,
}

fn default_continue_on_error() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OnErrorSimple {
    Skip,
    Abort,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum OnErrorPolicy {
    Simple(OnErrorSimple),
    Retry { retry: u32 },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum PlanStep {
    Action(Action),
    Step {
        action: Action,
        #[serde(default)]
        on_error: Option<OnErrorPolicy>,
    },
}

impl From<Action> for PlanStep {
    fn from(value: Action) -> Self {
        Self::Action(value)
    }
}

impl PlanStep {
    pub fn action(&self) -> &Action {
        match self {
            Self::Action(action) => action,
            Self::Step { action, .. } => action,
        }
    }

    pub fn on_error(&self) -> Option<&OnErrorPolicy> {
        match self {
            Self::Action(_) => None,
            Self::Step { on_error, .. } => on_error.as_ref(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanResponse {
    pub plan_id: String,
    pub plan_hash: String,
    pub expires_at: String,
    pub target_domain: String,
    pub layers_required: Vec<Layer>,
    pub side_effects: Vec<String>,
    pub commit_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    #[serde(default)]
    pub immediate: Option<JobResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommitRequest {
    pub plan_id: String,
    pub plan_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Completed,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActionOutcome {
    pub action: Action,
    pub ok: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceRecord {
    pub job_id: String,
    pub seq: u32,
    pub action: Action,
    pub ok: bool,
    pub summary: String,
    pub timestamp: String,
    pub prev_hash: Option<String>,
    pub hash: String,
    #[serde(default)]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobResult {
    pub job_id: String,
    pub status: JobStatus,
    pub evidence_head_hash: String,
    pub outcomes: Vec<ActionOutcome>,
}
