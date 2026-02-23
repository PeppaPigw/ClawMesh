// SPDX-License-Identifier: MIT

use dashmap::DashMap;
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use clawmesh_types::{DomainWhitelist, Layer, PlanStep};

#[derive(Debug, Clone)]
pub struct PlanRecord {
    pub plan_id: String,
    pub plan_hash: String,
    pub job_id: String,
    pub requester_fingerprint: String,
    pub target_url: String,
    pub target_domain: String,
    pub actions: Vec<PlanStep>,
    pub whitelist: Option<DomainWhitelist>,
    pub continue_on_error: bool,
    pub layers_required: Vec<Layer>,
    pub side_effects: Vec<String>,
    pub expires_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
pub struct PlanCreate {
    pub requester_fingerprint: String,
    pub target_url: String,
    pub target_domain: String,
    pub actions: Vec<PlanStep>,
    pub whitelist: Option<DomainWhitelist>,
    pub continue_on_error: bool,
    pub layers_required: Vec<Layer>,
    pub side_effects: Vec<String>,
}

#[derive(Debug)]
pub struct PlanStore {
    ttl: Duration,
    plans: DashMap<String, PlanRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TakeForCommitError {
    UnknownOrExpired,
    PlanHashMismatch,
    RequesterMismatch,
}

impl PlanStore {
    pub fn new(ttl: std::time::Duration) -> Self {
        Self {
            ttl: Duration::seconds(ttl.as_secs() as i64),
            plans: DashMap::new(),
        }
    }

    pub fn spawn_cleanup(store: std::sync::Arc<Self>, interval: std::time::Duration) {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                store.purge_expired_all();
            }
        });
    }

    pub fn create(&self, req: PlanCreate) -> PlanRecord {
        let plan_id = format!("plan_{}", Uuid::new_v4());
        let job_id = format!("job_{}", Uuid::new_v4());
        let expires_at = OffsetDateTime::now_utc() + self.ttl;

        let expires_at_str = expires_at
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
        let input = serde_json::json!({
            "plan_id": &plan_id,
            "job_id": &job_id,
            "requester_fingerprint": &req.requester_fingerprint,
            "target_url": &req.target_url,
            "actions": &req.actions,
            "whitelist": &req.whitelist,
            "continue_on_error": req.continue_on_error,
            "expires_at": expires_at_str,
        });
        let plan_hash = plan_hash_from_value(&input);

        let record = PlanRecord {
            plan_id: plan_id.clone(),
            plan_hash,
            job_id,
            requester_fingerprint: req.requester_fingerprint,
            target_url: req.target_url,
            target_domain: req.target_domain,
            actions: req.actions,
            whitelist: req.whitelist,
            continue_on_error: req.continue_on_error,
            layers_required: req.layers_required,
            side_effects: req.side_effects,
            expires_at,
        };

        self.plans.insert(plan_id, record.clone());
        record
    }

    pub fn take_valid(&self, plan_id: &str) -> Result<PlanRecord, String> {
        let now = OffsetDateTime::now_utc();
        let record = self.plans.remove(plan_id).map(|(_, v)| v);
        match record {
            Some(record) if record.expires_at > now => Ok(record),
            Some(_) | None => Err("unknown or expired plan_id".to_string()),
        }
    }

    pub fn take_for_commit(
        &self,
        plan_id: &str,
        expected_plan_hash: &str,
        expected_requester_fingerprint: &str,
    ) -> Result<PlanRecord, TakeForCommitError> {
        use dashmap::mapref::entry::Entry;

        let now = OffsetDateTime::now_utc();
        match self.plans.entry(plan_id.to_string()) {
            Entry::Occupied(entry) => {
                if entry.get().expires_at <= now {
                    entry.remove_entry();
                    return Err(TakeForCommitError::UnknownOrExpired);
                }
                if entry.get().plan_hash != expected_plan_hash {
                    return Err(TakeForCommitError::PlanHashMismatch);
                }
                if entry.get().requester_fingerprint != expected_requester_fingerprint {
                    return Err(TakeForCommitError::RequesterMismatch);
                }
                Ok(entry.remove_entry().1)
            }
            Entry::Vacant(_) => Err(TakeForCommitError::UnknownOrExpired),
        }
    }

    pub fn peek_valid(&self, plan_id: &str) -> Option<PlanRecord> {
        let now = OffsetDateTime::now_utc();
        let record = self.plans.get(plan_id)?;
        if record.expires_at <= now {
            drop(record);
            let _ = self.plans.remove(plan_id);
            return None;
        }
        Some(record.clone())
    }

    fn purge_expired_all(&self) {
        let now = OffsetDateTime::now_utc();
        self.plans.retain(|_, v| v.expires_at > now);
    }
}

fn plan_hash_from_value(input: &serde_json::Value) -> String {
    let raw = crate::canonical_json::canonical_json_bytes(input);
    let mut hasher = Sha256::new();
    hasher.update(raw);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clawmesh_types::Action;

    #[test]
    fn plan_hash_is_stable_across_object_key_order() {
        let actions: Vec<PlanStep> = vec![Action::Snapshot.into(), Action::GetTitle.into()];
        let whitelist = Some(DomainWhitelist {
            domains: vec!["example.com".to_string()],
        });

        let expires_at = "2026-02-21T10:30:00Z";

        let v1 = serde_json::json!({
            "plan_id": "plan_x",
            "job_id": "job_x",
            "requester_fingerprint": "FP",
            "target_url": "https://example.com",
            "actions": &actions,
            "whitelist": &whitelist,
            "continue_on_error": true,
            "expires_at": expires_at,
        });

        // Same content, different key insertion order.
        let mut map = serde_json::Map::new();
        map.insert(
            "expires_at".to_string(),
            serde_json::Value::String(expires_at.to_string()),
        );
        map.insert(
            "whitelist".to_string(),
            serde_json::to_value(&whitelist).unwrap(),
        );
        map.insert(
            "actions".to_string(),
            serde_json::to_value(&actions).unwrap(),
        );
        map.insert(
            "target_url".to_string(),
            serde_json::Value::String("https://example.com".to_string()),
        );
        map.insert(
            "requester_fingerprint".to_string(),
            serde_json::Value::String("FP".to_string()),
        );
        map.insert(
            "continue_on_error".to_string(),
            serde_json::Value::Bool(true),
        );
        map.insert(
            "plan_id".to_string(),
            serde_json::Value::String("plan_x".to_string()),
        );
        map.insert(
            "job_id".to_string(),
            serde_json::Value::String("job_x".to_string()),
        );
        let v2 = serde_json::Value::Object(map);

        assert_eq!(plan_hash_from_value(&v1), plan_hash_from_value(&v2));
    }
}
