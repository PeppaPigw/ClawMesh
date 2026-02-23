// SPDX-License-Identifier: MIT

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use dashmap::DashMap;
use serde::Serialize;
use tokio::sync::{Mutex, broadcast};

use clawmesh_types::{Action, JobResult};

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum JobStreamEvent {
    Step {
        seq: u32,
        action: Action,
        ok: bool,
        summary: String,
    },
    Done {
        job: JobResult,
    },
    Error {
        error_code: String,
        message: String,
    },
}

#[derive(Debug, Clone)]
pub struct StoredEvent {
    pub id: u64,
    pub event: JobStreamEvent,
}

#[derive(Debug)]
struct JobStreamEntry {
    tx: broadcast::Sender<JobStreamEvent>,
    tx_enveloped: broadcast::Sender<StoredEvent>,
    terminal: Mutex<Option<JobStreamEvent>>,
    history: Mutex<VecDeque<StoredEvent>>,
    max_step_seq: AtomicI64,
}

#[derive(Debug)]
pub enum Subscription {
    Live {
        replay: Vec<StoredEvent>,
        rx: broadcast::Receiver<StoredEvent>,
    },
    ReplayOnly(Vec<StoredEvent>),
    Gap {
        earliest_id: u64,
        message: String,
    },
}

#[derive(Debug)]
pub struct JobStreams {
    entries: Arc<DashMap<String, Arc<JobStreamEntry>>>,
    retention: Duration,
}

const RAW_CHANNEL_CAPACITY: usize = 1024;
const ENVELOPED_CHANNEL_CAPACITY: usize = 1024;
const HISTORY_MAX: usize = 2048;

impl JobStreams {
    pub fn new(retention: Duration) -> Self {
        Self {
            entries: Arc::new(DashMap::new()),
            retention,
        }
    }

    pub fn ensure(&self, job_id: &str) -> broadcast::Sender<JobStreamEvent> {
        let entry = self
            .entries
            .entry(job_id.to_string())
            .or_insert_with(|| {
                // Buffer a reasonable number of events; consumers are expected to keep up.
                let (tx, _rx) = broadcast::channel(RAW_CHANNEL_CAPACITY);
                let (tx_enveloped, _rx_enveloped) = broadcast::channel(ENVELOPED_CHANNEL_CAPACITY);
                let entry = Arc::new(JobStreamEntry {
                    tx: tx.clone(),
                    tx_enveloped,
                    terminal: Mutex::new(None),
                    history: Mutex::new(VecDeque::new()),
                    max_step_seq: AtomicI64::new(-1),
                });
                spawn_recorder(Arc::clone(&entry));
                entry
            })
            .clone();
        entry.tx.clone()
    }

    pub async fn subscribe(
        &self,
        job_id: &str,
        last_event_id: Option<u64>,
    ) -> Option<Subscription> {
        let entry = self.entries.get(job_id)?.clone();

        let terminal = entry.terminal.lock().await.clone();
        let max_step_seq = entry.max_step_seq.load(Ordering::SeqCst);

        let replay = if let Some(last) = last_event_id {
            let history = entry.history.lock().await;
            if let Some(first) = history.front() {
                if last.saturating_add(1) < first.id {
                    return Some(Subscription::Gap {
                        earliest_id: first.id,
                        message: format!(
                            "client is too far behind to resume (last={last}, earliest_available={})",
                            first.id
                        ),
                    });
                }
            }
            history
                .iter()
                .filter(|e| e.id > last)
                .cloned()
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };

        if let Some(terminal) = terminal {
            let terminal_id = (max_step_seq + 1).max(0) as u64;
            let mut out = replay;
            if last_event_id.map(|id| id < terminal_id).unwrap_or(true)
                && out.last().map(|e| e.id) != Some(terminal_id)
            {
                out.push(StoredEvent {
                    id: terminal_id,
                    event: terminal,
                });
            }
            return Some(Subscription::ReplayOnly(out));
        }

        Some(Subscription::Live {
            replay,
            rx: entry.tx_enveloped.subscribe(),
        })
    }

    pub async fn finish(&self, job_id: &str, job: JobResult) {
        if let Some(entry) = self.entries.get(job_id) {
            *entry.terminal.lock().await = Some(JobStreamEvent::Done { job: job.clone() });
            let _ = entry.tx.send(JobStreamEvent::Done { job });
            self.spawn_cleanup(job_id.to_string());
        }
    }

    pub async fn fail(&self, job_id: &str, error_code: &str, message: &str) {
        if let Some(entry) = self.entries.get(job_id) {
            *entry.terminal.lock().await = Some(JobStreamEvent::Error {
                error_code: error_code.to_string(),
                message: message.to_string(),
            });
            let _ = entry.tx.send(JobStreamEvent::Error {
                error_code: error_code.to_string(),
                message: message.to_string(),
            });
            self.spawn_cleanup(job_id.to_string());
        }
    }

    fn spawn_cleanup(&self, job_id: String) {
        let retention = self.retention;
        let entries = Arc::clone(&self.entries);
        tokio::spawn(async move {
            tokio::time::sleep(retention).await;
            let _ = entries.remove(&job_id);
        });
    }
}

fn spawn_recorder(entry: Arc<JobStreamEntry>) {
    tokio::spawn(async move {
        let mut rx = entry.tx.subscribe();
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let id = match &ev {
                        JobStreamEvent::Step { seq, .. } => {
                            entry.max_step_seq.fetch_max(*seq as i64, Ordering::SeqCst);
                            *seq as u64
                        }
                        JobStreamEvent::Done { .. } | JobStreamEvent::Error { .. } => {
                            (entry.max_step_seq.load(Ordering::SeqCst) + 1).max(0) as u64
                        }
                    };

                    let stored = StoredEvent { id, event: ev };
                    {
                        let mut history = entry.history.lock().await;
                        history.push_back(stored.clone());
                        while history.len() > HISTORY_MAX {
                            history.pop_front();
                        }
                    }
                    let _ = entry.tx_enveloped.send(stored.clone());

                    if matches!(
                        stored.event,
                        JobStreamEvent::Done { .. } | JobStreamEvent::Error { .. }
                    ) {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => break,
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    // This should not happen in practice (the recorder is internal and fast),
                    // but if it does we cannot reliably reconstruct missed events.
                    continue;
                }
            }
        }
    });
}
