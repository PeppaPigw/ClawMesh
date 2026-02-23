// SPDX-License-Identifier: MIT

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;

use clawmesh_types::{Action, OnErrorPolicy, OnErrorSimple, PlanStep};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncBufReadExt;
use tokio::io::AsyncWriteExt;
use tokio::io::BufReader;
use tokio::process::Command;
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::broadcast;
use tokio::sync::{Mutex, Semaphore};
use tokio::time::Duration;
use tracing::Instrument;
use uuid::Uuid;

use crate::config::{Config, ExecutorMode};
use crate::job_stream::JobStreamEvent;

#[derive(Debug, Clone)]
pub struct ExecutedStep {
    pub action: Action,
    pub ok: bool,
    pub summary: String,
    pub screenshot_png: Option<Vec<u8>>,
}

const MOCK_TRANSPARENT_PNG_1X1: [u8; 70] = [
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0xDA, 0x63, 0xFC, 0xFF, 0x9F, 0xA1,
    0x1E, 0x00, 0x07, 0x82, 0x02, 0x7F, 0x3F, 0xD1, 0x75, 0x5F, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
    0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

pub async fn execute_actions(
    config: &Config,
    browser_pool: Option<&BrowserPool>,
    actions: &[PlanStep],
    allowed_domains: Option<&[String]>,
    continue_on_error: bool,
    progress: Option<&broadcast::Sender<JobStreamEvent>>,
) -> Result<Vec<ExecutedStep>, String> {
    let span = tracing::info_span!(
        "clawmesh.executor.run",
        executor = ?config.executor,
        steps = actions.len(),
        continue_on_error,
        steps_ok = tracing::field::Empty,
        steps_failed = tracing::field::Empty,
    );
    async move {
        let executed = match config.executor {
            ExecutorMode::Mock => Ok(execute_mock(actions, continue_on_error, progress)),
            ExecutorMode::PlaywrightNode => match browser_pool {
                Some(pool) => {
                    pool.execute(actions, allowed_domains, continue_on_error, progress)
                        .await
                }
                None => {
                    execute_playwright_node_oneshot(
                        config,
                        actions,
                        allowed_domains,
                        continue_on_error,
                        progress,
                    )
                    .await
                }
            },
        }?;

        let steps_ok = executed.iter().filter(|s| s.ok).count();
        let steps_failed = executed.len().saturating_sub(steps_ok);
        tracing::Span::current().record("steps_ok", steps_ok as i64);
        tracing::Span::current().record("steps_failed", steps_failed as i64);

        Ok(executed)
    }
    .instrument(span)
    .await
}

fn execute_mock(
    steps: &[PlanStep],
    continue_on_error: bool,
    progress: Option<&broadcast::Sender<JobStreamEvent>>,
) -> Vec<ExecutedStep> {
    let default_abort = !continue_on_error;
    let mut executed: Vec<ExecutedStep> = Vec::with_capacity(steps.len());

    for step in steps {
        let action = step.action();
        let retry = match step.on_error() {
            Some(OnErrorPolicy::Retry { retry }) => *retry,
            _ => 0,
        };

        let mut attempt = 0u32;
        let outcome = loop {
            attempt = attempt.saturating_add(1);
            let ok = !matches!(
                action,
                Action::EvaluateScript { .. }
                    | Action::GetLocalStorage { .. }
                    | Action::CustomPlaywright { .. }
            );
            let mut summary = mock_summary(action);
            if retry > 0 {
                summary = format!("{summary} (attempt {attempt}/{})", retry.saturating_add(1));
            }
            let screenshot_png = matches!(action, Action::Screenshot { .. })
                .then(|| MOCK_TRANSPARENT_PNG_1X1.to_vec());
            let step_outcome = ExecutedStep {
                action: action.clone(),
                ok,
                summary,
                screenshot_png,
            };

            if ok || attempt > retry {
                break step_outcome;
            }
        };
        let should_abort = if outcome.ok {
            false
        } else {
            match step.on_error() {
                Some(OnErrorPolicy::Simple(OnErrorSimple::Abort)) => true,
                Some(OnErrorPolicy::Simple(OnErrorSimple::Skip)) => false,
                Some(OnErrorPolicy::Retry { .. }) | None => default_abort,
            }
        };

        executed.push(outcome);
        if let Some(tx) = progress
            && let Some(last) = executed.last()
        {
            let _ = tx.send(JobStreamEvent::Step {
                seq: executed.len().saturating_sub(1) as u32,
                action: last.action.clone(),
                ok: last.ok,
                summary: last.summary.clone(),
            });
        }
        if should_abort {
            break;
        }
    }

    executed
}

fn mock_summary(action: &Action) -> String {
    match action {
        Action::Open { url, .. } => format!("navigated to {url} (mock)"),
        Action::Snapshot => "snapshot captured (mock)".to_string(),
        Action::GetText { selector, .. } => format!("get text from {selector} (mock)"),
        Action::Screenshot { full_page, clip } => format!(
            "screenshot captured full_page={} clip={} (mock)",
            full_page.unwrap_or(false),
            clip.is_some()
        ),
        Action::GetAttribute { selector, name, .. } => {
            format!("get attribute {name} from {selector} (mock)")
        }
        Action::GetTitle => "get title (mock)".to_string(),
        Action::GetUrl => "get url (mock)".to_string(),
        Action::GetCookies => "get cookies (mock)".to_string(),
        Action::ListElements => "list elements (mock)".to_string(),
        Action::Click { selector, .. } => format!("clicked {selector} (mock)"),
        Action::Type { selector, .. } => format!("filled {selector} (mock)"),
        Action::Scroll { x, y } => format!("scrolled by ({x},{y}) (mock)"),
        Action::Select {
            selector, value, ..
        } => format!("selected {value} on {selector} (mock)"),
        Action::Hover { selector, .. } => format!("hovered {selector} (mock)"),
        Action::WaitForSelector {
            selector,
            timeout_ms,
        } => format!(
            "waited for {selector} timeout={}ms (mock)",
            timeout_ms.unwrap_or(30_000)
        ),
        Action::GoBack => "go back (mock)".to_string(),
        Action::GoForward => "go forward (mock)".to_string(),
        Action::WaitForNavigation {
            timeout_ms,
            wait_until,
        } => format!(
            "wait for navigation timeout={}ms wait_until={:?} (mock)",
            timeout_ms.unwrap_or(30_000),
            wait_until
        ),
        Action::EvaluateScript { .. }
        | Action::GetLocalStorage { .. }
        | Action::CustomPlaywright { .. } => {
            "blocked: Layer C must be rejected before execution".to_string()
        }
    }
}

const DEFAULT_ACTION_TIMEOUT_MS: u64 = 30_000;

#[derive(Debug, Serialize)]
struct RpcRequest<T> {
    id: String,
    method: String,
    params: T,
}

#[derive(Debug, Deserialize)]
struct RpcResponse<T> {
    id: String,
    result: Option<T>,
    error: Option<RpcError>,
}

#[derive(Debug, Deserialize)]
struct RpcError {
    message: String,
}

#[derive(Debug, Serialize)]
struct InitParams {
    browser_path: String,
    headless: bool,
}

#[derive(Debug, Serialize)]
struct ExecuteParams<'a> {
    timeout_ms: u64,
    tmp_dir: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    allowed_domains: Option<&'a [String]>,
    continue_on_error: bool,
    actions: &'a [PlanStep],
}

#[derive(Debug, Deserialize)]
struct ExecuteResult {
    #[serde(default)]
    outcomes: Vec<RunnerOutcome>,
}

#[derive(Debug, Deserialize)]
struct RunnerOutcome {
    action: Action,
    ok: bool,
    summary: String,
    #[serde(default)]
    screenshot_png_path: Option<String>,
}

struct RunnerProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    stderr_task: tokio::task::JoinHandle<()>,
    last_used: Instant,
}

impl RunnerProcess {
    async fn spawn_and_init(config: &Config) -> Result<Self, String> {
        let mut runner = Self::spawn(config).await?;
        runner.init(config).await?;
        Ok(runner)
    }

    async fn spawn(config: &Config) -> Result<Self, String> {
        let mut child = Command::new(&config.node_binary)
            .arg("runner.mjs")
            .arg("--rpc")
            .current_dir(&config.agent_browser_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("spawn node runner: {e}"))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "runner stdin not captured".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "runner stdout not captured".to_string())?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| "runner stderr not captured".to_string())?;

        let stderr_task = tokio::spawn(async move {
            let mut r = BufReader::new(stderr);
            let mut line = String::new();
            loop {
                line.clear();
                match r.read_line(&mut line).await {
                    Ok(0) => break,
                    Ok(_) => {
                        let msg = line.trim_end().to_string();
                        if !msg.is_empty() {
                            tracing::debug!(line = %msg, "node runner stderr");
                        }
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "node runner stderr read failed");
                        break;
                    }
                }
            }
        });

        Ok(Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            stderr_task,
            last_used: Instant::now(),
        })
    }

    async fn init(&mut self, config: &Config) -> Result<(), String> {
        let browser_path = config
            .browser_path
            .as_ref()
            .ok_or_else(|| "executor=playwright requires browser_path".to_string())?;

        let params = InitParams {
            browser_path: browser_path.to_string_lossy().to_string(),
            headless: true,
        };

        let _: serde_json::Value = self.rpc("init", params, Duration::from_secs(30)).await?;
        Ok(())
    }

    async fn execute(
        &mut self,
        config: &Config,
        actions: &[PlanStep],
        allowed_domains: Option<&[String]>,
        continue_on_error: bool,
        progress: Option<&broadcast::Sender<JobStreamEvent>>,
    ) -> Result<Vec<ExecutedStep>, String> {
        let started = Instant::now();
        let tmp_dir = config.home_dir.join("tmp");
        tokio::fs::create_dir_all(&tmp_dir)
            .await
            .map_err(|e| e.to_string())?;

        let params = ExecuteParams {
            timeout_ms: DEFAULT_ACTION_TIMEOUT_MS,
            tmp_dir: tmp_dir.to_string_lossy().to_string(),
            allowed_domains,
            continue_on_error,
            actions,
        };

        let timeout = overall_timeout(
            actions.len(),
            Duration::from_millis(DEFAULT_ACTION_TIMEOUT_MS),
        );
        let steps = if let Some(tx) = progress {
            let mut streamed: Vec<RunnerOutcome> = Vec::new();
            let result: ExecuteResult = self
                .rpc_execute_stream(params, timeout, |outcome| {
                    let seq = streamed.len() as u32;
                    let _ = tx.send(JobStreamEvent::Step {
                        seq,
                        action: outcome.action.clone(),
                        ok: outcome.ok,
                        summary: outcome.summary.clone(),
                    });
                    streamed.push(outcome);
                })
                .await?;

            if !result.outcomes.is_empty() && result.outcomes.len() != streamed.len() {
                tracing::warn!(
                    streamed = streamed.len(),
                    final_outcomes = result.outcomes.len(),
                    "runner stream outcomes count mismatch"
                );
            }

            let mut steps = Vec::with_capacity(streamed.len());
            for outcome in streamed {
                let screenshot_png = if let Some(p) = outcome.screenshot_png_path {
                    Some(read_and_remove_tmp_png(&tmp_dir, &p).await?)
                } else {
                    None
                };
                steps.push(ExecutedStep {
                    action: outcome.action,
                    ok: outcome.ok,
                    summary: outcome.summary,
                    screenshot_png,
                });
            }
            steps
        } else {
            let result: ExecuteResult = self.rpc("execute", params, timeout).await?;
            let mut steps = Vec::with_capacity(result.outcomes.len());
            for outcome in result.outcomes {
                let screenshot_png = if let Some(p) = outcome.screenshot_png_path {
                    Some(read_and_remove_tmp_png(&tmp_dir, &p).await?)
                } else {
                    None
                };
                steps.push(ExecutedStep {
                    action: outcome.action,
                    ok: outcome.ok,
                    summary: outcome.summary,
                    screenshot_png,
                });
            }
            steps
        };

        self.last_used = Instant::now();
        tracing::info!(
            steps = steps.len(),
            elapsed_ms = started.elapsed().as_millis() as u64,
            "playwright node execution completed"
        );
        Ok(steps)
    }

    async fn ping(&mut self) -> Result<(), String> {
        let _: serde_json::Value = self
            .rpc("ping", serde_json::json!({}), Duration::from_secs(2))
            .await?;
        Ok(())
    }

    async fn rpc<P, R>(&mut self, method: &str, params: P, timeout: Duration) -> Result<R, String>
    where
        P: Serialize,
        R: for<'de> Deserialize<'de>,
    {
        let id = Uuid::new_v4().to_string();
        let req = RpcRequest {
            id: id.clone(),
            method: method.to_string(),
            params,
        };
        let mut line = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
        line.push(b'\n');
        self.stdin
            .write_all(&line)
            .await
            .map_err(|e| format!("write runner stdin: {e}"))?;
        self.stdin
            .flush()
            .await
            .map_err(|e| format!("flush runner stdin: {e}"))?;

        let mut resp_line = String::new();
        let n = tokio::time::timeout(timeout, self.stdout.read_line(&mut resp_line))
            .await
            .map_err(|_| "runner rpc timed out".to_string())?
            .map_err(|e| format!("read runner stdout: {e}"))?;
        if n == 0 {
            return Err("runner closed stdout".to_string());
        }

        let resp: RpcResponse<R> = serde_json::from_str(&resp_line).map_err(|e| {
            truncate_err(&format!("invalid runner rpc json: {e}\nline: {resp_line}"))
        })?;
        if resp.id != id {
            return Err("runner rpc id mismatch".to_string());
        }
        if let Some(err) = resp.error {
            return Err(truncate_err(&format!("runner rpc error: {}", err.message)));
        }
        resp.result
            .ok_or_else(|| "runner rpc response missing result".to_string())
    }

    async fn rpc_execute_stream<F>(
        &mut self,
        params: ExecuteParams<'_>,
        timeout: Duration,
        mut on_event: F,
    ) -> Result<ExecuteResult, String>
    where
        F: FnMut(RunnerOutcome),
    {
        #[derive(Deserialize)]
        struct StreamMsg {
            id: String,
            #[serde(default)]
            result: Option<ExecuteResult>,
            #[serde(default)]
            event: Option<RunnerOutcome>,
            #[serde(default)]
            error: Option<RpcError>,
        }

        let id = Uuid::new_v4().to_string();
        let req = RpcRequest {
            id: id.clone(),
            method: "execute_stream".to_string(),
            params,
        };
        let mut line = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
        line.push(b'\n');
        self.stdin
            .write_all(&line)
            .await
            .map_err(|e| format!("write runner stdin: {e}"))?;
        self.stdin
            .flush()
            .await
            .map_err(|e| format!("flush runner stdin: {e}"))?;

        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let mut resp_line = String::new();
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err("runner rpc timed out".to_string());
            }
            let remaining = deadline - now;
            let n = tokio::time::timeout(remaining, self.stdout.read_line(&mut resp_line))
                .await
                .map_err(|_| "runner rpc timed out".to_string())?
                .map_err(|e| format!("read runner stdout: {e}"))?;
            if n == 0 {
                return Err("runner closed stdout".to_string());
            }

            let resp: StreamMsg = serde_json::from_str(&resp_line).map_err(|e| {
                truncate_err(&format!("invalid runner rpc json: {e}\nline: {resp_line}"))
            })?;
            if resp.id != id {
                return Err("runner rpc id mismatch".to_string());
            }
            if let Some(err) = resp.error {
                return Err(truncate_err(&format!("runner rpc error: {}", err.message)));
            }
            if let Some(event) = resp.event {
                on_event(event);
                continue;
            }
            if let Some(result) = resp.result {
                return Ok(result);
            }
            return Err("runner rpc response missing result".to_string());
        }
    }

    async fn shutdown(mut self) {
        let _ = self
            .rpc::<_, serde_json::Value>("shutdown", serde_json::json!({}), Duration::from_secs(2))
            .await;
        self.kill_now().await;
    }

    async fn kill_now(mut self) {
        self.stderr_task.abort();
        let _ = self.child.kill().await;
        let _ = tokio::time::timeout(Duration::from_secs(5), self.child.wait()).await;
    }
}

pub struct BrowserPool {
    config: Arc<Config>,
    permits: Arc<Semaphore>,
    available: Mutex<Vec<RunnerProcess>>,
    idle_timeout: Duration,
}

impl BrowserPool {
    pub async fn new(config: Arc<Config>) -> Result<Arc<Self>, String> {
        let pool = Arc::new(Self {
            permits: Arc::new(Semaphore::new(config.browser_pool_size)),
            available: Mutex::new(Vec::new()),
            idle_timeout: config.browser_idle_timeout,
            config,
        });

        // Pre-warm a runner/browser so the first job doesn't pay startup cost.
        let runner = RunnerProcess::spawn_and_init(&pool.config).await?;
        pool.available.lock().await.push(runner);

        Self::spawn_idle_reaper(Arc::clone(&pool));
        Self::spawn_health_monitor(Arc::clone(&pool));
        Ok(pool)
    }

    pub async fn execute(
        &self,
        actions: &[PlanStep],
        allowed_domains: Option<&[String]>,
        continue_on_error: bool,
        progress: Option<&broadcast::Sender<JobStreamEvent>>,
    ) -> Result<Vec<ExecutedStep>, String> {
        let _permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| "browser pool closed".to_string())?;

        let mut runner = self.acquire_runner().await?;
        let timeout = overall_timeout(
            actions.len(),
            Duration::from_millis(DEFAULT_ACTION_TIMEOUT_MS),
        );

        let result = tokio::time::timeout(
            timeout,
            runner.execute(
                &self.config,
                actions,
                allowed_domains,
                continue_on_error,
                progress,
            ),
        )
        .await;
        match result {
            Ok(Ok(steps)) => {
                self.release_runner(runner).await;
                Ok(steps)
            }
            Ok(Err(e)) => {
                runner.shutdown().await;
                Err(e)
            }
            Err(_) => {
                runner.kill_now().await;
                Err("node runner timed out".to_string())
            }
        }
    }

    async fn acquire_runner(&self) -> Result<RunnerProcess, String> {
        let maybe = { self.available.lock().await.pop() };
        if let Some(runner) = maybe {
            if runner.last_used.elapsed() > self.idle_timeout {
                runner.kill_now().await;
            } else {
                return Ok(runner);
            }
        }
        RunnerProcess::spawn_and_init(&self.config).await
    }

    async fn release_runner(&self, runner: RunnerProcess) {
        self.available.lock().await.push(runner);
    }

    fn spawn_idle_reaper(pool: Arc<Self>) {
        let interval = pool
            .idle_timeout
            .checked_div(2)
            .unwrap_or(Duration::from_secs(30))
            .max(Duration::from_secs(5));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                let mut expired: Vec<RunnerProcess> = Vec::new();
                {
                    let mut avail = pool.available.lock().await;
                    let now = Instant::now();
                    let mut keep: Vec<RunnerProcess> = Vec::with_capacity(avail.len());
                    while let Some(r) = avail.pop() {
                        if now.duration_since(r.last_used) > pool.idle_timeout {
                            expired.push(r);
                        } else {
                            keep.push(r);
                        }
                    }
                    *avail = keep;
                }
                for runner in expired {
                    runner.kill_now().await;
                }
            }
        });
    }

    fn spawn_health_monitor(pool: Arc<Self>) {
        tokio::spawn(async move {
            let interval = if cfg!(test) {
                Duration::from_millis(50)
            } else {
                Duration::from_secs(30)
            };
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                pool.health_monitor_tick().await;
            }
        });
    }

    async fn health_monitor_tick(&self) {
        let mut runners = {
            let mut avail = self.available.lock().await;
            avail.drain(..).collect::<Vec<_>>()
        };

        let mut healthy: Vec<RunnerProcess> = Vec::new();
        for mut runner in runners.drain(..) {
            let exited = match runner.child.try_wait() {
                Ok(Some(status)) => {
                    tracing::warn!(?status, "node runner exited while idle; restarting");
                    true
                }
                Ok(None) => false,
                Err(e) => {
                    tracing::warn!(error = %e, "node runner try_wait failed; restarting");
                    true
                }
            };
            if exited {
                runner.kill_now().await;
                continue;
            }

            if let Err(e) = runner.ping().await {
                tracing::warn!(error = %e, "node runner ping failed; restarting");
                runner.kill_now().await;
                continue;
            }
            healthy.push(runner);
        }

        // Keep at least one warm runner when the pool is idle, so the next job
        // doesn't pay cold start cost.
        let pool_idle = self.permits.available_permits() >= self.config.browser_pool_size;
        if healthy.is_empty() && pool_idle {
            match RunnerProcess::spawn_and_init(&self.config).await {
                Ok(runner) => healthy.push(runner),
                Err(e) => {
                    tracing::warn!(error = %e, "failed to respawn warm node runner");
                }
            }
        }

        self.available.lock().await.extend(healthy);
    }
}

async fn execute_playwright_node_oneshot(
    config: &Config,
    actions: &[PlanStep],
    allowed_domains: Option<&[String]>,
    continue_on_error: bool,
    progress: Option<&broadcast::Sender<JobStreamEvent>>,
) -> Result<Vec<ExecutedStep>, String> {
    let mut runner = RunnerProcess::spawn_and_init(config).await?;
    let timeout = overall_timeout(
        actions.len(),
        Duration::from_millis(DEFAULT_ACTION_TIMEOUT_MS),
    );
    let result = tokio::time::timeout(
        timeout,
        runner.execute(
            config,
            actions,
            allowed_domains,
            continue_on_error,
            progress,
        ),
    )
    .await;
    match result {
        Ok(Ok(steps)) => {
            runner.shutdown().await;
            Ok(steps)
        }
        Ok(Err(e)) => {
            runner.shutdown().await;
            Err(e)
        }
        Err(_) => {
            runner.kill_now().await;
            Err("node runner timed out".to_string())
        }
    }
}

fn overall_timeout(steps: usize, per_step: Duration) -> Duration {
    let per = std::cmp::max(per_step, Duration::from_secs(1));
    let total = per.saturating_mul(std::cmp::max(1, steps) as u32);
    std::cmp::min(total + Duration::from_secs(15), Duration::from_secs(300))
}

async fn read_and_remove_tmp_png(tmp_dir: &Path, raw_path: &str) -> Result<Vec<u8>, String> {
    let p = PathBuf::from(raw_path);
    let canon_tmp = tokio::fs::canonicalize(tmp_dir)
        .await
        .map_err(|e| e.to_string())?;
    let canon_file = tokio::fs::canonicalize(&p)
        .await
        .map_err(|e| format!("invalid screenshot path: {e}"))?;

    if !canon_file.starts_with(&canon_tmp) {
        return Err("refusing to read screenshot outside tmp dir".to_string());
    }
    if canon_file.extension().and_then(|s| s.to_str()) != Some("png") {
        return Err("refusing non-png screenshot".to_string());
    }

    let bytes = tokio::fs::read(&canon_file)
        .await
        .map_err(|e| e.to_string())?;
    let _ = tokio::fs::remove_file(&canon_file).await;
    Ok(bytes)
}

fn truncate_err(msg: &str) -> String {
    const LIMIT: usize = 4000;
    if msg.len() <= LIMIT {
        msg.to_string()
    } else {
        format!("{}…", &msg[..LIMIT])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn browser_pool_health_monitor_drops_exited_runner() {
        let tmp = tempfile::tempdir().unwrap();

        let config = Arc::new(Config {
            bind: "127.0.0.1:0".to_string(),
            tls_cert: None,
            tls_key: None,
            tls_client_ca: None,
            home_dir: tmp.path().to_path_buf(),
            key_passphrase: None,
            require_key_encryption: false,
            key_file: tmp.path().join("key.json"),
            public_key_file: tmp.path().join("key.pub"),
            peers_file: tmp.path().join("peers.yml"),
            webhooks_file: tmp.path().join("webhooks.json"),
            web_ui_dir: None,
            audit_log_file: tmp.path().join("audit.jsonl"),
            evidence_dir: tmp.path().join("evidence"),
            evidence_retention_days: None,
            evidence_compress_after_bytes: 1,
            audit_rotate_max_bytes: 1,
            audit_rotate_keep: 1,
            max_actions_per_job: 100,
            max_evidence_records_per_job: 200,
            plan_ttl: Duration::from_secs(300),
            nonce_ttl: Duration::from_secs(600),
            timestamp_tolerance: Duration::from_secs(30),
            job_timeout: Duration::from_secs(120),
            max_request_body_bytes: 1024 * 1024,
            metrics_enabled: false,
            webhooks_enabled: false,
            webhooks_allowed_url_prefixes: Vec::new(),
            layer_c_enabled: false,
            executor: ExecutorMode::PlaywrightNode,
            node_binary: "true".to_string(),
            agent_browser_dir: tmp.path().join("agent-browser"),
            browser_path: None,
            browser_sha256: None,
            browser_pool_size: 1,
            browser_idle_timeout: Duration::from_secs(300),
            key_rotate_requires_local_approval: false,
            pair_challenge_secret: None,
            pair_pending_capacity: 1,
            pair_rate_limit_capacity: 1,
            pair_rate_limit_window: Duration::from_secs(60),
            fingerprint_rate_limit_capacity: 1,
            fingerprint_rate_limit_window: Duration::from_secs(60),
        });

        let pool = Arc::new(BrowserPool {
            config: Arc::clone(&config),
            permits: Arc::new(Semaphore::new(1)),
            available: Mutex::new(Vec::new()),
            idle_timeout: Duration::from_secs(300),
        });

        // Hold the permit so the health monitor does not try to respawn a warm runner.
        let _permit = pool.permits.clone().acquire_owned().await.unwrap();

        // Create a runner that has already exited.
        let mut child = Command::new("true")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();

        let stderr_task = tokio::spawn(async move {
            let mut r = BufReader::new(stderr);
            let mut line = String::new();
            loop {
                line.clear();
                match r.read_line(&mut line).await {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        });

        let mut runner = RunnerProcess {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            stderr_task,
            last_used: Instant::now(),
        };
        let _ = runner.child.wait().await;

        pool.available.lock().await.push(runner);
        assert_eq!(pool.available.lock().await.len(), 1);

        pool.health_monitor_tick().await;

        assert_eq!(pool.available.lock().await.len(), 0);
    }
}
