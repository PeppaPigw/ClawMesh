import test from "node:test";
import assert from "node:assert/strict";

import { mkdtemp, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import net from "node:net";
import { fileURLToPath } from "node:url";

import { loadKeyFile } from "./crypto.js";
import { ClawMeshClient } from "./client.js";

function integrationEnabled(): boolean {
  return String(process.env.CLAWMESH_INTEGRATION || "").trim() === "1";
}

async function pickFreePort(): Promise<number> {
  return await new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close(() => reject(new Error("failed to bind ephemeral port")));
        return;
      }
      const port = addr.port;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

async function waitForHealth(url: string, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let lastErr: unknown = null;
  while (Date.now() < deadline) {
    try {
      const resp = await fetch(url, { method: "GET" });
      const json = (await resp.json().catch(() => null)) as any;
      if (resp.ok && json && typeof json === "object" && json.ok) return;
      lastErr = { status: resp.status, json };
    } catch (e) {
      lastErr = e;
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`worker did not become healthy in time: ${String(lastErr)}`);
}

async function ensureWorkerBuilt(repoRoot: string): Promise<string> {
  const bin = join(repoRoot, "target", "debug", "clawmesh-worker");
  try {
    const s = await stat(bin);
    if (s.isFile()) return bin;
  } catch {
    // Build only when integration is explicitly enabled.
  }

  await new Promise<void>((resolve, reject) => {
    const child = spawn("cargo", ["build", "-p", "clawmesh-worker"], {
      cwd: repoRoot,
      stdio: "inherit",
    });
    child.on("error", reject);
    child.on("exit", (code) => {
      if (code === 0) resolve();
      else reject(new Error(`cargo build failed: exit=${code}`));
    });
  });
  return bin;
}

test("TS SDK integration: plan -> commit/immediate -> verify evidence", { skip: !integrationEnabled() }, async (t) => {
  const repoRoot = fileURLToPath(new URL("../..", import.meta.url));

  const home = await mkdtemp(join(tmpdir(), "clawmesh-ts-it-"));
  t.after(async () => {
    await rm(home, { recursive: true, force: true });
  });

  const port = await pickFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;

  const cfg = [
    `bind: "127.0.0.1:${port}"`,
    `executor: "mock"`,
    `plan_ttl_seconds: 300`,
    `nonce_ttl_seconds: 600`,
    `timestamp_tolerance_seconds: 30`,
    `job_timeout_seconds: 120`,
    `max_request_body_bytes: 2097152`,
    `pair_rate_limit_capacity: 30`,
    `pair_rate_limit_window_seconds: 60`,
    `fingerprint_rate_limit_capacity: 100`,
    `fingerprint_rate_limit_window_seconds: 60`,
    `layer_c_enabled: false`,
    `metrics_enabled: false`,
    `webhooks_enabled: false`,
    `evidence_compress_after_bytes: 52428800`,
    `audit_rotate_max_bytes: 52428800`,
    `audit_rotate_keep: 3`,
  ].join("\n");

  await writeFile(join(home, "config.yml"), `${cfg}\n`, "utf-8");

  const workerBin = await ensureWorkerBuilt(repoRoot);

  const child = spawn(workerBin, [], {
    cwd: repoRoot,
    env: {
      ...process.env,
      CLAWMESH_HOME: home,
      RUST_LOG: process.env.RUST_LOG || "clawmesh_worker=warn",
    },
    stdio: "ignore",
  });

  t.after(async () => {
    child.kill("SIGTERM");
    await new Promise<void>((resolve) => child.once("exit", () => resolve()));
  });

  await waitForHealth(`${baseUrl}/health`);

  const keyPath = join(home, "key.json");
  const key = await loadKeyFile(keyPath);

  const c = new ClawMeshClient({
    baseUrl,
    privateKeyHex: key.private_key,
    publicKeyHex: key.public_key,
  });

  const { result } = await c.planAndCommit({
    target_url: "https://example.com",
    actions: [{ Open: { url: "https://example.com" } }, "Snapshot"],
  });

  assert.ok(result.job_id);

  const verified = await c.verifyJobEvidence(result.job_id);
  assert.equal(verified.verified, true, `evidence verify failed: ${verified.errors.join("; ")}`);
});
