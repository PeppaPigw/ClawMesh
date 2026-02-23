import { loadKeyFile } from "@clawmesh/sdk";
import { ClawMeshClient } from "@clawmesh/sdk";
import type { JobStreamEvent, PlanRequest } from "@clawmesh/sdk";

function argValue(name: string, fallback?: string): string | undefined {
  const idx = process.argv.indexOf(name);
  if (idx === -1) return fallback;
  return process.argv[idx + 1] ?? fallback;
}

const worker = argValue("--worker", "http://127.0.0.1:9340")!;
const keyPath =
  argValue("--key") ?? `${process.env.HOME ?? process.env.USERPROFILE ?? "."}/.clawmesh/key.json`;

const key = await loadKeyFile(keyPath);
const client = new ClawMeshClient({
  baseUrl: worker,
  privateKeyHex: key.private_key,
  publicKeyHex: key.public_key,
});

const req: PlanRequest = {
  target_url: "https://example.com",
  actions: [
    { Open: { url: "https://example.com" } },
    "Snapshot",
    { Screenshot: { full_page: true } },
  ],
};

for await (const ev of client.streamPlanAndCommit(req)) {
  const e = ev as JobStreamEvent;
  if (e.type === "step") {
    const mark = e.ok ? "OK" : "FAIL";
    console.log(`[${mark}] step seq=${e.seq} ${e.summary}`);
    continue;
  }
  if (e.type === "done") {
    console.log("done:", e.job.job_id, e.job.status, e.job.evidence_head_hash);
    continue;
  }
  if (e.type === "error") {
    console.error("error:", e.error_code, e.message);
    break;
  }
}

