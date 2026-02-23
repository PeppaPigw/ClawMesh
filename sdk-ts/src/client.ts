import { newNonce, signEd25519Base64, signingMessage, utcRfc3339 } from "./crypto.js";
import { utf8ToBytes } from "@noble/hashes/utils";
import type {
  AuditEntry,
  CommitRequest,
  DevicesResponse,
  EvidenceRecord,
  Health,
  JobStreamEvent,
  JobResult,
  KeyRotateResponse,
  PairRequestBody,
  PairResponseBody,
  PlanRequest,
  PlanResponse,
  RevokeResponse,
} from "./types.js";
import { fingerprintForPublicKeyHex } from "./crypto.js";
import { verifyEvidenceRecords } from "./verify.js";

export type ClawMeshClientOptions = {
  baseUrl: string;
  privateKeyHex: string;
  publicKeyHex: string;
};

export class ClawMeshError extends Error {
  status: number;
  errorCode: string;

  constructor(status: number, errorCode: string, message: string) {
    const suffix = [errorCode, message].filter(Boolean).join(" ");
    super(`request failed: ${status} ${suffix}`.trim());
    this.status = status;
    this.errorCode = errorCode || "UNKNOWN";
  }
}

export class ClawMeshClient {
  private baseUrl: string;
  private privateKeyHex: string;
  private fingerprint: string;

  constructor(opts: ClawMeshClientOptions) {
    this.baseUrl = opts.baseUrl.replace(/\/+$/, "");
    this.privateKeyHex = opts.privateKeyHex;
    this.fingerprint = fingerprintForPublicKeyHex(opts.publicKeyHex);
  }

  async health(): Promise<Health> {
    const resp = await fetch(`${this.baseUrl}/health`);
    if (!resp.ok) throw new Error(`health failed: ${resp.status}`);
    return (await resp.json()) as Health;
  }

  async pairRequest(req: PairRequestBody): Promise<PairResponseBody> {
    return (await this.unsignedJson("POST", "/pair", req)) as PairResponseBody;
  }

  async pairConfirm(): Promise<{ paired: boolean }> {
    return (await this.signedJson("POST", "/pair/confirm", {})) as { paired: boolean };
  }

  async devices(): Promise<DevicesResponse> {
    return (await this.signedRequest("GET", "/devices")) as DevicesResponse;
  }

  async revokeDevice(fingerprint: string): Promise<RevokeResponse> {
    return (await this.signedRequest("DELETE", `/device/${encodeURIComponent(fingerprint)}`)) as RevokeResponse;
  }

  async keyRotate(newPublicKeyHex: string): Promise<KeyRotateResponse> {
    return (await this.signedJson("POST", "/key/rotate", { new_public_key: newPublicKeyHex })) as KeyRotateResponse;
  }

  async plan(req: PlanRequest): Promise<PlanResponse> {
    const schemaVersion = req.schema_version ?? 1;
    if (schemaVersion !== 1) {
      throw new Error(`unsupported schema_version (expected 1): ${schemaVersion}`);
    }
    const body = { ...req, schema_version: schemaVersion };
    return this.signedJson("POST", "/job/plan", body) as Promise<PlanResponse>;
  }

  async commit(req: CommitRequest): Promise<JobResult> {
    return this.signedJson("POST", "/job/commit", req) as Promise<JobResult>;
  }

  async planAndCommit(req: PlanRequest): Promise<{ plan: PlanResponse; result: JobResult }> {
    const plan = await this.plan(req);
    if (!plan.commit_required) {
      const immediate = plan.immediate ?? null;
      if (!immediate) {
        throw new Error("worker returned commit_required=false but no immediate job result");
      }
      return { plan, result: immediate };
    }

    const result = await this.commit({ plan_id: plan.plan_id, plan_hash: plan.plan_hash });
    return { plan, result };
  }

  async verifyJobEvidence(
    jobId: string,
  ): Promise<{ verified: boolean; errors: string[]; records: EvidenceRecord[] }> {
    const records = await this.jobEvidence(jobId);
    const devices = await this.devices();
    const workerPub = devices.self_public_key;
    const errors = await verifyEvidenceRecords(records, workerPub);
    return { verified: errors.length === 0, errors, records };
  }

  async jobEvidence(jobId: string): Promise<EvidenceRecord[]> {
    const path = `/job/${encodeURIComponent(jobId)}/evidence`;
    return (await this.signedRequest("GET", path)) as EvidenceRecord[];
  }

  async jobScreenshot(jobId: string, opts?: { seq?: number }): Promise<Uint8Array> {
    const base = `/job/${encodeURIComponent(jobId)}/screenshot`;
    const path = typeof opts?.seq === "number" ? `${base}?seq=${opts.seq}` : base;
    return this.signedBytes("GET", path);
  }

  async audit(limit = 50): Promise<AuditEntry[]> {
    const path = `/audit?limit=${encodeURIComponent(String(limit))}`;
    return (await this.signedRequest("GET", path)) as AuditEntry[];
  }

  async *streamJob(jobId: string): AsyncGenerator<JobStreamEvent> {
    const path = `/job/${encodeURIComponent(jobId)}/stream`;
    const maxReconnects = 3;
    let lastEventId: string | null = null;

    for (let attempt = 0; attempt <= maxReconnects; attempt += 1) {
      const extraHeaders: Record<string, string> | undefined =
        lastEventId !== null ? { "Last-Event-ID": lastEventId } : undefined;

      const resp = await this.signedFetch("GET", path, null, extraHeaders);
      if (!resp.ok) {
        const err = await this.tryJsonError(resp);
        throw new ClawMeshError(resp.status, err.errorCode, err.message);
      }
      if (!resp.body) {
        throw new Error("stream response has no body");
      }

      let terminal = false;
      for await (const msg of sseJsonStreamWithIds<JobStreamEvent>(resp.body)) {
        if (msg.id) lastEventId = msg.id;
        const ev = msg.data;
        yield ev;
        if (ev && typeof ev === "object" && (ev as any).type === "done") {
          terminal = true;
          break;
        }
        if (ev && typeof ev === "object" && (ev as any).type === "error") {
          terminal = true;
          break;
        }
      }

      if (terminal) return;
      if (attempt >= maxReconnects) {
        throw new Error("stream disconnected before terminal event (done/error)");
      }
      await sleepMs(reconnectDelayMs(attempt));
    }
  }

  async *streamPlanAndCommit(req: PlanRequest): AsyncGenerator<JobStreamEvent> {
    const plan = await this.plan(req);
    if (!plan.commit_required) {
      const immediate = plan.immediate ?? null;
      if (!immediate) {
        throw new Error("worker returned commit_required=false but no immediate job result");
      }
      yield { type: "done", job: immediate };
      return;
    }

    const jobId = String(plan.job_id || "");
    if (!jobId) {
      throw new Error("worker did not return job_id for commit-required plan");
    }

    const path = `/job/${encodeURIComponent(jobId)}/stream`;
    const maxReconnects = 3;
    let lastEventId: string | null = null;
    let commitPromise: Promise<JobResult> | null = null;

    for (let attempt = 0; attempt <= maxReconnects; attempt += 1) {
      const extraHeaders: Record<string, string> | undefined =
        lastEventId !== null ? { "Last-Event-ID": lastEventId } : undefined;

      // Important: open the stream first so we don't miss step 0 (the worker does not replay
      // by default unless Last-Event-ID is provided).
      const resp = await this.signedFetch("GET", path, null, extraHeaders);
      if (!resp.ok) {
        const err = await this.tryJsonError(resp);
        throw new ClawMeshError(resp.status, err.errorCode, err.message);
      }
      if (!resp.body) {
        throw new Error("stream response has no body");
      }

      if (!commitPromise) {
        commitPromise = this.commit({ plan_id: plan.plan_id, plan_hash: plan.plan_hash });
      }

      let terminal = false;
      for await (const msg of sseJsonStreamWithIds<JobStreamEvent>(resp.body)) {
        if (msg.id) lastEventId = msg.id;
        const ev = msg.data;
        yield ev;
        if (ev && typeof ev === "object" && (ev as any).type === "done") {
          terminal = true;
          break;
        }
        if (ev && typeof ev === "object" && (ev as any).type === "error") {
          terminal = true;
          break;
        }
      }

      if (terminal) break;
      if (attempt >= maxReconnects) {
        throw new Error("stream disconnected before terminal event (done/error)");
      }
      await sleepMs(reconnectDelayMs(attempt));
    }

    if (commitPromise) {
      await commitPromise;
    }
  }

  private async signedJson(method: string, path: string, body: unknown): Promise<unknown> {
    return this.signedRequest(method, path, body);
  }

  private async signedBytes(method: string, path: string): Promise<Uint8Array> {
    const resp = await this.signedFetch(method, path, null);
    if (!resp.ok) {
      const err = await this.tryJsonError(resp);
      throw new ClawMeshError(resp.status, err.errorCode, err.message);
    }
    return new Uint8Array(await resp.arrayBuffer());
  }

  private async signedRequest(method: string, path: string, body?: unknown): Promise<unknown> {
    const resp = await this.signedFetch(method, path, body ?? null);
    const json = await resp.json().catch(() => null);
    if (!resp.ok) {
      const err = await this.tryJsonErrorFromJson(json);
      throw new ClawMeshError(resp.status, err.errorCode, err.message);
    }
    return json;
  }

  private async signedFetch(
    method: string,
    path: string,
    body: unknown | null,
    extraHeaders?: Record<string, string>,
  ): Promise<Response> {
    const bodyBytes = body === null ? new Uint8Array(0) : utf8ToBytes(JSON.stringify(body));
    const ts = utcRfc3339();
    const nonce = newNonce();
    const upper = method.toUpperCase();
    const allowBody = upper !== "GET" && upper !== "HEAD";
    const hasBody = body !== null;
    const contentType = allowBody && hasBody ? "application/json" : "";
    const msg = signingMessage(method, path, ts, nonce, contentType, bodyBytes);
    const sigB64 = await signEd25519Base64(this.privateKeyHex, msg);

    const headers: Record<string, string> = {
      "X-ClawMesh-Fingerprint": this.fingerprint,
      "X-ClawMesh-Timestamp": ts,
      "X-ClawMesh-Nonce": nonce,
      "X-ClawMesh-Signature": sigB64,
    };

    if (contentType) headers["Content-Type"] = contentType;
    if (extraHeaders) Object.assign(headers, extraHeaders);

    return fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: allowBody && hasBody ? bodyBytes : undefined,
    });
  }

  private async unsignedJson(method: string, path: string, body: unknown): Promise<unknown> {
    const resp = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers: { "Content-Type": "application/json" },
      body: utf8ToBytes(JSON.stringify(body)),
    });
    const json = await resp.json().catch(() => null);
    if (!resp.ok) {
      const err = await this.tryJsonErrorFromJson(json);
      throw new ClawMeshError(resp.status, err.errorCode, err.message);
    }
    return json;
  }

  private async tryJsonError(resp: Response): Promise<{ errorCode: string; message: string }> {
    const json = await resp.json().catch(() => null);
    return this.tryJsonErrorFromJson(json);
  }

  private async tryJsonErrorFromJson(json: any): Promise<{ errorCode: string; message: string }> {
    const message =
      json && typeof json === "object" && "error" in json ? String((json as any).error) : "";
    const errorCode =
      json && typeof json === "object" && "error_code" in json ? String((json as any).error_code) : "";
    return { errorCode, message };
  }
}

function isFastRetryEnabled(): boolean {
  // Browser-safe: `process` may not exist.
  try {
    const env = (typeof process !== "undefined" ? (process as any).env : null) as
      | Record<string, string>
      | undefined
      | null;
    return env?.CLAWMESH_FAST_RETRY === "1";
  } catch {
    return false;
  }
}

function reconnectDelayMs(attempt: number): number {
  // Keep unit tests fast.
  if (isFastRetryEnabled()) return 10;
  if (attempt <= 0) return 1000;
  if (attempt === 1) return 4000;
  return 16000;
}

async function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function* sseJsonStreamWithIds<T>(
  body: ReadableStream<Uint8Array>,
): AsyncGenerator<{ id?: string; data: T }> {
  const decoder = new TextDecoder();
  const reader = body.getReader();
  let buffer = "";

  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      buffer = buffer.replace(/\r\n/g, "\n");

      for (;;) {
        const idx = buffer.indexOf("\n\n");
        if (idx === -1) break;

        const raw = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 2);

        let id: string | undefined;
        const dataLines: string[] = [];
        for (const line of raw.split("\n")) {
          if (line.startsWith(":")) continue;
          if (line.startsWith("id:")) {
            id = line.slice(3).trim();
            continue;
          }
          if (line.startsWith("data:")) {
            dataLines.push(line.slice(5).replace(/^ /, ""));
          }
        }
        if (!dataLines.length) continue;
        const data = dataLines.join("\n");
        yield { id, data: JSON.parse(data) as T };
      }
    }
  } finally {
    reader.releaseLock();
  }
}
