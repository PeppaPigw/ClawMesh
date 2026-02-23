import test from "node:test";
import assert from "node:assert/strict";

import { ClawMeshClient, ClawMeshError } from "./client.js";
import { computeEvidenceHash } from "./verify.js";

function fixedHex(byte: number, len: number): string {
  return Buffer.alloc(len, byte).toString("hex");
}

test("signed GET requests include signature headers and omit Content-Type", async () => {
  const privHex = fixedHex(3, 32);
  const pubHex = fixedHex(4, 32);

  const calls: Array<{ url: string; init?: any }> = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (url: any, init?: any) => {
    calls.push({ url: String(url), init });
    const body = JSON.stringify({ self_fingerprint: "FP", self_public_key: "PUB", peers: [] });
    return new Response(body, { status: 200, headers: { "content-type": "application/json" } });
  }) as any;

  try {
    const c = new ClawMeshClient({ baseUrl: "http://worker", privateKeyHex: privHex, publicKeyHex: pubHex });
    await c.devices();
  } finally {
    globalThis.fetch = originalFetch;
  }

  assert.equal(calls.length, 1);
  const headers = calls[0].init?.headers as Record<string, string>;
  assert.ok(headers["X-ClawMesh-Fingerprint"]);
  assert.ok(headers["X-ClawMesh-Timestamp"]);
  assert.ok(headers["X-ClawMesh-Nonce"]);
  assert.ok(headers["X-ClawMesh-Signature"]);
  assert.ok(!("Content-Type" in headers));
});

test("signed POST requests include Content-Type and bubble worker error messages", async () => {
  const privHex = fixedHex(5, 32);
  const pubHex = fixedHex(6, 32);

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (_url: any, init?: any) => {
    const headers = init?.headers as Record<string, string>;
    assert.equal(headers["Content-Type"], "application/json");
    const body = JSON.stringify({ error: "nope", error_code: "DOMAIN_NOT_WHITELISTED" });
    return new Response(body, { status: 403, headers: { "content-type": "application/json" } });
  }) as any;

  try {
    const c = new ClawMeshClient({ baseUrl: "http://worker", privateKeyHex: privHex, publicKeyHex: pubHex });
    await assert.rejects(async () => c.plan({ target_url: "https://example.com", actions: ["Snapshot"] }), (err: any) => {
      assert.ok(err instanceof ClawMeshError);
      assert.equal(err.status, 403);
      assert.equal(err.errorCode, "DOMAIN_NOT_WHITELISTED");
      assert.match(String(err), /403.*DOMAIN_NOT_WHITELISTED.*nope/);
      return true;
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("planAndCommit returns immediate job for Layer A", async () => {
  const privHex = fixedHex(7, 32);
  const pubHex = fixedHex(8, 32);

  const calls: Array<{ url: string; init?: any }> = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (url: any, init?: any) => {
    calls.push({ url: String(url), init });
    if (String(url).endsWith("/job/plan")) {
      const body = JSON.stringify({
        plan_id: "plan_x",
        plan_hash: "sha256:plan",
        expires_at: "2026-02-21T00:00:00Z",
        target_domain: "example.com",
        layers_required: ["A"],
        side_effects: [],
        commit_required: false,
        immediate: {
          job_id: "job_x",
          status: "completed",
          evidence_head_hash: "sha256:head",
          outcomes: [],
        },
      });
      return new Response(body, { status: 200, headers: { "content-type": "application/json" } });
    }
    throw new Error(`unexpected fetch: ${url}`);
  }) as any;

  try {
    const c = new ClawMeshClient({ baseUrl: "http://worker", privateKeyHex: privHex, publicKeyHex: pubHex });
    const { result } = await c.planAndCommit({ target_url: "https://example.com", actions: ["Snapshot"] });
    assert.equal(result.job_id, "job_x");
  } finally {
    globalThis.fetch = originalFetch;
  }

  assert.equal(calls.length, 1);
});

test("planAndCommit commits when commit_required=true", async () => {
  const privHex = fixedHex(9, 32);
  const pubHex = fixedHex(10, 32);

  const calls: Array<{ url: string; init?: any }> = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (url: any, init?: any) => {
    calls.push({ url: String(url), init });
    if (String(url).endsWith("/job/plan")) {
      const body = JSON.stringify({
        plan_id: "plan_commit",
        plan_hash: "sha256:plan",
        expires_at: "2026-02-21T00:00:00Z",
        target_domain: "example.com",
        layers_required: ["B"],
        side_effects: ["click"],
        commit_required: true,
        immediate: null,
      });
      return new Response(body, { status: 200, headers: { "content-type": "application/json" } });
    }
    if (String(url).endsWith("/job/commit")) {
      const bodyText = Buffer.from(init?.body ?? Buffer.alloc(0)).toString("utf-8");
      const parsed = JSON.parse(bodyText);
      assert.equal(parsed.plan_id, "plan_commit");
      assert.equal(parsed.plan_hash, "sha256:plan");
      const body = JSON.stringify({
        job_id: "job_committed",
        status: "completed",
        evidence_head_hash: "sha256:head",
        outcomes: [],
      });
      return new Response(body, { status: 200, headers: { "content-type": "application/json" } });
    }
    throw new Error(`unexpected fetch: ${url}`);
  }) as any;

  try {
    const c = new ClawMeshClient({ baseUrl: "http://worker", privateKeyHex: privHex, publicKeyHex: pubHex });
    const { result } = await c.planAndCommit({ target_url: "https://example.com", actions: ["Snapshot"] });
    assert.equal(result.job_id, "job_committed");
  } finally {
    globalThis.fetch = originalFetch;
  }

  assert.equal(calls.length, 2);
});

test("verifyJobEvidence fetches evidence + devices and verifies signatures", async () => {
  const privHex = fixedHex(11, 32);
  const pubHex = fixedHex(12, 32);

  const jobId = "job_00000000-0000-0000-0000-000000000000";
  const unsigned: any = {
    job_id: jobId,
    seq: 0,
    action: "Snapshot",
    ok: true,
    summary: "ok",
    timestamp: "2026-02-21T00:00:00Z",
  };
  const h0 = computeEvidenceHash(unsigned);
  const record: any = { ...unsigned, prev_hash: null, hash: h0, signature: null };

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (url: any, _init?: any) => {
    if (String(url).includes(`/job/${encodeURIComponent(jobId)}/evidence`)) {
      return new Response(JSON.stringify([record]), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (String(url).endsWith("/devices")) {
      return new Response(
        JSON.stringify({ self_fingerprint: "FP", self_public_key: fixedHex(1, 32), peers: [] }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    throw new Error(`unexpected fetch: ${url}`);
  }) as any;

  try {
    const c = new ClawMeshClient({ baseUrl: "http://worker", privateKeyHex: privHex, publicKeyHex: pubHex });
    const out = await c.verifyJobEvidence(jobId);
    assert.equal(out.verified, false);
    assert.ok(out.errors.some((e) => e.includes("missing evidence signature")));
  } finally {
    globalThis.fetch = originalFetch;
  }
});

function sseBody(text: string): ReadableStream<Uint8Array> {
  const enc = new TextEncoder();
  return new ReadableStream({
    start(controller) {
      controller.enqueue(enc.encode(text));
      controller.close();
    },
  });
}

test("streamJob reconnects with Last-Event-ID and yields terminal event", async () => {
  process.env.CLAWMESH_FAST_RETRY = "1";
  const privHex = fixedHex(13, 32);
  const pubHex = fixedHex(14, 32);

  const calls: Array<{ url: string; init?: any }> = [];
  let n = 0;
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (url: any, init?: any) => {
    calls.push({ url: String(url), init });
    n += 1;

    if (!String(url).includes("/job/job_x/stream")) {
      throw new Error(`unexpected fetch: ${url}`);
    }

    if (n === 1) {
      const sse = [
        "id: 0",
        "event: step",
        'data: {"type":"step","seq":0,"action":"Snapshot","ok":true,"summary":"s0"}',
        "",
        "",
      ].join("\n");
      return new Response(sseBody(sse), { status: 200, headers: { "content-type": "text/event-stream" } });
    }

    const hdrs = init?.headers as Record<string, string>;
    assert.equal(hdrs["Last-Event-ID"], "0");
    const sse = [
      "id: 1",
      "event: done",
      'data: {"type":"done","job":{"job_id":"job_x","status":"completed","evidence_head_hash":"sha256:x","outcomes":[]}}',
      "",
      "",
    ].join("\n");
    return new Response(sseBody(sse), { status: 200, headers: { "content-type": "text/event-stream" } });
  }) as any;

  try {
    const c = new ClawMeshClient({ baseUrl: "http://worker", privateKeyHex: privHex, publicKeyHex: pubHex });
    const events: any[] = [];
    for await (const ev of c.streamJob("job_x")) events.push(ev);
    assert.deepEqual(
      events.map((e) => e.type),
      ["step", "done"],
    );
  } finally {
    globalThis.fetch = originalFetch;
  }

  assert.equal(calls.length, 2);
});

test("streamPlanAndCommit opens stream before commit and yields events", async () => {
  const privHex = fixedHex(15, 32);
  const pubHex = fixedHex(16, 32);

  const calls: Array<{ url: string; init?: any }> = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (url: any, init?: any) => {
    calls.push({ url: String(url), init });
    const u = String(url);
    if (u.endsWith("/job/plan")) {
      return new Response(
        JSON.stringify({
          plan_id: "plan_stream",
          plan_hash: "sha256:plan",
          expires_at: "2026-02-21T00:00:00Z",
          target_domain: "example.com",
          layers_required: ["B"],
          side_effects: [],
          commit_required: true,
          job_id: "job_stream",
          immediate: null,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (u.includes("/job/job_stream/stream")) {
      const sse = [
        "id: 0",
        "event: step",
        'data: {"type":"step","seq":0,"action":"Snapshot","ok":true,"summary":"s0"}',
        "",
        "id: 1",
        "event: done",
        'data: {"type":"done","job":{"job_id":"job_stream","status":"completed","evidence_head_hash":"sha256:x","outcomes":[]}}',
        "",
        "",
      ].join("\n");
      return new Response(sseBody(sse), { status: 200, headers: { "content-type": "text/event-stream" } });
    }
    if (u.endsWith("/job/commit")) {
      return new Response(
        JSON.stringify({
          job_id: "job_stream",
          status: "completed",
          evidence_head_hash: "sha256:x",
          outcomes: [],
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    throw new Error(`unexpected fetch: ${url}`);
  }) as any;

  try {
    const c = new ClawMeshClient({ baseUrl: "http://worker", privateKeyHex: privHex, publicKeyHex: pubHex });
    const events: any[] = [];
    for await (const ev of c.streamPlanAndCommit({ target_url: "https://example.com", actions: ["Snapshot"] })) {
      events.push(ev);
    }
    assert.deepEqual(events.map((e) => e.type), ["step", "done"]);
  } finally {
    globalThis.fetch = originalFetch;
  }

  assert.equal(calls.length, 3);
  assert.ok(calls[0].url.endsWith("/job/plan"));
  assert.ok(calls[1].url.includes("/job/job_stream/stream"));
  assert.ok(calls[2].url.endsWith("/job/commit"));
});
