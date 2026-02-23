import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import * as ed25519 from "@noble/ed25519";

import {
  computeAuditHash,
  computeEvidenceHash,
  verifyAuditEntries,
  verifyEvidenceRecords,
} from "./verify.js";

ed25519.hashes.sha512 = (message: Uint8Array) =>
  createHash("sha512").update(message).digest();

test("evidence hash is canonicalized by sorted keys", () => {
  const u1 = { b: 2, a: 1 };
  const u2 = { a: 1, b: 2 };
  assert.equal(computeEvidenceHash(u1), computeEvidenceHash(u2));
});

test("audit hash is canonicalized by sorted keys", () => {
  const u1 = { b: 2, a: 1 };
  const u2 = { a: 1, b: 2 };
  assert.equal(computeAuditHash(u1), computeAuditHash(u2));
});

test("evidence signed chain verifies", async () => {
  const priv = Buffer.alloc(32, 7);
  const pubHex = Buffer.from(await ed25519.getPublicKey(priv)).toString("hex");

  const jobId = "job_00000000-0000-0000-0000-000000000000";

  const r0: any = {
    job_id: jobId,
    seq: 0,
    action: "Snapshot",
    ok: true,
    summary: "snapshot",
    timestamp: "2026-02-21T00:00:00Z",
    prev_hash: null,
  };
  const unsigned0 = {
    job_id: r0.job_id,
    seq: r0.seq,
    action: r0.action,
    ok: r0.ok,
    summary: r0.summary,
    timestamp: r0.timestamp,
  };
  const h0 = computeEvidenceHash(unsigned0);
  r0.hash = h0;
  r0.signature = Buffer.from(await ed25519.sign(Buffer.from(h0, "utf-8"), priv)).toString(
    "base64",
  );

  const r1: any = {
    job_id: jobId,
    seq: 1,
    action: "GetTitle",
    ok: true,
    summary: "title",
    timestamp: "2026-02-21T00:00:01Z",
    prev_hash: h0,
  };
  const unsigned1 = {
    job_id: r1.job_id,
    seq: r1.seq,
    action: r1.action,
    ok: r1.ok,
    summary: r1.summary,
    timestamp: r1.timestamp,
    prev_hash: h0,
  };
  const h1 = computeEvidenceHash(unsigned1);
  r1.hash = h1;
  r1.signature = Buffer.from(await ed25519.sign(Buffer.from(h1, "utf-8"), priv)).toString(
    "base64",
  );

  const errors = await verifyEvidenceRecords([r0, r1], pubHex);
  assert.deepEqual(errors, []);
});

test("evidence tamper is detected", async () => {
  const priv = Buffer.alloc(32, 7);
  const pubHex = Buffer.from(await ed25519.getPublicKey(priv)).toString("hex");

  const r0: any = {
    job_id: "job_00000000-0000-0000-0000-000000000000",
    seq: 0,
    action: "Snapshot",
    ok: true,
    summary: "snapshot",
    timestamp: "2026-02-21T00:00:00Z",
    prev_hash: null,
  };
  const unsigned0 = {
    job_id: r0.job_id,
    seq: r0.seq,
    action: r0.action,
    ok: r0.ok,
    summary: r0.summary,
    timestamp: r0.timestamp,
  };
  const h0 = computeEvidenceHash(unsigned0);
  r0.hash = h0;
  r0.signature = Buffer.from(await ed25519.sign(Buffer.from(h0, "utf-8"), priv)).toString(
    "base64",
  );

  r0.summary = "tampered";
  const errors = await verifyEvidenceRecords([r0], pubHex);
  assert.ok(errors.length > 0);
});

test("audit signed chain verifies", async () => {
  const priv = Buffer.alloc(32, 9);
  const pubHex = Buffer.from(await ed25519.getPublicKey(priv)).toString("hex");

  const e0: any = {
    timestamp: "2026-02-21T00:00:00Z",
    fingerprint: null,
    method: "GET",
    path: "/health",
    ok: true,
    message: "ok",
    prev_hash: null,
  };
  const unsigned0 = {
    timestamp: e0.timestamp,
    method: e0.method,
    path: e0.path,
    ok: e0.ok,
    message: e0.message,
  };
  const h0 = computeAuditHash(unsigned0);
  e0.hash = h0;
  e0.signature = Buffer.from(await ed25519.sign(Buffer.from(h0, "utf-8"), priv)).toString(
    "base64",
  );

  const e1: any = {
    timestamp: "2026-02-21T00:00:01Z",
    fingerprint: "FP",
    method: "POST",
    path: "/job/plan",
    ok: true,
    message: "plan",
    prev_hash: h0,
  };
  const unsigned1 = {
    timestamp: e1.timestamp,
    fingerprint: e1.fingerprint,
    method: e1.method,
    path: e1.path,
    ok: e1.ok,
    message: e1.message,
    prev_hash: h0,
  };
  const h1 = computeAuditHash(unsigned1);
  e1.hash = h1;
  e1.signature = Buffer.from(await ed25519.sign(Buffer.from(h1, "utf-8"), priv)).toString(
    "base64",
  );

  const errors = await verifyAuditEntries([e0, e1], pubHex);
  assert.deepEqual(errors, []);
});

test("audit tamper is detected", async () => {
  const priv = Buffer.alloc(32, 9);
  const pubHex = Buffer.from(await ed25519.getPublicKey(priv)).toString("hex");

  const e: any = {
    timestamp: "2026-02-21T00:00:00Z",
    fingerprint: "FP",
    method: "GET",
    path: "/health",
    ok: true,
    message: "ok",
    prev_hash: null,
  };
  const unsigned = {
    timestamp: e.timestamp,
    fingerprint: e.fingerprint,
    method: e.method,
    path: e.path,
    ok: e.ok,
    message: e.message,
  };
  const h = computeAuditHash(unsigned);
  e.hash = h;
  e.signature = Buffer.from(await ed25519.sign(Buffer.from(h, "utf-8"), priv)).toString("base64");

  e.message = "tampered";
  const errors = await verifyAuditEntries([e], pubHex);
  assert.ok(errors.length > 0);
});

