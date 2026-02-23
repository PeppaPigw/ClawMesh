import * as ed25519 from "@noble/ed25519";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils";

import type { AuditEntry, EvidenceRecord } from "./types.js";

// Keep noble's ed25519 hashing configured across runtimes.
ed25519.hashes.sha512 = sha512;

function canonicalizeJson(value: unknown): unknown {
  if (value === null) return null;
  if (Array.isArray(value)) return value.map(canonicalizeJson);
  if (typeof value !== "object") return value;

  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const out: Record<string, unknown> = {};
  for (const k of keys) {
    const v = obj[k];
    if (v === undefined) continue;
    out[k] = canonicalizeJson(v);
  }
  return out;
}

export function canonicalJsonBytes(value: unknown): Uint8Array {
  const canon = canonicalizeJson(value);
  return utf8ToBytes(JSON.stringify(canon));
}

function sha256Hex(bytes: Uint8Array): string {
  return bytesToHex(sha256(bytes));
}

export function computeEvidenceHash(unsigned: Record<string, unknown>): string {
  return `sha256:${sha256Hex(canonicalJsonBytes(unsigned))}`;
}

export function computeAuditHash(unsigned: Record<string, unknown>): string {
  return `sha256:${sha256Hex(canonicalJsonBytes(unsigned))}`;
}

function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(b64, "base64"));
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

async function verifyEd25519SigB64(
  publicKeyHex: string,
  msg: Uint8Array,
  sigB64: string,
): Promise<boolean> {
  try {
    const pub = hexToBytes(publicKeyHex);
    if (pub.length !== 32) return false;
    const sig = base64ToBytes(sigB64);
    if (sig.length !== 64) return false;
    return await ed25519.verify(sig, msg, pub);
  } catch {
    return false;
  }
}

export async function verifyEvidenceRecords(
  records: EvidenceRecord[],
  workerPublicKeyHex?: string,
): Promise<string[]> {
  const errors: string[] = [];
  let prevHash: string | null = null;

  for (const [idx, r] of records.entries()) {
    const seq = typeof r.seq === "number" ? r.seq : idx;

    const expectedPrev = prevHash;
    const recPrev = (r.prev_hash ?? null) as string | null;
    if ((recPrev || null) !== (expectedPrev || null)) {
      errors.push(
        `seq=${seq}: prev_hash mismatch expected=${JSON.stringify(expectedPrev)} got=${JSON.stringify(recPrev)}`,
      );
    }

    const unsigned: Record<string, unknown> = {
      job_id: r.job_id,
      seq: r.seq,
      action: r.action as unknown,
      ok: r.ok,
      summary: r.summary,
      timestamp: r.timestamp,
    };
    if (expectedPrev !== null) unsigned.prev_hash = expectedPrev;

    const expectedHash = computeEvidenceHash(unsigned);
    if (r.hash !== expectedHash) {
      errors.push(
        `seq=${seq}: hash mismatch expected=${JSON.stringify(expectedHash)} got=${JSON.stringify(r.hash)}`,
      );
    } else if (workerPublicKeyHex) {
      const sigB64 = r.signature ?? null;
      if (typeof sigB64 !== "string" || !sigB64) {
        errors.push(`seq=${seq}: missing evidence signature`);
      } else {
        const okSig = await verifyEd25519SigB64(
          workerPublicKeyHex,
          utf8ToBytes(expectedHash),
          sigB64,
        );
        if (!okSig) errors.push(`seq=${seq}: invalid evidence signature`);
      }
    }

    prevHash = r.hash;
  }

  return errors;
}

export async function verifyAuditEntries(
  entries: AuditEntry[],
  workerPublicKeyHex: string,
): Promise<string[]> {
  const errors: string[] = [];
  let prevHash: string | null = null;

  for (const [idx, e] of entries.entries()) {
    const recPrev = (e.prev_hash ?? null) as string | null;
    const recHash = (e.hash ?? null) as string | null;
    const recSig = (e.signature ?? null) as string | null;

    if (idx > 0) {
      const expectedPrev = prevHash;
      if ((recPrev || null) !== (expectedPrev || null)) {
        errors.push(
          `idx=${idx}: prev_hash mismatch expected=${JSON.stringify(expectedPrev)} got=${JSON.stringify(recPrev)}`,
        );
      }
    }

    const unsigned: Record<string, unknown> = {
      timestamp: e.timestamp,
      method: e.method,
      path: e.path,
      ok: e.ok,
      message: e.message,
    };
    if (e.fingerprint !== null) unsigned.fingerprint = e.fingerprint;
    if (recPrev !== null) unsigned.prev_hash = recPrev;

    const expectedHash = computeAuditHash(unsigned);
    if (recHash !== expectedHash) {
      errors.push(
        `idx=${idx}: hash mismatch expected=${JSON.stringify(expectedHash)} got=${JSON.stringify(recHash)}`,
      );
    } else {
      if (typeof recSig !== "string" || !recSig) {
        errors.push(`idx=${idx}: missing audit signature`);
      } else {
        const okSig = await verifyEd25519SigB64(
          workerPublicKeyHex,
          utf8ToBytes(expectedHash),
          recSig,
        );
        if (!okSig) errors.push(`idx=${idx}: invalid audit signature`);
      }
    }

    prevHash = recHash;
  }

  return errors;
}
