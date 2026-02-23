import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import * as ed25519 from "@noble/ed25519";

import {
  encryptPrivateKeyForKeyFileV1,
  fingerprintForPublicKeyHex,
  loadKeyFile,
  signingMessage,
  signEd25519Base64,
} from "./crypto.js";

test("fingerprint format is XXXX-XXXX-XXXX-XXXX", () => {
  const pub = Buffer.alloc(32, 1).toString("hex");
  const fp = fingerprintForPublicKeyHex(pub);
  assert.equal(fp.length, 19);
  assert.equal(fp[4], "-");
  assert.equal(fp[9], "-");
  assert.equal(fp[14], "-");
});

test("ed25519 signing produces verifiable signature", async () => {
  const priv = Buffer.alloc(32, 2);
  const pub = Buffer.from(await ed25519.getPublicKey(priv));

  const body = Buffer.from(JSON.stringify({ hello: "world" }), "utf-8");
  const msg = signingMessage(
    "POST",
    "/job/plan",
    "2026-02-21T00:00:00Z",
    "nonce",
    "application/json",
    body,
  );
  const sigB64 = await signEd25519Base64(priv.toString("hex"), msg);
  const sig = Buffer.from(sigB64, "base64");

  const ok = await ed25519.verify(sig, msg, pub);
  assert.equal(ok, true);
});

test("loadKeyFile decrypts encrypted key files (scrypt + aes-256-gcm)", async () => {
  const passphrase = "correct horse battery staple";
  const priv = Buffer.alloc(32, 7);
  const pubHex = Buffer.from(await ed25519.getPublicKey(priv)).toString("hex");

  const { encryption } = await encryptPrivateKeyForKeyFileV1(priv, passphrase);
  const doc = {
    public_key: pubHex,
    created_at: "2026-02-21T00:00:00Z",
    encryption,
  };

  const dir = await mkdtemp(path.join(tmpdir(), "clawmesh-sdk-"));
  const file = path.join(dir, "key.json");
  await writeFile(file, JSON.stringify(doc), "utf-8");

  const loaded = await loadKeyFile(file, { passphrase });
  assert.equal(loaded.private_key, priv.toString("hex"));
  assert.equal(loaded.public_key, pubHex);

  const msg = signingMessage("GET", "/health", "2026-02-21T00:00:00Z", "nonce", "", Buffer.alloc(0));
  const sigB64 = await signEd25519Base64(loaded.private_key, msg);
  const ok = await ed25519.verify(Buffer.from(sigB64, "base64"), msg, Buffer.from(pubHex, "hex"));
  assert.equal(ok, true);
});
