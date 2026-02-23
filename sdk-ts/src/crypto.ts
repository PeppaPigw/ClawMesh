import * as ed25519 from "@noble/ed25519";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { scrypt } from "@noble/hashes/scrypt.js";
import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  randomBytes,
  utf8ToBytes,
} from "@noble/hashes/utils";

// Noble's ed25519 is environment-agnostic. We provide a SHA-512 implementation
// that works in both Node.js and browsers.
ed25519.hashes.sha512 = sha512;

export type KeyMaterial = {
  private_key: string;
  public_key: string;
  created_at?: string;
};

type KeyEncryption = {
  version: number;
  kdf: string;
  n: number;
  r: number;
  p: number;
  salt_b64: string;
  cipher: string;
  nonce_b64: string;
  ciphertext_b64: string;
};

type KeyFile = {
  private_key?: string;
  public_key: string;
  created_at?: string;
  encryption?: KeyEncryption;
};

const KEYFILE_AAD = utf8ToBytes("clawmesh:keyfile:v1");
const KEYFILE_NONCE_LEN = 12;
const GCM_TAG_LEN = 16;

function isNodeRuntime(): boolean {
  // Vite/browser builds may not define `process`.
  return typeof process !== "undefined" && !!(process as any).versions?.node;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function bytesToBase64(bytes: Uint8Array): string {
  // Prefer Buffer when available (Node), but fall back to btoa (browser).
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

function hasWebCrypto(): boolean {
  return typeof globalThis.crypto !== "undefined" && !!globalThis.crypto.subtle;
}

async function aesGcmDecrypt(
  keyBytes32: Uint8Array,
  nonce12: Uint8Array,
  aad: Uint8Array,
  ciphertextWithTag: Uint8Array,
): Promise<Uint8Array> {
  if (!hasWebCrypto()) {
    throw new Error("WebCrypto is required for aes-256-gcm");
  }
  if (keyBytes32.length !== 32) throw new Error("invalid key length");
  if (nonce12.length !== KEYFILE_NONCE_LEN) throw new Error("invalid nonce length");

  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    keyBytes32,
    { name: "AES-GCM" },
    false,
    ["decrypt"],
  );
  const pt = await globalThis.crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce12, additionalData: aad, tagLength: 128 },
    key,
    ciphertextWithTag,
  );
  return new Uint8Array(pt);
}

async function aesGcmEncrypt(
  keyBytes32: Uint8Array,
  nonce12: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
): Promise<Uint8Array> {
  if (!hasWebCrypto()) {
    throw new Error("WebCrypto is required for aes-256-gcm");
  }
  if (keyBytes32.length !== 32) throw new Error("invalid key length");
  if (nonce12.length !== KEYFILE_NONCE_LEN) throw new Error("invalid nonce length");

  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    keyBytes32,
    { name: "AES-GCM" },
    false,
    ["encrypt"],
  );
  const ct = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce12, additionalData: aad, tagLength: 128 },
    key,
    plaintext,
  );
  return new Uint8Array(ct);
}

async function decryptPrivateKey(enc: KeyEncryption, passphrase: string): Promise<Uint8Array> {
  if (!passphrase) throw new Error("encrypted key file: missing passphrase");
  if (enc.version !== 1) throw new Error(`unsupported key encryption version: ${enc.version}`);
  if (enc.kdf !== "scrypt") throw new Error(`unsupported kdf: ${enc.kdf}`);
  if (enc.cipher !== "aes-256-gcm") throw new Error(`unsupported cipher: ${enc.cipher}`);

  const salt = base64ToBytes(enc.salt_b64);
  const nonce = base64ToBytes(enc.nonce_b64);
  const ct = base64ToBytes(enc.ciphertext_b64);
  if (nonce.length !== KEYFILE_NONCE_LEN) throw new Error("invalid nonce length");
  if (ct.length <= GCM_TAG_LEN) throw new Error("invalid ciphertext length");

  const key = scrypt(passphrase, salt, {
    N: enc.n,
    r: enc.r,
    p: enc.p,
    dkLen: 32,
    maxmem: 128 * 1024 * 1024,
  });

  return aesGcmDecrypt(key, nonce, KEYFILE_AAD, ct);
}

export async function loadKeyFromJson(
  rawJson: string,
  opts?: { passphrase?: string },
): Promise<KeyMaterial> {
  const doc = JSON.parse(rawJson) as KeyFile;
  if (typeof doc.public_key !== "string" || !doc.public_key) {
    throw new Error("invalid key file: missing public_key");
  }

  const pubExpected = hexToBytes(doc.public_key);
  if (pubExpected.length !== 32) throw new Error("invalid public key length");

  if (typeof doc.private_key === "string" && doc.private_key) {
    const priv = hexToBytes(doc.private_key);
    if (priv.length !== 32) throw new Error("invalid private key length");
    const pubActual = await ed25519.getPublicKey(priv);
    if (!bytesEqual(pubActual, pubExpected)) throw new Error("public_key does not match private key");
    return { private_key: doc.private_key, public_key: doc.public_key, created_at: doc.created_at };
  }

  if (doc.encryption) {
    const passphrase =
      opts?.passphrase ??
      (isNodeRuntime() ? (process.env.CLAWMESH_KEY_PASSPHRASE ?? "") : "");
    const pt = await decryptPrivateKey(doc.encryption, passphrase);
    if (pt.length !== 32) throw new Error("invalid private key length after decrypt");
    const pubActual = await ed25519.getPublicKey(pt);
    if (!bytesEqual(pubActual, pubExpected)) throw new Error("public_key does not match private key");
    return {
      private_key: bytesToHex(pt),
      public_key: doc.public_key,
      created_at: doc.created_at,
    };
  }

  throw new Error("invalid key file: missing private_key");
}

export async function loadKeyFile(
  path: string,
  opts?: { passphrase?: string },
): Promise<KeyMaterial> {
  if (!isNodeRuntime()) {
    throw new Error("loadKeyFile is only available in Node.js; use loadKeyFromJson in browsers");
  }

  const { readFile } = await import("node:fs/promises");
  const raw = await readFile(path, "utf-8");
  return loadKeyFromJson(raw, opts);
}

export function fingerprintForPublicKeyHex(publicKeyHex: string): string {
  const pub = hexToBytes(publicKeyHex);
  if (pub.length !== 32) throw new Error("invalid public key length");

  const digest = sha256(pub);
  const hex16 = bytesToHex(digest.slice(0, 8)).toUpperCase();
  return `${hex16.slice(0, 4)}-${hex16.slice(4, 8)}-${hex16.slice(8, 12)}-${hex16.slice(12, 16)}`;
}

export function utcRfc3339(): string {
  return new Date().toISOString();
}

export function signingMessage(
  method: string,
  path: string,
  timestamp: string,
  nonce: string,
  contentType: string,
  body: Uint8Array,
): Uint8Array {
  const ct = String(contentType || "").trim().toLowerCase();
  const prefix = `${method.toUpperCase()}\n${path}\n${timestamp}\n${nonce}\n${ct}\n`;
  const prefixBytes = utf8ToBytes(prefix);
  return concatBytes(prefixBytes, body);
}

export async function signEd25519Base64(privateKeyHex: string, msg: Uint8Array): Promise<string> {
  const priv = hexToBytes(privateKeyHex);
  if (priv.length !== 32) throw new Error("invalid private key length");
  const sig = await ed25519.sign(msg, priv);
  return bytesToBase64(sig);
}

export function newNonce(): string {
  if (typeof globalThis.crypto !== "undefined" && typeof globalThis.crypto.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }

  const b = randomBytes(16);
  // Set v4 + variant bits.
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const hex = bytesToHex(b);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

// Small helper for tests and for users that want to create encrypted keyfiles
// compatible with the Rust/Python implementations.
export async function encryptPrivateKeyForKeyFileV1(
  privateKeyBytes32: Uint8Array,
  passphrase: string,
  opts?: { n?: number; r?: number; p?: number },
): Promise<{ encryption: KeyEncryption }> {
  const priv = new Uint8Array(privateKeyBytes32);
  if (priv.length !== 32) throw new Error("invalid private key length");
  if (!passphrase) throw new Error("empty passphrase is not allowed");

  const salt = randomBytes(16);
  const nonce = randomBytes(KEYFILE_NONCE_LEN);
  const n = opts?.n ?? 32768;
  const r = opts?.r ?? 8;
  const p = opts?.p ?? 1;
  const key = scrypt(passphrase, salt, { N: n, r, p, dkLen: 32, maxmem: 128 * 1024 * 1024 });

  const ct = await aesGcmEncrypt(key, nonce, KEYFILE_AAD, priv);

  return {
    encryption: {
      version: 1,
      kdf: "scrypt",
      n,
      r,
      p,
      salt_b64: bytesToBase64(salt),
      cipher: "aes-256-gcm",
      nonce_b64: bytesToBase64(nonce),
      ciphertext_b64: bytesToBase64(ct),
    },
  };
}
