import React from "react";

import { fingerprintForPublicKeyHex } from "@clawmesh/sdk";

import { Card } from "../components/Card";
import { Button } from "../components/Button";
import { Input } from "../components/Input";
import { useAppStore } from "../../lib/store";
import { getWorkerUrl } from "../../lib/client";

export function Settings(): JSX.Element {
  const workerUrl = useAppStore((s) => s.workerUrl);
  const setWorkerUrl = useAppStore((s) => s.setWorkerUrl);
  const key = useAppStore((s) => s.key);
  const setKey = useAppStore((s) => s.setKey);
  const clearKey = useAppStore((s) => s.clearKey);

  const [priv, setPriv] = React.useState(key?.privateKeyHex ?? "");
  const [pub, setPub] = React.useState(key?.publicKeyHex ?? "");
  const [error, setError] = React.useState<string>("");
  const [ok, setOk] = React.useState<string>("");

  const fp = pub ? fingerprintForPublicKeyHex(pub) : "";

  function save() {
    setError("");
    setOk("");
    const p = priv.trim();
    const q = pub.trim();
    if (!p || !q) {
      setError("private/public key hex are required");
      return;
    }
    setKey({ privateKeyHex: p, publicKeyHex: q });
    setOk("saved");
  }

  async function importKeyFile(file: File) {
    setError("");
    setOk("");
    const raw = await file.text();
    const doc = JSON.parse(raw) as any;
    if (typeof doc.private_key !== "string" || typeof doc.public_key !== "string") {
      throw new Error("key.json must contain private_key and public_key (plaintext keys only in UI)");
    }
    setPriv(doc.private_key);
    setPub(doc.public_key);
    setOk("loaded key.json");
  }

  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">Settings</h1>

      {error ? <div className="text-sm text-red-400">{error}</div> : null}
      {ok ? <div className="text-sm text-emerald-400">{ok}</div> : null}

      <Card>
        <div className="text-sm font-medium">Worker URL</div>
        <div className="mt-2 flex items-center gap-2">
          <Input value={workerUrl} onChange={(e) => setWorkerUrl(e.target.value)} />
          <Button variant="secondary" onClick={() => setWorkerUrl("http://127.0.0.1:9340")}>
            Reset
          </Button>
        </div>
        <div className="mt-2 text-xs text-zinc-500">current={getWorkerUrl()}</div>
      </Card>

      <Card>
        <div className="text-sm font-medium">Signing key (required for most endpoints)</div>
        <div className="mt-2 text-sm text-zinc-400">
          For safety, only use this UI on devices you control. Storing private keys in a browser is
          inherently risky.
        </div>

        <div className="mt-3 grid gap-3 md:grid-cols-2">
          <div>
            <div className="mb-1 text-xs text-zinc-500">public_key (hex)</div>
            <Input value={pub} onChange={(e) => setPub(e.target.value)} />
          </div>
          <div>
            <div className="mb-1 text-xs text-zinc-500">private_key (hex)</div>
            <Input value={priv} onChange={(e) => setPriv(e.target.value)} />
          </div>
        </div>

        <div className="mt-2 text-xs text-zinc-500">fingerprint={fp || "—"}</div>

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Button onClick={save}>Save</Button>
          <Button variant="secondary" onClick={() => clearKey()}>
            Clear
          </Button>
          <label className="cursor-pointer rounded-md bg-zinc-800 px-3 py-2 text-sm hover:bg-zinc-700">
            Import key.json
            <input
              type="file"
              accept="application/json"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (!f) return;
                importKeyFile(f).catch((err) => setError(String(err)));
              }}
            />
          </label>
        </div>
      </Card>
    </div>
  );
}

