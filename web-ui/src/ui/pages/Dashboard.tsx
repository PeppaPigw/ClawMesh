import React from "react";

import type { Health } from "@clawmesh/sdk";
import { Card } from "../components/Card";
import { getClient, getWorkerUrl } from "../../lib/client";

export function Dashboard(): JSX.Element {
  const [health, setHealth] = React.useState<Health | null>(null);
  const [peersCount, setPeersCount] = React.useState<number | null>(null);
  const [auditCount, setAuditCount] = React.useState<number | null>(null);
  const [error, setError] = React.useState<string>("");

  React.useEffect(() => {
    let cancelled = false;
    async function run() {
      setError("");
      try {
        const url = getWorkerUrl();
        const resp = await fetch(`${url}/health`);
        const h = (await resp.json()) as Health;
        if (!cancelled) setHealth(h);
      } catch (e) {
        if (!cancelled) setError(String(e));
      }

      try {
        const client = getClient();
        const dev = await client.devices();
        if (!cancelled) setPeersCount(dev.peers.length);
      } catch (e) {
        if (!cancelled) setError(String(e));
      }

      try {
        const client = getClient();
        const audit = await client.audit(5);
        if (!cancelled) setAuditCount(audit.length);
      } catch {
        // ignore: audit requires keys; settings may not be configured yet
      }
    }
    run();
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">Dashboard</h1>
      {error ? <div className="text-sm text-red-400">{error}</div> : null}

      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <div className="text-sm text-zinc-400">Worker</div>
          <div className="mt-1 text-lg">{health?.ok ? "OK" : "Unknown"}</div>
          <div className="mt-2 text-xs text-zinc-500">
            url={getWorkerUrl()} version={health?.version ?? "?"}
          </div>
        </Card>
        <Card>
          <div className="text-sm text-zinc-400">Peers</div>
          <div className="mt-1 text-lg">{peersCount ?? "—"}</div>
        </Card>
        <Card>
          <div className="text-sm text-zinc-400">Recent audit entries</div>
          <div className="mt-1 text-lg">{auditCount ?? "—"}</div>
        </Card>
      </div>
    </div>
  );
}

