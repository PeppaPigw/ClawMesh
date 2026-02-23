import React from "react";

import { Card } from "../components/Card";
import { Button } from "../components/Button";
import { getClient } from "../../lib/client";

export function Devices(): JSX.Element {
  const [rows, setRows] = React.useState<Array<any>>([]);
  const [error, setError] = React.useState<string>("");

  async function refresh() {
    setError("");
    try {
      const client = getClient();
      const dev = await client.devices();
      setRows(dev.peers);
    } catch (e) {
      setError(String(e));
    }
  }

  React.useEffect(() => {
    refresh();
  }, []);

  async function revoke(fp: string) {
    if (!confirm(`Revoke ${fp}? (local-only)`)) return;
    try {
      const client = getClient();
      await client.revokeDevice(fp);
      await refresh();
    } catch (e) {
      setError(String(e));
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold">Devices</h1>
        <Button variant="secondary" onClick={refresh}>
          Refresh
        </Button>
      </div>
      {error ? <div className="text-sm text-red-400">{error}</div> : null}

      <Card>
        <div className="text-sm text-zinc-400">Paired devices</div>
        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-left text-zinc-400">
              <tr>
                <th className="py-2 pr-3">fingerprint</th>
                <th className="py-2 pr-3">name</th>
                <th className="py-2 pr-3">added_at</th>
                <th className="py-2 pr-3"></th>
              </tr>
            </thead>
            <tbody>
              {rows.map((p) => (
                <tr key={String(p.fingerprint)} className="border-t border-zinc-900">
                  <td className="py-2 pr-3 font-mono text-xs">{String(p.fingerprint)}</td>
                  <td className="py-2 pr-3">{String(p.name)}</td>
                  <td className="py-2 pr-3 font-mono text-xs">{String(p.added_at)}</td>
                  <td className="py-2 pr-3">
                    <div className="flex gap-2">
                      <Button
                        variant="secondary"
                        onClick={() => navigator.clipboard.writeText(String(p.fingerprint))}
                      >
                        Copy
                      </Button>
                      <Button variant="danger" onClick={() => revoke(String(p.fingerprint))}>
                        Revoke
                      </Button>
                    </div>
                  </td>
                </tr>
              ))}
              {rows.length === 0 ? (
                <tr>
                  <td className="py-3 text-zinc-500" colSpan={4}>
                    No paired devices yet.
                  </td>
                </tr>
              ) : null}
            </tbody>
          </table>
        </div>
      </Card>

      <Card>
        <div className="text-sm font-medium">Pairing note</div>
        <div className="mt-2 text-sm text-zinc-400">
          Pairing a remote peer from a browser may be blocked by CORS in strict environments. The
          CLI remains the most reliable way to pair devices:
        </div>
        <pre className="mt-2 overflow-x-auto rounded-md bg-zinc-950 p-3 text-xs text-zinc-200">{`clawmesh pair --peer http://PEER:9340 --name my-peer`}</pre>
      </Card>
    </div>
  );
}

