import React from "react";

import { Card } from "../components/Card";
import { Button } from "../components/Button";
import { getClient } from "../../lib/client";

export function Audit(): JSX.Element {
  const [rows, setRows] = React.useState<Array<any>>([]);
  const [error, setError] = React.useState<string>("");

  async function refresh() {
    setError("");
    try {
      const client = getClient();
      const out = await client.audit(100);
      setRows(out);
    } catch (e) {
      setError(String(e));
    }
  }

  React.useEffect(() => {
    refresh();
  }, []);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold">Audit</h1>
        <Button variant="secondary" onClick={refresh}>
          Refresh
        </Button>
      </div>
      {error ? <div className="text-sm text-red-400">{error}</div> : null}

      <Card>
        <div className="text-sm text-zinc-400">Latest entries</div>
        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-left text-zinc-400">
              <tr>
                <th className="py-2 pr-3">timestamp</th>
                <th className="py-2 pr-3">fingerprint</th>
                <th className="py-2 pr-3">method</th>
                <th className="py-2 pr-3">path</th>
                <th className="py-2 pr-3">ok</th>
                <th className="py-2 pr-3">hash</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((e, i) => (
                <tr key={i} className="border-t border-zinc-900">
                  <td className="py-2 pr-3 font-mono text-xs">{String(e.timestamp ?? "")}</td>
                  <td className="py-2 pr-3 font-mono text-xs">
                    {String(e.fingerprint ?? "").slice(0, 8)}
                  </td>
                  <td className="py-2 pr-3">{String(e.method ?? "")}</td>
                  <td className="py-2 pr-3 font-mono text-xs">{String(e.path ?? "")}</td>
                  <td className="py-2 pr-3">{e.ok ? "✓" : "✗"}</td>
                  <td className="py-2 pr-3 font-mono text-xs">
                    {String(e.hash ?? "").slice(0, 16)}
                  </td>
                </tr>
              ))}
              {rows.length === 0 ? (
                <tr>
                  <td className="py-3 text-zinc-500" colSpan={6}>
                    No audit entries.
                  </td>
                </tr>
              ) : null}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}

