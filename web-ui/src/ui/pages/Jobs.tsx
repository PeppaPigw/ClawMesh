import React from "react";

import { Card } from "../components/Card";
import { Button } from "../components/Button";
import { Input } from "../components/Input";
import { getClient } from "../../lib/client";
import { parseJobYaml } from "../../lib/jobYaml";

type JobListItem = { job_id: string; updated_at?: string };

function hashPrefix(s: string): string {
  return s.length > 16 ? s.slice(0, 16) : s;
}

export function Jobs(): JSX.Element {
  const [jobs, setJobs] = React.useState<JobListItem[]>([]);
  const [selectedJob, setSelectedJob] = React.useState<string>("");
  const [evidence, setEvidence] = React.useState<any[]>([]);
  const [error, setError] = React.useState<string>("");
  const [yamlText, setYamlText] = React.useState<string>("");
  const [streamEvents, setStreamEvents] = React.useState<any[]>([]);
  const [running, setRunning] = React.useState<boolean>(false);

  async function refreshJobs() {
    setError("");
    try {
      const client = getClient();
      // Optional endpoint (added by the worker when web-ui is enabled).
      const out = (await (client as any).signedRequest("GET", "/jobs")) as any;
      if (!Array.isArray(out)) throw new Error("invalid /jobs response");
      setJobs(out as JobListItem[]);
    } catch (e) {
      setError(String(e));
    }
  }

  async function loadEvidence(jobId: string) {
    setError("");
    try {
      const client = getClient();
      const recs = await client.jobEvidence(jobId);
      setEvidence(recs as any[]);
    } catch (e) {
      setError(String(e));
    }
  }

  async function runJobFromYaml() {
    setError("");
    setStreamEvents([]);
    setRunning(true);
    try {
      const { request } = parseJobYaml(yamlText);
      const client = getClient();
      for await (const ev of client.streamPlanAndCommit(request)) {
        setStreamEvents((prev) => [...prev, ev]);
        if (ev.type === "done") {
          const jobId = String(ev.job?.job_id || "");
          if (jobId) {
            setSelectedJob(jobId);
            await loadEvidence(jobId);
          }
        }
      }
    } catch (e) {
      setError(String(e));
    } finally {
      setRunning(false);
    }
  }

  React.useEffect(() => {
    refreshJobs();
  }, []);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold">Jobs</h1>
        <Button variant="secondary" onClick={refreshJobs}>
          Refresh
        </Button>
      </div>
      {error ? <div className="text-sm text-red-400">{error}</div> : null}

      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <div className="text-sm font-medium">Run a job (YAML)</div>
          <div className="mt-2 text-sm text-zinc-400">
            Paste an example YAML (see repository examples/).
          </div>
          <textarea
            className="mt-3 h-56 w-full rounded-md border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs outline-none focus:border-emerald-500"
            value={yamlText}
            onChange={(e) => setYamlText(e.target.value)}
            placeholder={`name: snapshot\n\ntarget:\n  url: https://example.com\nsteps:\n  - action: navigate\n    url: https://example.com\n  - action: snapshot\n`}
          />
          <div className="mt-3 flex gap-2">
            <Button onClick={runJobFromYaml} disabled={!yamlText.trim() || running}>
              {running ? "Running…" : "Plan + Commit + Stream"}
            </Button>
            <Button
              variant="secondary"
              onClick={() => {
                setYamlText("");
                setStreamEvents([]);
              }}
            >
              Clear
            </Button>
          </div>
          {streamEvents.length ? (
            <pre className="mt-3 max-h-56 overflow-auto rounded-md bg-zinc-950 p-3 text-xs">
              {streamEvents.map((e, i) => `${i + 1}. ${JSON.stringify(e)}`).join("\n")}
            </pre>
          ) : null}
        </Card>

        <Card>
          <div className="text-sm font-medium">Evidence viewer</div>
          <div className="mt-3 flex items-center gap-2">
            <Input
              placeholder="job_<uuid>"
              value={selectedJob}
              onChange={(e) => setSelectedJob(e.target.value)}
            />
            <Button
              variant="secondary"
              onClick={() => selectedJob && loadEvidence(selectedJob)}
              disabled={!selectedJob.trim()}
            >
              Load
            </Button>
          </div>
          {jobs.length ? (
            <div className="mt-3 flex flex-wrap gap-2">
              {jobs.slice(0, 20).map((j) => (
                <button
                  key={j.job_id}
                  className="rounded-md bg-zinc-800 px-2 py-1 text-xs hover:bg-zinc-700"
                  onClick={() => {
                    setSelectedJob(j.job_id);
                    loadEvidence(j.job_id);
                  }}
                >
                  {j.job_id}
                </button>
              ))}
            </div>
          ) : null}

          {evidence.length ? (
            <div className="mt-4 overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="text-left text-zinc-400">
                  <tr>
                    <th className="py-2 pr-3">seq</th>
                    <th className="py-2 pr-3">ok</th>
                    <th className="py-2 pr-3">summary</th>
                    <th className="py-2 pr-3">hash</th>
                    <th className="py-2 pr-3">prev</th>
                  </tr>
                </thead>
                <tbody>
                  {evidence.map((r) => (
                    <tr key={String(r.seq)} className="border-t border-zinc-900">
                      <td className="py-2 pr-3 font-mono">{String(r.seq)}</td>
                      <td className="py-2 pr-3">{r.ok ? "✓" : "✗"}</td>
                      <td className="py-2 pr-3">{String(r.summary ?? "")}</td>
                      <td className="py-2 pr-3 font-mono">{hashPrefix(String(r.hash ?? ""))}</td>
                      <td className="py-2 pr-3 font-mono">
                        {hashPrefix(String(r.prev_hash ?? ""))}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </Card>
      </div>
    </div>
  );
}

