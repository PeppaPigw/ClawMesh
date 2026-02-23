import React from "react";
import Layout from "@theme/Layout";
import Link from "@docusaurus/Link";
import CodeBlock from "@theme/CodeBlock";
import Tabs from "@theme/Tabs";
import TabItem from "@theme/TabItem";
import useDocusaurusContext from "@docusaurus/useDocusaurusContext";

import styles from "./index.module.css";

export default function Home(): JSX.Element {
  const { siteConfig } = useDocusaurusContext();

  return (
    <Layout title={siteConfig.title} description={siteConfig.tagline}>
      <header className={styles.hero}>
        <div className="container">
          <h1>{siteConfig.title}</h1>
          <p className={styles.tagline}>
            Security-first browser control mesh for personal devices only. Hard-coded safety layers,
            2-phase commit for side effects, and cryptographic evidence/audit chains.
          </p>
          <div style={{ marginTop: "1.5rem" }}>
            <Link className="button button--primary button--lg" to="/docs/getting-started">
              Get Started
            </Link>
            <span style={{ display: "inline-block", width: "0.75rem" }} />
            <Link className="button button--secondary button--lg" href="https://github.com/clawmesh/clawmesh">
              View on GitHub
            </Link>
          </div>
        </div>
      </header>

      <main>
        <section className={styles.section}>
          <div className="container">
            <h2>Three hard differentiators</h2>
            <div className={styles.grid}>
              <div className={styles.card}>
                <h3>Hard-coded safety model</h3>
                <p>
                  Layer A/B/C gatekeeper is enforced by the worker. Any side effect requires 2PC
                  plan/commit. Script execution is local-only by default.
                </p>
              </div>
              <div className={styles.card}>
                <h3>Cross-device mesh (still signed)</h3>
                <p>
                  Run the worker on one device and control it from another via signed requests and a
                  paired-device allowlist.
                </p>
              </div>
              <div className={styles.card}>
                <h3>Cryptographic evidence &amp; audit</h3>
                <p>
                  Every job writes an evidence hash chain. Audit logs are append-only, hash-chained,
                  and device-signed for tamper detection.
                </p>
              </div>
            </div>
          </div>
        </section>

        <section className={styles.section}>
          <div className="container">
            <h2>30 seconds to a first job</h2>
            <Tabs>
              <TabItem value="cli" label="CLI" default>
                <CodeBlock language="bash">{`pip install clawmesh-cli
clawmesh init
cargo run -p clawmesh-worker
clawmesh job examples/snapshot.yml --worker http://127.0.0.1:9340`}</CodeBlock>
              </TabItem>
              <TabItem value="python" label="Python SDK">
                <CodeBlock language="python">{`from clawmesh_sdk.crypto import load_key
from clawmesh_sdk.async_client import AsyncClawMeshClient

key = load_key("~/.clawmesh/key.json")
client = AsyncClawMeshClient("http://127.0.0.1:9340", key)

req = {
  "target_url": "https://example.com",
  "actions": [{"Open": {"url": "https://example.com"}}, "Snapshot"],
}

# plan + commit + stream results
# (see docs for full example)
`}</CodeBlock>
              </TabItem>
              <TabItem value="ts" label="TypeScript SDK">
                <CodeBlock language="ts">{`import { loadKeyFile, ClawMeshClient } from "@clawmesh/sdk";

const key = await loadKeyFile(process.env.HOME + "/.clawmesh/key.json");
const client = new ClawMeshClient({
  baseUrl: "http://127.0.0.1:9340",
  privateKeyHex: key.private_key,
  publicKeyHex: key.public_key,
});

const plan = await client.plan({
  target_url: "https://example.com",
  actions: [{ Open: { url: "https://example.com" } }, "Snapshot"],
});`}</CodeBlock>
              </TabItem>
            </Tabs>
          </div>
        </section>

        <section className={styles.section}>
          <div className="container">
            <h2>How it works (2PC)</h2>
            <CodeBlock language="mermaid">{`sequenceDiagram
  participant C as Client (CLI/SDK/MCP)
  participant W as Worker (Rust)
  C->>W: POST /job/plan (signed)
  W-->>C: PlanResponse (plan_id + plan_hash)
  C->>W: POST /job/commit (signed)
  W-->>C: JobResult + evidence_head_hash
`}</CodeBlock>
            <p>
              For side effects, plan/commit gives you a safe review point. For read-only jobs, the
              worker can execute immediately (still signed + audited).
            </p>
          </div>
        </section>

        <section className={styles.section}>
          <div className="container">
            <h2>Competitive positioning</h2>
            <div className={styles.tableWrap}>
              <table>
                <thead>
                  <tr>
                    <th>Feature</th>
                    <th>ClawMesh</th>
                    <th>Playwright MCP</th>
                    <th>Browserbase</th>
                    <th>browser-use</th>
                    <th>Stagehand</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td>Hard-coded safety model</td>
                    <td>✅</td>
                    <td>❌</td>
                    <td>❌</td>
                    <td>❌</td>
                    <td>❌</td>
                  </tr>
                  <tr>
                    <td>Cross-device mesh</td>
                    <td>✅ (private)</td>
                    <td>❌</td>
                    <td>☁️</td>
                    <td>❌</td>
                    <td>☁️</td>
                  </tr>
                  <tr>
                    <td>2PC (plan/commit)</td>
                    <td>✅</td>
                    <td>❌</td>
                    <td>❌</td>
                    <td>❌</td>
                    <td>❌</td>
                  </tr>
                  <tr>
                    <td>Cryptographic audit chain</td>
                    <td>✅</td>
                    <td>❌</td>
                    <td>☁️</td>
                    <td>❌</td>
                    <td>☁️</td>
                  </tr>
                  <tr>
                    <td>Personal-device only</td>
                    <td>✅</td>
                    <td>✅ (single host)</td>
                    <td>❌</td>
                    <td>✅ (single host)</td>
                    <td>❌</td>
                  </tr>
                </tbody>
              </table>
            </div>
            <p style={{ marginTop: "1rem" }}>
              ClawMesh is intentionally personal-only. If you need public exposure, this project is
              not the right tool.
            </p>
          </div>
        </section>

        <section className={styles.section}>
          <div className="container" style={{ textAlign: "center" }}>
            <h2>Ready?</h2>
            <p>Get a worker running in minutes, then pair your devices and automate safely.</p>
            <Link className="button button--primary button--lg" to="/docs/getting-started">
              Start now
            </Link>
          </div>
        </section>
      </main>
    </Layout>
  );
}

