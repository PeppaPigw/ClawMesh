---
title: Getting Started
sidebar_position: 2
---

## 1) Install the CLI

```bash
pip install clawmesh-cli
```

## 2) Create a device identity

This generates `~/.clawmesh/key.json` and `~/.clawmesh/key.pub`.

```bash
clawmesh init
```

To generate an **encrypted** key file, set a passphrase:

```bash
export CLAWMESH_KEY_PASSPHRASE="your passphrase"
clawmesh init
```

## 3) Run the worker

From source (this repo):

```bash
cargo run -p clawmesh-worker
```

The worker intentionally refuses unsafe binds; by default it listens on loopback.

### Optional: enable the Web UI

ClawMesh ships with a lightweight Web UI (meant for **personal devices you control**).

Build the UI:

```bash
npm -C web-ui install
npm -C web-ui run build
```

Then point the worker at the build output by setting `web_ui_dir` in `~/.clawmesh/config.yml`:

```yaml
web_ui_dir: /absolute/path/to/ClawMesh/web-ui/dist
```

Restart the worker and open:

- `http://127.0.0.1:9340/ui/`

Security note: the UI stores private key material in your browser storage. Only use it on a
trusted machine profile.

## 4) Run your first job

```bash
clawmesh job examples/snapshot.yml --worker http://127.0.0.1:9340
```

Layer A jobs execute immediately. If your job includes Layer B actions (click/type/etc),
the worker will require a domain whitelist and a plan/commit flow.

## 5) Pair two devices (optional)

Run on Device A (client), pointing to Device B (worker):

```bash
clawmesh pair --peer http://100.64.0.2:9340 --name desktop-linux
```

Then run jobs against the peer:

```bash
clawmesh job examples/snapshot.yml --worker http://100.64.0.2:9340
```

## Troubleshooting

Start with:

```bash
clawmesh doctor --worker http://127.0.0.1:9340
clawmesh status --deep
```
