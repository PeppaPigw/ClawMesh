# Demo 04: Multi-device pair + job

Goal: run the worker on one personal device (A) and control it from another
personal device (B), with signed requests and a cryptographic audit trail.

This is a walkthrough (not a one-shot script), because it involves two
machines.

## Device A (worker host)

1) Start the worker:

```bash
cargo run -p clawmesh-worker
```

2) Note its reachable URL (examples):

- LAN: `http://192.168.1.10:9340`
- Tailscale: `http://100.x.y.z:9340`

## Device B (controller)

1) Install CLI and initialize identity:

```bash
pip install clawmesh-cli
clawmesh init
```

2) Pair with Device A:

```bash
clawmesh pair --worker http://100.x.y.z:9340
```

3) Run a job on Device A:

```bash
clawmesh job examples/snapshot.yml --worker http://100.x.y.z:9340
```

4) Verify audit tail:

```bash
clawmesh audit --limit 50 --worker http://100.x.y.z:9340
```

## Next

- Revoke a peer: `clawmesh revoke <fingerprint>`
- Rotate keys: `clawmesh key-rotate` (see `docs/runbook.md`)

