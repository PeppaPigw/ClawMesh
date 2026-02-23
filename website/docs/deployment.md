---
title: Deployment
---

ClawMesh is designed for **personal devices on private networks**.

## Recommended: Tailscale

- Run the worker on a device reachable over your Tailnet.
- Pair devices and send signed requests over the Tailnet IP (`100.64.0.0/10`).

## Docker Compose

This repository includes a `docker-compose.yml` with:

- `worker` container
- `cli` sidecar container (shares the same `CLAWMESH_HOME` volume)

Notes:

- `network_mode: host` is supported on Linux.
- On macOS/Windows (Docker Desktop), run the worker natively.

## TLS / mTLS

The worker can serve HTTPS when configured with:

- `tls_cert` + `tls_key`

Optional defense-in-depth:

- `tls_client_ca` enables mTLS client authentication.

See the security model for details.

