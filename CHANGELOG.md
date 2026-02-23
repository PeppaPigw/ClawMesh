# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-02-23

### Added

- **Security-first worker** that refuses to bind public interfaces by default (localhost/Tailscale only).
- **Signed HTTP requests** (`ed25519`) with timestamp tolerance + nonce replay protection.
- **Device pairing allowlist** via `~/.clawmesh/peers.yml`, including integrity safeguards.
- **Gatekeeper safety model** with Layer A/B/C semantics and a 2-phase plan/commit protocol for side effects.
- **Evidence records** with canonical JSON + SHA-256 hash chain + per-record device signatures.
- **Audit log** with canonical JSON + hash chain + device signatures, tail verification on startup, and log rotation.
- **Job streaming (SSE)** via `/job/:id/stream` with reconnect support in SDKs.
- **Webhooks** with signed delivery, retries + exponential backoff, and SSRF protections.
- **Prometheus metrics** via `/metrics` plus starter Grafana dashboard + alerting rules.
- **SDKs + tooling**
  - Python CLI (`clawmesh`)
  - Python SDK (`clawmesh-sdk`)
  - TypeScript SDK (`@clawmesh/sdk`)
  - MCP stdio server for agent integration
- **Docs + DX**
  - Docusaurus documentation site scaffold (GitHub Pages workflow included)
  - Web UI scaffold (Vite/React/Tailwind) for local administration

