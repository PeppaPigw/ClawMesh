# Support matrix (placeholder)

MVP focus: macOS/Linux local + Tailscale CGNAT (`100.64.0.0/10`).

Planned:

- Linux sandboxing (bubblewrap/seccomp)
- macOS sandbox-exec profile
- Windows AppContainer profile

## Key file compatibility

- Unencrypted `key.json`:
  - Worker: supported
  - Python CLI: supported
  - TS SDK: supported

- Encrypted `key.json` (scrypt + AES-256-GCM, `CLAWMESH_KEY_PASSPHRASE`):
  - Worker: supported
  - Python CLI: supported
  - TS SDK: supported (`loadKeyFile(path, { passphrase })` or `CLAWMESH_KEY_PASSPHRASE`)
