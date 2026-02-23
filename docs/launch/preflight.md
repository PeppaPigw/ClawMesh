# Preflight checklist

Run this checklist before the first public push and before tagging a release.

## Build + test

```bash
cargo check --workspace
cargo test --workspace
```

```bash
python -m pip install -e cli
python -m unittest discover -s cli/tests
```

```bash
npm -C sdk-ts ci
npm -C sdk-ts test
npm -C sdk-ts run build
```

```bash
npm -C web-ui ci
npm -C web-ui run build
```

```bash
npm -C website ci
npm -C website run build
```

## Repo hygiene

- README renders on GitHub (banner image, badges, tables)
- LICENSE is present and is MIT
- No large generated artifacts are tracked (e.g. `target/`, `node_modules/`)

## Secret scan (best-effort)

These commands are intentionally noisy; review hits before publishing.

```bash
rg -n -i \"secret|private_key|password|api[_-]?key|token\" .
```

Also check for accidentally committed key material:

```bash
rg -n \"BEGIN (RSA|EC|OPENSSH|PRIVATE) KEY\" .
```

## Release workflow readiness (optional)

- GitHub Actions secrets set (see `github_repo_setup.md`)
- `release.yml` has publish steps gated on secrets

