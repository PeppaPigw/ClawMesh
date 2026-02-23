## Summary

What does this PR change and why?

## Checklist

- [ ] Tests added/updated (or rationale why not)
- [ ] `cargo fmt` / `cargo clippy -D warnings` clean (Rust changes)
- [ ] Docs updated (API/signature/security model) if relevant
- [ ] Cross-language compatibility considered (Rust/Python/TS)

## Security impact (required for worker changes)

- [ ] Does this change the signing format (`signing_message`)? If yes, updated Rust/Python/TS + docs + tests.
- [ ] Does this change canonical JSON hashing? If yes, updated cross-language fixtures/tests.
- [ ] Does this change gatekeeper layer mapping? If yes, updated docs + tests.
- [ ] Does this affect bind/TLS/mTLS defaults? If yes, explain the safety reasoning.

