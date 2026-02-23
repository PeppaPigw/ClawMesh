---
title: Two-phase commit (plan / commit)
---

For any job that requires **Layer B** or **Layer C**, the worker enforces a 2PC flow:

1) `POST /job/plan` — validate layers, compute side effects, and store a plan
2) `POST /job/commit` — execute exactly that plan (only if the plan hash matches)

Why this matters:

- You get a safe review/approval point for side effects.
- The worker can enforce expiry and prevent stale plans from executing.

See the API reference for exact request/response shapes.

