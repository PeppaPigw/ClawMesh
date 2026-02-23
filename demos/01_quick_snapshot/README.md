# Demo 01: Quick snapshot + screenshot

Goal: get a job running end-to-end and save a screenshot to disk.

This demo uses the worker `mock` executor by default, so it runs without
Playwright/Chromium. The screenshot will be a tiny transparent PNG in mock
mode, but the full signed + audited pipeline is exercised.

## Run

From the repo root:

```bash
./demos/01_quick_snapshot/run.sh
```

Outputs:
- `./demos/01_quick_snapshot/out/screenshot.png`
- Evidence and audit data in `./demos/01_quick_snapshot/out/home/`

