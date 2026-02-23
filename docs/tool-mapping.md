# Tool → Layer mapping (MVP)

This document reflects the current `clawmesh-types::Action` mapping.

## Layer A (read-only)

- `Open`
- `Snapshot`
- `GetText`
- `Screenshot`
- `GetAttribute`
- `GetTitle`
- `GetUrl`
- `GetCookies`
- `ListElements`
- `WaitForNavigation`

## Layer B (2PC + domain whitelist)

- `Click`
- `Type`
- `Scroll`
- `Select`
- `Hover`
- `WaitForSelector`
- `GoBack`
- `GoForward`

## Layer C (disabled by default)

- `EvaluateScript`
- `GetLocalStorage`
- `CustomPlaywright`
