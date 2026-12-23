---
name: platform-adapt
description: Rapidly generate and verify a disposable per-event competition platform adapter (.saturn/platform.json or .saturn/adapters/<race>.mjs) for Arena Mode without modifying the core Mode repository.
---

# `platform-adapt` — 10-Minute Disposable Adapter Workflow

Use this skill whenever a competition runs on a custom or one-off platform not covered by the built-in standard adapters (`ctfd`, `gzctf`, `ctfplus`). **Never edit the core `arena-mode` repo for a single-event API.**

## 1. Choose the lightest layer

1. **Declarative JSON (`.saturn/platform.json`) — default for ~80% of platforms**
   - Cookie, Bearer token, or Basic auth + REST JSON endpoints for `list`, `submit`, optional `metadata` / `state` / `instance` / `download`.
   - Zero executable code; deleted automatically when the event workspace is archived.
   - Start from `templates/platform-generic.example.json`.
2. **Single-file JS adapter (`.saturn/adapters/<race>.mjs`) — only when needed**
   - Use for encrypted/RSA login flows, request signing, HTML scraping, multipart uploads, or non-JSON responses.
   - Start from `templates/adapter-template.mjs`.
   - Must live strictly inside `<workspace>/.saturn/adapters/` (or `~/.saturn/adapters/` if you want to reuse across runs).

## 2. Collect read-only API facts first

Inspect only the documented/browser-observed API schema (URL paths, HTTP methods, request body keys, sample JSON responses, and error codes for wrong / already-solved / rate-limited / 401). Never commit raw cookies, tokens, or private target data into the Mode repository.

## 3. Declare accurate `capabilities`

Set every boolean truthfully so `main` never wastes calls on unsupported endpoints:

```json
{
  "auth": ["cookie"],
  "hasContainer": false,
  "liveState": true,
  "writeup": false,
  "websocket": false
}
```

## 4. Verify offline before connecting live

```bash
node <arena-mode>/scripts/test-adapter.mjs .saturn/platform.json --generic
# or for custom .mjs:
node <arena-mode>/scripts/test-adapter.mjs .saturn/adapters/<race>.mjs
```

Confirm:
- `connect()` passes and rejects HTTP 401 as `PLATFORM_AUTH_FAILED`;
- `list()` returns `{ id, remoteId, title, category, points, description, resources }`;
- `submit()` classifies `correct`, `incorrect`, `already_solved`, and `rate_limited` cleanly with zero secret leakage.

## 5. Connect from `main`

- Declarative JSON:
  ```json
  arena_platform_connect({ "platform": "generic", "baseUrl": "https://race.example/", "configPath": ".saturn/platform.json", "auth": { "cookie": "..." }, "insecureTls": false })
  ```
- Custom `.mjs`:
  ```json
  arena_platform_connect({ "platform": "custom", "baseUrl": "https://race.example/", "adapterPath": ".saturn/adapters/<race>.mjs", "auth": { "cookie": "..." }, "insecureTls": false })
  ```
