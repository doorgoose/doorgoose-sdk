# `@doorgoose/guard`

Apache-2.0 fail-open in-app RASP & AI/MCP runtime firewall SDK for Node.js (`>= 20`) and Cloudflare Workers.

- **Fail-open guarantee:** Errors or ingest timeouts never interrupt application traffic.
- **Zero runtime dependencies & zero Node built-ins:** Uses Web-standard `CompressionStream('gzip')` and Fetch API over HTTPS `:443`, running identically in Cloudflare Workers (with or without `nodejs_compat`), Node.js, Deno, and Bun.
- **Local sink protection, sub-millisecond on small requests:** Blocks SQLi, SSRF (RFC1918/IMDS/loopback), path traversal (including `/.env`), prompt injection, and non-reversibly redacts secrets & PII before outbound LLM/tool calls.

## Install

```bash
npm install https://github.com/doorgoose/doorgoose-sdk/releases/download/v0.9.16/doorgoose-guard-0.9.16.tgz
```

The copy on npm is older and has no rules of your own, so use this address.

## Quickstart (Node / Express)

```ts
import { initGuard } from '@doorgoose/guard'

const guard = initGuard({
  service: 'my-api',
  key: process.env.DOORGOOSE_GUARD_KEY,
  publicKey: process.env.DOORGOOSE_GUARD_PUBLIC_KEY,
  endpoint: 'https://app.doorgoose.com/api/v1/guard/ingest',
})

// Express / Connect middleware
app.use(guard.middleware())

// Or verify connectivity immediately
await guard.sendHeartbeat('GET /healthz')
```

Rule sets are applied only when a public key is set, through `publicKey` or `DOORGOOSE_GUARD_PUBLIC_KEY`. Without one the guard writes one warning, fetches no rule sets, and keeps running. `workspaceId` is optional and, when set, refuses rule sets for another workspace.

On a route with a body rule, your app starts after the body has been read, up to 8 MiB.

Set `stateDir` (or `DOORGOOSE_GUARD_STATE_DIR`) on Node.js to keep the highest accepted rule set revision for each workspace and key in a small file across restarts, written via a temporary file and rename with mode `0600`. Without this option revisions stay only in memory. Read or write errors never stop the application; a broken or unreadable file logs one warning and counts as no saved revision.

## Quickstart (Cloudflare Workers / TanStack Start)

```ts
import { initGuard } from '@doorgoose/guard'

const guard = initGuard({
  service: 'my-worker',
  // Reads env.DOORGOOSE_GUARD_KEY and env.DOORGOOSE_GUARD_PUBLIC_KEY automatically on first request if omitted here
})

export default {
  fetch: guard.wrapFetch(async (request, env, ctx) => {
    return handler.fetch(request, env, ctx)
  }),
}
```

## License

Apache-2.0
