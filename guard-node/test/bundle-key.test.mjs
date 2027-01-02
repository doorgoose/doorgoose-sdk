import assert from 'node:assert/strict'
import { generateKeyPairSync, sign } from 'node:crypto'
import { readFileSync } from 'node:fs'
import http from 'node:http'
import test from 'node:test'
import { DoorgooseGuard } from '../dist/index.js'

const MIB = 1024 * 1024
const BUNDLE_PATH = '/api/v1/guard/bundle'

function makeKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const spki = publicKey.export({ format: 'der', type: 'spki' })
  return { priv: privateKey, rawPubB64: Buffer.from(spki.subarray(spki.length - 32)).toString('base64') }
}

function ruleSetDoc({ revision, workspaceId, routeGlob, publishedAt = '2027-01-02T00:00:00Z' }) {
  const doc = {
    bundleVersion: '2027-01-02#rev' + revision,
    revision,
    globalMode: 'block',
    virtualPatches: routeGlob
      ? [{ patchId: 'gr_rev_' + revision, service: '*', method: 'GET', mode: 'block', routeGlob, target: 'path', responseStatus: 403 }]
      : [],
    aiMcpGuardrails: { reversibleTokenization: false },
    publishedAt,
  }
  if (workspaceId !== undefined) doc.workspaceId = workspaceId
  return doc
}

function signRuleSet(doc, priv) {
  const payload = Buffer.from(JSON.stringify(doc), 'utf8')
  return { payload, signature: sign(null, payload, priv).toString('base64') }
}

/** The feed answer. padBytes fills a field outside the signed payload, to test the size limit. */
function feedAnswer(signed, padBytes = 0, extra = {}) {
  const answer = { payload: signed.payload.toString('base64'), signature: signed.signature, ...extra }
  if (padBytes > 0) answer.pad = 'x'.repeat(padBytes)
  return JSON.stringify(answer)
}

function startFeed(respond) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      res.on('error', () => undefined)
      if (req.url !== BUNDLE_PATH) {
        res.writeHead(202, { 'Content-Type': 'application/json' })
        res.end('{}')
        return
      }
      respond(req, res)
    })
    server.listen(0, '127.0.0.1', () => resolve(server))
  })
}

async function stopFeed(server) {
  server.closeAllConnections()
  await new Promise((resolve) => server.close(resolve))
}

function feedOrigin(server) {
  return 'http://127.0.0.1:' + server.address().port
}

function feedGuard(server, overrides = {}) {
  return new DoorgooseGuard({
    service: 'orders-api',
    key: 'dg_guard_bundle_test',
    endpoint: feedOrigin(server) + '/api/v1/guard/ingest',
    flushIntervalMs: 0,
    heartbeatIntervalMs: 0,
    bundleIntervalMs: 0,
    ...overrides,
  })
}

function sendJson(res, body) {
  res.writeHead(200, { 'Content-Type': 'application/json' })
  res.end(body)
}

test('without a configured public key no rule set is fetched, one warning is written, and the answer public_key is ignored', async () => {
  const { priv, rawPubB64 } = makeKeyPair()
  let bundleHits = 0
  const server = await startFeed((req, res) => {
    bundleHits++
    const signed = signRuleSet(ruleSetDoc({ revision: 1, routeGlob: '/api/blocked/*' }), priv)
    sendJson(res, feedAnswer(signed, 0, { public_key: rawPubB64 }))
  })
  const warnings = []
  const originalWarn = console.warn
  console.warn = (...args) => warnings.push(args.join(' '))
  try {
    const guard = feedGuard(server, { publicKey: '' })
    assert.equal(await guard.refreshBundle(), false)
    assert.equal(await guard.refreshBundle(), false)
    assert.equal(bundleHits, 0)
    assert.equal(warnings.length, 1, 'exactly one warning')
    assert.match(warnings[0], /public_key/)

    const handler = guard.wrapFetch(() => new Response('ok', { status: 200 }))
    assert.equal((await handler(new Request('https://app.example/api/blocked/x'))).status, 200)
    assert.equal((await handler(new Request('https://app.example/api/health'))).status, 200)
    assert.equal(guard.evaluateSql("SELECT * FROM users WHERE id = '1' OR '1'='1'", 'GET /api/x').allowed, false)
    await guard.shutdown()
  } finally {
    console.warn = originalWarn
    await stopFeed(server)
  }
})

test('with a configured public key the rule set signed by that key is applied and blocks the route', async () => {
  const { priv, rawPubB64 } = makeKeyPair()
  const signed = signRuleSet(ruleSetDoc({ revision: 1, routeGlob: '/api/blocked/*' }), priv)
  const server = await startFeed((req, res) => sendJson(res, feedAnswer(signed)))
  try {
    const guard = feedGuard(server, { publicKey: rawPubB64 })
    assert.equal(await guard.refreshBundle(), true)
    const handler = guard.wrapFetch(() => new Response('ok', { status: 200 }))
    assert.equal((await handler(new Request('https://app.example/api/blocked/x'))).status, 403)
    assert.equal((await handler(new Request('https://app.example/api/health'))).status, 200)
    await guard.shutdown()
  } finally {
    await stopFeed(server)
  }
})

test('does not follow a redirect from the rule set feed', async () => {
  const { priv, rawPubB64 } = makeKeyPair()
  const signed = signRuleSet(ruleSetDoc({ revision: 1, routeGlob: '/api/blocked/*' }), priv)
  let elsewhereHits = 0
  const server = await new Promise((resolve) => {
    const s = http.createServer((req, res) => {
      res.on('error', () => undefined)
      if (req.url === BUNDLE_PATH) {
        res.writeHead(302, { Location: '/elsewhere' })
        res.end()
        return
      }
      if (req.url === '/elsewhere') {
        elsewhereHits++
        sendJson(res, feedAnswer(signed))
        return
      }
      res.writeHead(202)
      res.end('{}')
    })
    s.listen(0, '127.0.0.1', () => resolve(s))
  })
  try {
    const guard = feedGuard(server, { publicKey: rawPubB64 })
    assert.equal(await guard.refreshBundle(), false)
    assert.equal(elsewhereHits, 0, 'the redirect target must not be requested')
    await guard.shutdown()
  } finally {
    await stopFeed(server)
  }
})

test('an answer that declares more than 4 MiB is refused, even when it is otherwise valid', async () => {
  const { priv, rawPubB64 } = makeKeyPair()
  const signed = signRuleSet(ruleSetDoc({ revision: 1, routeGlob: '/api/blocked/*' }), priv)
  const body = Buffer.from(feedAnswer(signed, 4 * MIB + 1024), 'utf8')
  const server = await startFeed((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': String(body.byteLength) })
    res.end(body)
  })
  try {
    const guard = feedGuard(server, { publicKey: rawPubB64 })
    assert.equal(await guard.refreshBundle(), false)
    const handler = guard.wrapFetch(() => new Response('ok', { status: 200 }))
    assert.equal((await handler(new Request('https://app.example/api/blocked/x'))).status, 200)
    await guard.shutdown()
  } finally {
    await stopFeed(server)
  }
})

test('an answer that streams more than 4 MiB without a length is refused, even when it is otherwise valid', async () => {
  const { priv, rawPubB64 } = makeKeyPair()
  const signed = signRuleSet(ruleSetDoc({ revision: 1, routeGlob: '/api/blocked/*' }), priv)
  const body = Buffer.from(feedAnswer(signed, 4 * MIB + 1024), 'utf8')
  const server = await startFeed((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' })
    for (let offset = 0; offset < body.byteLength; offset += 64 * 1024) {
      if (res.destroyed) break
      res.write(body.subarray(offset, offset + 64 * 1024))
    }
    res.end()
  })
  try {
    const guard = feedGuard(server, { publicKey: rawPubB64 })
    assert.equal(await guard.refreshBundle(), false)
    const handler = guard.wrapFetch(() => new Response('ok', { status: 200 }))
    assert.equal((await handler(new Request('https://app.example/api/blocked/x'))).status, 200)
    await guard.shutdown()
  } finally {
    await stopFeed(server)
  }
})

test('an answer of 1 MiB, under the limit, is applied', async () => {
  const { priv, rawPubB64 } = makeKeyPair()
  const signed = signRuleSet(ruleSetDoc({ revision: 1, routeGlob: '/api/blocked/*' }), priv)
  const server = await startFeed((req, res) => sendJson(res, feedAnswer(signed, MIB)))
  try {
    const guard = feedGuard(server, { publicKey: rawPubB64 })
    assert.equal(await guard.refreshBundle(), true)
    await guard.shutdown()
  } finally {
    await stopFeed(server)
  }
})

test('a rule set for another workspace is refused when a workspace is configured', async () => {
  const { priv, rawPubB64 } = makeKeyPair()
  const guard = new DoorgooseGuard({
    service: 'orders-api',
    key: '',
    endpoint: 'http://127.0.0.1:1/api/v1/guard/ingest',
    workspaceId: ' ws_alpha ',
    publicKey: rawPubB64,
    flushIntervalMs: 0,
    heartbeatIntervalMs: 0,
    bundleIntervalMs: 0,
  })
  const beta = signRuleSet(ruleSetDoc({ revision: 1, workspaceId: 'ws_beta', routeGlob: '/api/beta/*' }), priv)
  const unscoped = signRuleSet(ruleSetDoc({ revision: 1, routeGlob: '/api/unscoped/*' }), priv)
  const alpha = signRuleSet(ruleSetDoc({ revision: 1, workspaceId: 'ws_alpha', routeGlob: '/api/alpha/*' }), priv)
  assert.equal(await guard.applyPolicyBundle(beta.payload, beta.signature, rawPubB64), false)
  assert.equal(await guard.applyPolicyBundle(unscoped.payload, unscoped.signature, rawPubB64), false)
  assert.equal(guard.evaluateVirtualPatch('GET /api/beta/x', { method: 'GET', path: '/api/beta/x' }), null)
  assert.equal(await guard.applyPolicyBundle(alpha.payload, alpha.signature, rawPubB64), true)
  const blocked = guard.evaluateVirtualPatch('GET /api/alpha/x', { method: 'GET', path: '/api/alpha/x' })
  assert.equal(blocked?.allowed, false)
  await guard.shutdown()

  const anyWorkspace = new DoorgooseGuard({
    service: 'orders-api',
    key: '',
    endpoint: 'http://127.0.0.1:1/api/v1/guard/ingest',
    publicKey: rawPubB64,
    flushIntervalMs: 0,
    heartbeatIntervalMs: 0,
    bundleIntervalMs: 0,
  })
  assert.equal(await anyWorkspace.applyPolicyBundle(beta.payload, beta.signature, rawPubB64), true)
  await anyWorkspace.shutdown()
})

test('a rule set with a lower revision than the applied one is refused', async () => {
  const { priv, rawPubB64 } = makeKeyPair()
  const guard = new DoorgooseGuard({
    service: 'orders-api',
    key: '',
    endpoint: 'http://127.0.0.1:1/api/v1/guard/ingest',
    publicKey: rawPubB64,
    flushIntervalMs: 0,
    heartbeatIntervalMs: 0,
    bundleIntervalMs: 0,
  })
  const five = signRuleSet(ruleSetDoc({ revision: 5, routeGlob: '/api/five/*' }), priv)
  const four = signRuleSet(ruleSetDoc({ revision: 4, routeGlob: '/api/four/*' }), priv)
  assert.equal(await guard.applyPolicyBundle(five.payload, five.signature, rawPubB64), true)
  assert.equal(await guard.applyPolicyBundle(four.payload, four.signature, rawPubB64), false)
  assert.equal(guard.evaluateVirtualPatch('GET /api/four/x', { method: 'GET', path: '/api/four/x' }), null)
  assert.equal(guard.evaluateVirtualPatch('GET /api/five/x', { method: 'GET', path: '/api/five/x' })?.allowed, false)
  await guard.shutdown()
})

const sharedCases = JSON.parse(readFileSync(new URL('../../guard-cases.json', import.meta.url), 'utf8'))

for (const tc of sharedCases.cases) {
  test('shared protection rule case ' + tc.name, async () => {
    const { priv, rawPubB64 } = makeKeyPair()
    const guard = new DoorgooseGuard({
      service: tc.service || 'web-api',
      key: '',
      endpoint: 'http://127.0.0.1:1/api/v1/guard/ingest',
      publicKey: rawPubB64,
      flushIntervalMs: 0,
      heartbeatIntervalMs: 0,
      bundleIntervalMs: 0,
    })
    try {
      const signed = signRuleSet(
        { bundleVersion: 'test#1', revision: 1, virtualPatches: tc.rules, aiMcpGuardrails: { reversibleTokenization: false } },
        priv,
      )
      assert.equal(await guard.applyPolicyBundle(signed.payload, signed.signature, rawPubB64), true)
      const headers = Object.entries(tc.request.headers).map(([k, v]) => k + ': ' + v).join('\n')
      const decision = guard.evaluateVirtualPatch(tc.request.method + ' ' + tc.request.path, {
        method: tc.request.method,
        path: tc.request.path,
        query: tc.request.query,
        headers,
        body: tc.request.body,
      })
      if (tc.outcome === 'blocked') {
        assert.ok(decision, 'expected a block')
        assert.equal(decision.allowed, false)
        assert.equal(decision.ruleId, tc.expectedRuleId)
        assert.equal(decision.responseStatus, tc.expectedStatus)
      } else {
        assert.ok(!decision || decision.allowed, 'expected a pass')
      }
    } finally {
      await guard.shutdown()
    }
  })
}
