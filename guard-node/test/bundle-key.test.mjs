import assert from 'node:assert/strict'
import { generateKeyPairSync, sign } from 'node:crypto'
import { chmodSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import { tmpdir } from 'node:os'
import path from 'node:path'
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

test('without stateDir nothing is saved on disk and restart accepts older revisions', async () => {
  const { priv, rawPubB64 } = makeKeyPair()
  const five = signRuleSet(ruleSetDoc({ revision: 5, workspaceId: 'ws_alpha', routeGlob: '/api/five/*' }), priv)
  const four = signRuleSet(ruleSetDoc({ revision: 4, workspaceId: 'ws_alpha', routeGlob: '/api/four/*' }), priv)

  const g1 = new DoorgooseGuard({
    service: 'orders-api',
    key: '',
    endpoint: 'http://127.0.0.1:1/api/v1/guard/ingest',
    workspaceId: 'ws_alpha',
    publicKey: rawPubB64,
    flushIntervalMs: 0,
    heartbeatIntervalMs: 0,
    bundleIntervalMs: 0,
  })
  assert.equal(await g1.applyPolicyBundle(five.payload, five.signature, rawPubB64), true)
  await g1.shutdown()

  const g2 = new DoorgooseGuard({
    service: 'orders-api',
    key: '',
    endpoint: 'http://127.0.0.1:1/api/v1/guard/ingest',
    workspaceId: 'ws_alpha',
    publicKey: rawPubB64,
    flushIntervalMs: 0,
    heartbeatIntervalMs: 0,
    bundleIntervalMs: 0,
  })
  assert.equal(await g2.applyPolicyBundle(four.payload, four.signature, rawPubB64), true)
  assert.equal(g2.evaluateVirtualPatch('GET /api/four/x', { method: 'GET', path: '/api/four/x' })?.allowed, false)
  await g2.shutdown()
})

test('with stateDir or DOORGOOSE_GUARD_STATE_DIR a restart refuses an older rule set and writes mode 0600', async () => {
  const { priv, rawPubB64 } = makeKeyPair()
  const dir = mkdtempSync(path.join(tmpdir(), 'dg-guard-rev-old-'))
  let current = signRuleSet(ruleSetDoc({ revision: 5, workspaceId: 'ws_alpha', routeGlob: '/api/five/*' }), priv)
  const server = await startFeed((req, res) => sendJson(res, feedAnswer(current)))
  try {
    const g1 = feedGuard(server, {
      key: 'dg_guard_secret_never_stored',
      workspaceId: 'ws_alpha',
      publicKey: rawPubB64,
      stateDir: dir,
    })
    assert.equal(await g1.refreshBundle(), true)
    await g1.shutdown()

    const entries = readdirSync(dir)
    assert.equal(entries.length, 1, 'expected one state file and no leftover temp files')
    const filePath = path.join(dir, entries[0])
    assert.equal(statSync(filePath).mode & 0o777, 0o600)
    const content = readFileSync(filePath, 'utf8')
    assert.equal(content.includes('dg_guard_secret_never_stored'), false, 'must not store secret key')
    assert.equal(JSON.parse(content).revision, 5)

    // Restart using DOORGOOSE_GUARD_STATE_DIR with an older bundle (rev 4)
    current = signRuleSet(ruleSetDoc({ revision: 4, workspaceId: 'ws_alpha', routeGlob: '/api/four/*' }), priv)
    const prevEnv = process.env.DOORGOOSE_GUARD_STATE_DIR
    process.env.DOORGOOSE_GUARD_STATE_DIR = dir
    try {
      const g2 = feedGuard(server, {
        key: 'dg_guard_secret_never_stored',
        workspaceId: 'ws_alpha',
        publicKey: rawPubB64,
      })
      assert.equal(await g2.refreshBundle(), false)
      const handler = g2.wrapFetch(() => new Response('ok', { status: 200 }))
      assert.equal((await handler(new Request('https://app.example/api/four/x'))).status, 200)
      await g2.shutdown()
    } finally {
      if (prevEnv === undefined) {
        delete process.env.DOORGOOSE_GUARD_STATE_DIR
      } else {
        process.env.DOORGOOSE_GUARD_STATE_DIR = prevEnv
      }
    }
  } finally {
    await stopFeed(server)
    rmSync(dir, { recursive: true, force: true })
  }
})

test('restart accepts the same revision and a newer revision, then refuses the old one', async () => {
  const { priv, rawPubB64 } = makeKeyPair()
  const dir = mkdtempSync(path.join(tmpdir(), 'dg-guard-rev-new-'))
  try {
    const rev5 = signRuleSet(ruleSetDoc({ revision: 5, workspaceId: 'ws_alpha', routeGlob: '/api/five/*' }), priv)
    const rev6 = signRuleSet(ruleSetDoc({ revision: 6, workspaceId: 'ws_alpha', routeGlob: '/api/six/*' }), priv)

    const g1 = new DoorgooseGuard({
      service: 'orders-api',
      key: '',
      endpoint: 'http://127.0.0.1:1/api/v1/guard/ingest',
      workspaceId: 'ws_alpha',
      publicKey: rawPubB64,
      stateDir: dir,
      flushIntervalMs: 0,
      heartbeatIntervalMs: 0,
      bundleIntervalMs: 0,
    })
    assert.equal(await g1.applyPolicyBundle(rev5.payload, rev5.signature, rawPubB64), true)
    await g1.shutdown()

    // Restart with the same revision (rev 5) and then a newer revision (rev 6)
    const g2 = new DoorgooseGuard({
      service: 'orders-api',
      key: '',
      endpoint: 'http://127.0.0.1:1/api/v1/guard/ingest',
      workspaceId: 'ws_alpha',
      publicKey: rawPubB64,
      stateDir: dir,
      flushIntervalMs: 0,
      heartbeatIntervalMs: 0,
      bundleIntervalMs: 0,
    })
    assert.equal(await g2.applyPolicyBundle(rev5.payload, rev5.signature, rawPubB64), true)
    assert.equal(g2.evaluateVirtualPatch('GET /api/five/x', { method: 'GET', path: '/api/five/x' })?.allowed, false)
    assert.equal(await g2.applyPolicyBundle(rev6.payload, rev6.signature, rawPubB64), true)
    assert.equal(g2.evaluateVirtualPatch('GET /api/six/x', { method: 'GET', path: '/api/six/x' })?.allowed, false)
    assert.equal(g2.evaluateVirtualPatch('GET /api/five/x', { method: 'GET', path: '/api/five/x' }), null)
    await g2.shutdown()

    const entries = readdirSync(dir)
    assert.equal(entries.length, 1)
    const filePath = path.join(dir, entries[0])
    assert.equal(statSync(filePath).mode & 0o777, 0o600)
    assert.equal(JSON.parse(readFileSync(filePath, 'utf8')).revision, 6)

    // Next restart refuses rev 5
    const g3 = new DoorgooseGuard({
      service: 'orders-api',
      key: '',
      endpoint: 'http://127.0.0.1:1/api/v1/guard/ingest',
      workspaceId: 'ws_alpha',
      publicKey: rawPubB64,
      stateDir: dir,
      flushIntervalMs: 0,
      heartbeatIntervalMs: 0,
      bundleIntervalMs: 0,
    })
    assert.equal(await g3.applyPolicyBundle(rev5.payload, rev5.signature, rawPubB64), false)
    assert.equal(await g3.applyPolicyBundle(rev6.payload, rev6.signature, rawPubB64), true)
    await g3.shutdown()
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('a broken or unreadable state file logs one warning, counts as no memory, and keeps working', async () => {
  const { priv, rawPubB64 } = makeKeyPair()
  const dir = mkdtempSync(path.join(tmpdir(), 'dg-guard-rev-broken-'))
  const warnings = []
  const originalWarn = console.warn
  console.warn = (...args) => warnings.push(args.join(' '))
  try {
    const rev5 = signRuleSet(ruleSetDoc({ revision: 5, workspaceId: 'ws_alpha', routeGlob: '/api/five/*' }), priv)
    const rev3 = signRuleSet(ruleSetDoc({ revision: 3, workspaceId: 'ws_alpha', routeGlob: '/api/three/*' }), priv)
    const rev2 = signRuleSet(ruleSetDoc({ revision: 2, workspaceId: 'ws_alpha', routeGlob: '/api/two/*' }), priv)

    const g1 = new DoorgooseGuard({
      service: 'orders-api',
      key: '',
      endpoint: 'http://127.0.0.1:1/api/v1/guard/ingest',
      workspaceId: 'ws_alpha',
      publicKey: rawPubB64,
      stateDir: dir,
      flushIntervalMs: 0,
      heartbeatIntervalMs: 0,
      bundleIntervalMs: 0,
    })
    assert.equal(await g1.applyPolicyBundle(rev5.payload, rev5.signature, rawPubB64), true)
    await g1.shutdown()

    const filePath = path.join(dir, readdirSync(dir)[0])
    writeFileSync(filePath, '{not-valid-json', 'utf8')

    // Restart with broken file: warns once, accepts rev 3, repairs file
    const g2 = new DoorgooseGuard({
      service: 'orders-api',
      key: '',
      endpoint: 'http://127.0.0.1:1/api/v1/guard/ingest',
      workspaceId: 'ws_alpha',
      publicKey: rawPubB64,
      stateDir: dir,
      flushIntervalMs: 0,
      heartbeatIntervalMs: 0,
      bundleIntervalMs: 0,
    })
    assert.equal(await g2.applyPolicyBundle(rev3.payload, rev3.signature, rawPubB64), true)
    assert.equal(await g2.applyPolicyBundle(rev2.payload, rev2.signature, rawPubB64), false)
    assert.equal(warnings.length, 1, 'broken file must emit exactly one warning')
    assert.equal(g2.evaluateVirtualPatch('GET /api/three/x', { method: 'GET', path: '/api/three/x' })?.allowed, false)
    assert.equal(JSON.parse(readFileSync(filePath, 'utf8')).revision, 3)
    await g2.shutdown()

    // Unreadable file (mode 0000): warns once, counts as no memory, and replaces file atomically
    if (typeof process.getuid === 'function' && process.getuid() !== 0) {
      warnings.length = 0
      chmodSync(filePath, 0o000)
      const g3 = new DoorgooseGuard({
        service: 'orders-api',
        key: '',
        endpoint: 'http://127.0.0.1:1/api/v1/guard/ingest',
        workspaceId: 'ws_alpha',
        publicKey: rawPubB64,
        stateDir: dir,
        flushIntervalMs: 0,
        heartbeatIntervalMs: 0,
        bundleIntervalMs: 0,
      })
      assert.equal(await g3.applyPolicyBundle(rev2.payload, rev2.signature, rawPubB64), true)
      assert.equal(warnings.length, 1, 'unreadable file must emit exactly one warning')
      assert.equal(statSync(filePath).mode & 0o777, 0o600)
      assert.equal(JSON.parse(readFileSync(filePath, 'utf8')).revision, 2)
      await g3.shutdown()
    }
  } finally {
    console.warn = originalWarn
    rmSync(dir, { recursive: true, force: true })
  }
})

test('a folder without write rights never stops the app and keeps enforcing rules in memory', async () => {
  const { priv, rawPubB64 } = makeKeyPair()
  const dir = mkdtempSync(path.join(tmpdir(), 'dg-guard-rev-ro-'))
  const warnings = []
  const originalWarn = console.warn
  console.warn = (...args) => warnings.push(args.join(' '))
  try {
    chmodSync(dir, 0o555)
    const rev5 = signRuleSet(ruleSetDoc({ revision: 5, workspaceId: 'ws_alpha', routeGlob: '/api/five/*' }), priv)
    const rev4 = signRuleSet(ruleSetDoc({ revision: 4, workspaceId: 'ws_alpha', routeGlob: '/api/four/*' }), priv)
    const errors = []
    const guard = new DoorgooseGuard({
      service: 'orders-api',
      key: '',
      endpoint: 'http://127.0.0.1:1/api/v1/guard/ingest',
      workspaceId: 'ws_alpha',
      publicKey: rawPubB64,
      stateDir: dir,
      flushIntervalMs: 0,
      heartbeatIntervalMs: 0,
      bundleIntervalMs: 0,
      onError: (err) => errors.push(err),
    })

    assert.equal(await guard.applyPolicyBundle(rev5.payload, rev5.signature, rawPubB64), true)
    assert.equal(guard.evaluateVirtualPatch('GET /api/five/x', { method: 'GET', path: '/api/five/x' })?.allowed, false)
    assert.equal(await guard.applyPolicyBundle(rev4.payload, rev4.signature, rawPubB64), false)
    if (typeof process.getuid === 'function' && process.getuid() !== 0) {
      assert.equal(errors.length, 1)
      assert.equal(warnings.length, 1)
    }
    await guard.shutdown()
  } finally {
    console.warn = originalWarn
    chmodSync(dir, 0o755)
    rmSync(dir, { recursive: true, force: true })
  }
})

test('two workspaces in one folder keep separate revisions across restarts', async () => {
  const { priv, rawPubB64 } = makeKeyPair()
  const dir = mkdtempSync(path.join(tmpdir(), 'dg-guard-rev-two-ws-'))
  try {
    const alpha10 = signRuleSet(ruleSetDoc({ revision: 10, workspaceId: 'ws_alpha', routeGlob: '/api/alpha/*' }), priv)
    const alpha9 = signRuleSet(ruleSetDoc({ revision: 9, workspaceId: 'ws_alpha', routeGlob: '/api/alpha-old/*' }), priv)
    const beta2 = signRuleSet(ruleSetDoc({ revision: 2, workspaceId: 'ws_beta', routeGlob: '/api/beta/*' }), priv)
    const beta1 = signRuleSet(ruleSetDoc({ revision: 1, workspaceId: 'ws_beta', routeGlob: '/api/beta-old/*' }), priv)

    const gA1 = new DoorgooseGuard({
      service: 'orders-api',
      key: '',
      endpoint: 'http://127.0.0.1:1/api/v1/guard/ingest',
      workspaceId: 'ws_alpha',
      publicKey: rawPubB64,
      stateDir: dir,
      flushIntervalMs: 0,
      heartbeatIntervalMs: 0,
      bundleIntervalMs: 0,
    })
    const gB1 = new DoorgooseGuard({
      service: 'billing-api',
      key: '',
      endpoint: 'http://127.0.0.1:1/api/v1/guard/ingest',
      workspaceId: 'ws_beta',
      publicKey: rawPubB64,
      stateDir: dir,
      flushIntervalMs: 0,
      heartbeatIntervalMs: 0,
      bundleIntervalMs: 0,
    })

    assert.equal(await gA1.applyPolicyBundle(alpha10.payload, alpha10.signature, rawPubB64), true)
    assert.equal(await gB1.applyPolicyBundle(beta2.payload, beta2.signature, rawPubB64), true)
    await gA1.shutdown()
    await gB1.shutdown()

    const files = readdirSync(dir)
    assert.equal(files.length, 2, 'each workspace must have its own state file')
    for (const f of files) {
      assert.equal(statSync(path.join(dir, f)).mode & 0o777, 0o600)
    }

    // Restart both workspaces sharing the same folder
    const gA2 = new DoorgooseGuard({
      service: 'orders-api',
      key: '',
      endpoint: 'http://127.0.0.1:1/api/v1/guard/ingest',
      workspaceId: 'ws_alpha',
      publicKey: rawPubB64,
      stateDir: dir,
      flushIntervalMs: 0,
      heartbeatIntervalMs: 0,
      bundleIntervalMs: 0,
    })
    const gB2 = new DoorgooseGuard({
      service: 'billing-api',
      key: '',
      endpoint: 'http://127.0.0.1:1/api/v1/guard/ingest',
      workspaceId: 'ws_beta',
      publicKey: rawPubB64,
      stateDir: dir,
      flushIntervalMs: 0,
      heartbeatIntervalMs: 0,
      bundleIntervalMs: 0,
    })

    assert.equal(await gA2.applyPolicyBundle(alpha9.payload, alpha9.signature, rawPubB64), false)
    assert.equal(await gA2.applyPolicyBundle(alpha10.payload, alpha10.signature, rawPubB64), true)
    assert.equal(await gB2.applyPolicyBundle(beta1.payload, beta1.signature, rawPubB64), false)
    assert.equal(await gB2.applyPolicyBundle(beta2.payload, beta2.signature, rawPubB64), true)
    await gA2.shutdown()
    await gB2.shutdown()
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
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
