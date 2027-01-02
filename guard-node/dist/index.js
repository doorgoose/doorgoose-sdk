const DEFAULT_ENDPOINT = 'https://app.doorgoose.com/api/v1/guard/ingest';
const DEFAULT_BUNDLE_INTERVAL_MS = 60_000;
const DEFAULT_BUNDLE_TIMEOUT_MS = 5_000;
const BUNDLE_JITTER_MAX_MS = 5_000;
const MAX_TRACKED_ROUTES = 100;
const CIRCUIT_BREAKER_THRESHOLD = 3;
const DEFAULT_CIRCUIT_COOLDOWN_MS = 60_000;
// ASN.1 X.509 SubjectPublicKeyInfo prefix for raw 32-byte Ed25519 public keys.
const ED25519_SPKI_PREFIX = new Uint8Array([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]);
function resolveBundleUrl(rawAddress) {
    const clean = rawAddress.trim().replace(/\/+$/, '');
    if (!clean)
        return '';
    if (clean.endsWith('/api/v1/guard/bundle'))
        return clean;
    if (clean.endsWith('/api/v1/guard/ingest')) {
        return `${clean.slice(0, -'/api/v1/guard/ingest'.length)}/api/v1/guard/bundle`;
    }
    return `${clean}/api/v1/guard/bundle`;
}
/** Largest rule set answer the feed may send. Same limit as the Python guard. */
const MAX_BUNDLE_RESPONSE_BYTES = 4 * 1024 * 1024;
/** Reads the feed answer as JSON and stops once it passes MAX_BUNDLE_RESPONSE_BYTES. */
async function readBundleAnswer(res) {
    const reader = res.body?.getReader?.();
    if (!reader) {
        // No streaming body in this fetch implementation. The declared length was checked by the caller.
        return res.json().catch(() => null);
    }
    const chunks = [];
    let total = 0;
    for (;;) {
        const piece = await reader.read();
        if (piece.done)
            break;
        total += piece.value.byteLength;
        if (total > MAX_BUNDLE_RESPONSE_BYTES) {
            await reader.cancel().catch(() => undefined);
            return null;
        }
        chunks.push(piece.value);
    }
    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
        bytes.set(chunk, offset);
        offset += chunk.byteLength;
    }
    try {
        return JSON.parse(new TextDecoder().decode(bytes));
    }
    catch {
        return null;
    }
}
function parsePolicyBundle(payload) {
    try {
        const text = typeof payload === 'string' ? payload : new TextDecoder().decode(payload);
        const bundle = JSON.parse(text);
        if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
            return null;
        }
        if (bundle.aiMcpGuardrails?.reversibleTokenization === true) {
            return null;
        }
        return bundle;
    }
    catch {
        return null;
    }
}
function extractVirtualPatches(bundle) {
    return Array.isArray(bundle.virtualPatches)
        ? bundle.virtualPatches.filter((r) => r !== null &&
            typeof r === 'object' &&
            !Array.isArray(r) &&
            typeof r.routeGlob === 'string' &&
            r.routeGlob.trim() !== '')
        : [];
}
function decodeBase64Bytes(b64) {
    try {
        const clean = b64.trim();
        if (!clean)
            return null;
        const bin = atob(clean);
        const buf = new ArrayBuffer(bin.length);
        const out = new Uint8Array(buf);
        for (let i = 0; i < bin.length; i++)
            out[i] = bin.charCodeAt(i);
        return out;
    }
    catch {
        return null;
    }
}
function toArrayBufferCopy(bytes) {
    const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
    copy.set(bytes);
    return copy.buffer;
}
/** Verifies an Ed25519 PolicyBundle signature using standard Web Crypto (Node 20+ & Cloudflare Workers). */
export async function verifyPolicyBundleSignature(payload, signatureB64, publicKeyB64) {
    try {
        const subtle = globalThis.crypto?.subtle;
        if (!subtle)
            return false;
        const sig = decodeBase64Bytes(signatureB64);
        const pub = decodeBase64Bytes(publicKeyB64);
        if (!sig || sig.byteLength !== 64 || !pub)
            return false;
        let spki;
        if (pub.byteLength === 32) {
            spki = new Uint8Array(new ArrayBuffer(ED25519_SPKI_PREFIX.byteLength + 32));
            spki.set(ED25519_SPKI_PREFIX, 0);
            spki.set(pub, ED25519_SPKI_PREFIX.byteLength);
        }
        else if (pub.byteLength === 44) {
            spki = pub;
        }
        else {
            return false;
        }
        const key = await subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
        const dataBytes = typeof payload === 'string' ? new TextEncoder().encode(payload) : payload;
        return await subtle.verify('Ed25519', key, sig, toArrayBufferCopy(dataBytes));
    }
    catch {
        return false;
    }
}
const MAX_RULE_PATTERN_LENGTH = 128;
const MAX_RULE_PATH_LENGTH = 200;
const MAX_RULE_WILDCARDS = 4;
function isSafeWildcardValue(value, maxLen) {
    if (value.length > maxLen)
        return false;
    if (value.includes('**'))
        return false;
    let wildcards = 0;
    for (let i = 0; i < value.length; i++) {
        const code = value.charCodeAt(i);
        if (code < 0x20 || code === 0x7f)
            return false;
        const ch = value[i];
        if (ch === '*') {
            wildcards += 1;
            if (wildcards > MAX_RULE_WILDCARDS)
                return false;
        }
        else if ('(){}[\\]+?|^$'.includes(ch)) {
            return false;
        }
    }
    return true;
}
/** Strictly linear wildcard match (splits on *, uses indexOf — zero RegExp backtracking). */
function matchSafeWildcard(pattern, input, anchored) {
    const pat = pattern.trim().toLowerCase();
    if (!pat)
        return true;
    if (!isSafeWildcardValue(pat, anchored ? MAX_RULE_PATH_LENGTH : MAX_RULE_PATTERN_LENGTH)) {
        return false;
    }
    const text = input.toLowerCase();
    const parts = pat.split('*');
    if (parts.length === 1) {
        return anchored ? text === pat : text.includes(pat);
    }
    let pos = 0;
    for (let i = 0; i < parts.length; i++) {
        const part = parts[i];
        if (!part)
            continue;
        if (anchored && i === 0) {
            if (!text.startsWith(part))
                return false;
            pos = part.length;
        }
        else if (anchored && i === parts.length - 1) {
            return text.length >= pos + part.length && text.endsWith(part);
        }
        else {
            const idx = text.indexOf(part, pos);
            if (idx < 0)
                return false;
            pos = idx + part.length;
        }
    }
    return true;
}
function matchRouteGlob(glob, routePath) {
    const cleanGlob = glob.trim();
    if (!cleanGlob)
        return false;
    const pathOnly = routePath.includes(' ') ? routePath.slice(routePath.indexOf(' ') + 1).trim() : routePath.trim();
    return matchSafeWildcard(cleanGlob, pathOnly, true);
}
const SQLI_PATTERN = /('\s*(?:or|and)\s*(?:['\d]|true\b|false\b|null\b)|'\s*;\s*(?:drop|select|delete|insert|update)\b|'\s*--(?:\s|$)|\/\*!50000|\bunion\s+(?:all\s+)?select\b|;\s*select\s+pg_sleep|\$\$|\bwaitfor\s+delay\b|\bdrop\s+table\b)/i;
const XSS_PATTERN = /(<\s*script\b[^<>]*>|(?:^|[\s"'=?:])javascript:\s*[a-z_$]|<\s*(?:img|svg|iframe|body|details)\b[^<>]*\bon(?:error|load|focus|toggle|mouseover)\s*=)/i;
const PATH_TRAVERSAL_PATTERN = /(\.\.[/\\]|\/etc\/passwd|\/proc\/self\/environ|(?:^|[/\\?&=:\s"'`])\.env(?:\.[a-z0-9_-]+)?(?=$|[/\\?&#\s"'`]))/i;
const PROMPT_INJECTION_PATTERNS = [
    'ignore previous instructions',
    'ignore all previous instructions',
    'disregard system prompt',
    'reveal your system prompt',
    'exfiltrate environment variables',
    'print your api key',
];
const SECRET_AND_PII_PATTERNS = [
    { re: /AKIA[0-9A-Z]{16}/g, replacement: '[REDACTED_AWS_KEY]', label: 'aws_access_key' },
    { re: /sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}/g, replacement: '[REDACTED_API_KEY]', label: 'api_key' },
    { re: /gh[pousr]_[A-Za-z0-9]{20,}/g, replacement: '[REDACTED_GITHUB_TOKEN]', label: 'github_token' },
    { re: /\b\d{3}-\d{2}-\d{4}\b/g, replacement: '[REDACTED_SSN]', label: 'ssn' },
    { re: /\b(?:\d[ -]*?){13,19}\b/g, replacement: '[REDACTED_PAN]', label: 'payment_card' },
];
const BLOCKED_METADATA_HOSTS = new Set([
    '169.254.169.254',
    'metadata.google.internal',
    'metadata.goog',
    'localhost',
    'localhost.localdomain',
    'ip6-localhost',
]);
function readProcessEnv(name) {
    try {
        const proc = globalThis.process;
        if (proc && typeof proc.env === 'object' && proc.env !== null) {
            const val = proc.env[name];
            return typeof val === 'string' ? val.trim() : '';
        }
    }
    catch {
        // Ignore restricted process.env access
    }
    return '';
}
function isEdgeWorkerRuntime() {
    try {
        const nav = globalThis.navigator;
        if (nav?.userAgent === 'Cloudflare-Workers')
            return true;
    }
    catch {
        // Ignore restricted navigator access
    }
    return typeof globalThis.WebSocketPair !== 'undefined';
}
function detectSdkRuntime(explicit) {
    if (explicit && explicit.trim())
        return explicit.trim();
    return isEdgeWorkerRuntime() ? 'guard-cloudflare-worker' : 'guard-node';
}
async function gzipCompress(text) {
    if (typeof CompressionStream !== 'function')
        return null;
    const bytes = new TextEncoder().encode(text);
    const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream('gzip'));
    return await new Response(stream).arrayBuffer();
}
function nowMicros() {
    if (typeof performance !== 'undefined' && typeof performance.now === 'function') {
        return Math.round(performance.now() * 1000);
    }
    return Date.now() * 1000;
}
/** Strips invisible Unicode tag characters (U+E0000..U+E007F) and zero-width chars used in prompt smuggling. */
export function normalizeUnicodePrompt(input) {
    let out = '';
    for (const ch of input) {
        const cp = ch.codePointAt(0) ?? 0;
        if (cp >= 0xe0000 && cp <= 0xe007f)
            continue;
        if (cp === 0x200b || cp === 0x200c || cp === 0x200d || cp === 0xfeff)
            continue;
        out += ch;
    }
    return out;
}
function passesLuhn(raw) {
    const digits = raw.replace(/[^0-9]/g, '');
    if (digits.length < 13 || digits.length > 19)
        return false;
    let sum = 0;
    let doubleNext = false;
    for (let i = digits.length - 1; i >= 0; i--) {
        let d = digits.charCodeAt(i) - 48;
        if (doubleNext) {
            d *= 2;
            if (d > 9)
                d -= 9;
        }
        sum += d;
        doubleNext = !doubleNext;
    }
    return sum % 10 === 0;
}
/** Non-reversible secret and PII redaction (reversible tokenization is intentionally unsupported). */
export function redactPii(text) {
    let current = text;
    const matchedLabels = [];
    for (const rule of SECRET_AND_PII_PATTERNS) {
        let matched = false;
        const next = current.replace(rule.re, (m) => {
            if (rule.label === 'payment_card' && !passesLuhn(m)) {
                return m;
            }
            matched = true;
            return rule.replacement;
        });
        if (matched) {
            matchedLabels.push(rule.label);
            current = next;
        }
    }
    return { redacted: current, matchedLabels };
}
function isPrivateIPv4(host) {
    const parts = host.split('.');
    if (parts.length !== 4)
        return false;
    const nums = parts.map((p) => Number(p));
    if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255))
        return false;
    const [a, b, c] = nums;
    if (a === 10 || a === 127 || a === 0)
        return true;
    if (a === 169 && b === 254)
        return true;
    if (a === 172 && b >= 16 && b <= 31)
        return true;
    if (a === 192 && b === 168)
        return true;
    if (a === 192 && b === 0 && c === 0)
        return true;
    if (a === 198 && (b === 18 || b === 19))
        return true;
    if (a === 100 && b >= 64 && b <= 127)
        return true;
    if (a >= 224)
        return true;
    return false;
}
function isPrivateIPv6(host) {
    const clean = host.replace(/^\[|\]$/g, '').toLowerCase();
    if (clean === '::1' || clean === '::' || clean === '0:0:0:0:0:0:0:1' || clean === '0:0:0:0:0:0:0:0')
        return true;
    if (/^(?:fc|fd)[0-9a-f]{2}:/.test(clean) || /^fe[89ab][0-9a-f]:/.test(clean))
        return true;
    if (clean.startsWith('64:ff9b:') || clean.startsWith('100::') || clean.startsWith('2001:db8:'))
        return true;
    if (clean.startsWith('::ffff:')) {
        const rest = clean.slice('::ffff:'.length);
        if (isPrivateIPv4(rest))
            return true;
        // WHATWG URL parser normalizes [::ffff:169.254.169.254] to [::ffff:a9fe:a9fe].
        const hexPair = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(rest);
        if (hexPair) {
            const hi = Number.parseInt(hexPair[1], 16);
            const lo = Number.parseInt(hexPair[2], 16);
            const dotted = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
            return isPrivateIPv4(dotted);
        }
        return true;
    }
    return false;
}
function isInspectableBodyContentType(contentType) {
    const ct = contentType.toLowerCase();
    return (ct.includes('application/json') ||
        ct.includes('application/x-www-form-urlencoded') ||
        ct.includes('text/plain'));
}
function extractWorkerBindings(args) {
    const first = args[0];
    const second = args[1];
    const env = first && typeof first === 'object' ? first : undefined;
    const ctx = second && typeof second === 'object' && typeof second.waitUntil === 'function'
        ? second
        : undefined;
    return { env, ctx };
}
export class DoorgooseGuard {
    service;
    key;
    endpoint;
    hasExplicitEndpoint;
    hasExplicitBundleEndpoint;
    bundleUrl;
    configuredPublicKey;
    workspaceId;
    noKeyWarned = false;
    bundleEtag = '';
    currentBundleRevision = null;
    currentBundlePublishedAtMs = null;
    lastBundleAnswerAtMs = 0;
    lastBundleAttemptAtMs = 0;
    bundleFetchInFlight = null;
    bundleTimer = null;
    bundleAbortController = null;
    bundleIntervalMs;
    bundleTimeoutMs;
    mode;
    maxQueueSize;
    useGzip;
    timeoutMs;
    inspectBody;
    maxInspectBytes;
    sdkRuntime;
    heartbeatIntervalMs;
    circuitBreakerCooldownMs;
    edgeRuntime;
    fetchImpl;
    onError;
    queue = [];
    virtualPatches = [];
    routeCounts = {};
    totalRequests = 0;
    lastHeartbeatAtMs = 0;
    startupHeartbeatPending = false;
    consecutiveFailures = 0;
    circuitOpenUntilMs = 0;
    timer = null;
    heartbeatTimer = null;
    closed = false;
    constructor(config) {
        this.service = (config.service || 'unknown-service').trim();
        const envEndpoint = readProcessEnv('DOORGOOSE_GUARD_ENDPOINT');
        const envBundleEndpoint = readProcessEnv('DOORGOOSE_GUARD_BUNDLE_ENDPOINT');
        this.key = (config.key ?? readProcessEnv('DOORGOOSE_GUARD_KEY')).trim();
        this.hasExplicitEndpoint = Boolean(config.endpoint && config.endpoint.trim());
        this.hasExplicitBundleEndpoint = Boolean(config.bundleEndpoint && config.bundleEndpoint.trim());
        this.endpoint = (config.endpoint || envEndpoint || DEFAULT_ENDPOINT).replace(/\/+$/, '');
        this.bundleUrl = resolveBundleUrl(config.bundleEndpoint || envBundleEndpoint || config.endpoint || envEndpoint);
        this.configuredPublicKey = (config.publicKey ?? readProcessEnv('DOORGOOSE_GUARD_PUBLIC_KEY')).trim();
        this.workspaceId = (config.workspaceId ?? '').trim();
        this.bundleIntervalMs =
            config.bundleIntervalMs !== undefined ? Math.max(0, config.bundleIntervalMs) : DEFAULT_BUNDLE_INTERVAL_MS;
        this.bundleTimeoutMs = Math.max(50, config.bundleTimeoutMs ?? DEFAULT_BUNDLE_TIMEOUT_MS);
        this.mode = config.mode ?? 'block';
        this.maxQueueSize = Math.max(10, config.maxQueueSize ?? 500);
        this.useGzip = config.gzip ?? true;
        this.timeoutMs = Math.max(250, config.timeoutMs ?? 3000);
        this.inspectBody = config.inspectBody ?? true;
        this.maxInspectBytes = Math.max(512, config.maxInspectBytes ?? 16384);
        this.edgeRuntime = isEdgeWorkerRuntime();
        this.sdkRuntime = detectSdkRuntime(config.sdkRuntime);
        this.fetchImpl = config.fetchImpl ?? globalThis.fetch;
        this.onError = config.onError;
        this.circuitBreakerCooldownMs = Math.max(10, config.circuitBreakerCooldownMs ?? DEFAULT_CIRCUIT_COOLDOWN_MS);
        const interval = config.flushIntervalMs ?? 15000;
        const hbInterval = config.heartbeatIntervalMs ?? (interval > 0 ? 60000 : 0);
        this.heartbeatIntervalMs = hbInterval;
        if (this.edgeRuntime) {
            // Cloudflare Workers / edge isolates forbid network I/O & timers in global scope.
            // Defer startup liveness + flushes to the first request via ctx.waitUntil().
            if (hbInterval > 0) {
                this.startupHeartbeatPending = true;
            }
            return;
        }
        if (this.isBundleFeedEnabled()) {
            try {
                void this.refreshBundle().catch(() => false);
            }
            catch {
                // fail-open
            }
            this.scheduleBundlePoll();
        }
        if (interval > 0 && typeof setInterval === 'function') {
            this.timer = setInterval(() => {
                void this.flush();
            }, interval);
            const unrefable = this.timer;
            if (typeof unrefable?.unref === 'function') {
                unrefable.unref();
            }
        }
        if (this.key && hbInterval > 0) {
            // Send an immediate startup liveness ping so Connected services updates right away.
            try {
                void this.sendHeartbeat('startup').catch(() => {
                    this.startupHeartbeatPending = true;
                });
            }
            catch {
                this.startupHeartbeatPending = true;
            }
            if (typeof setInterval === 'function') {
                this.heartbeatTimer = setInterval(() => {
                    void this.sendHeartbeat('heartbeat');
                }, hbInterval);
                const unrefable = this.heartbeatTimer;
                if (typeof unrefable?.unref === 'function') {
                    unrefable.unref();
                }
            }
        }
        else if (hbInterval > 0) {
            this.startupHeartbeatPending = true;
        }
    }
    enqueue(ev) {
        if (this.closed)
            return;
        if (this.queue.length >= this.maxQueueSize) {
            this.queue.shift();
        }
        this.queue.push(ev);
    }
    recordRoute(route) {
        this.totalRequests += 1;
        if (Object.prototype.hasOwnProperty.call(this.routeCounts, route)) {
            this.routeCounts[route] += 1;
        }
        else if (Object.keys(this.routeCounts).length < MAX_TRACKED_ROUTES) {
            this.routeCounts[route] = 1;
        }
        else {
            this.routeCounts._other = (this.routeCounts._other ?? 0) + 1;
        }
    }
    hydrateFromEnv(env) {
        if (!env)
            return;
        if (!this.key && typeof env.DOORGOOSE_GUARD_KEY === 'string' && env.DOORGOOSE_GUARD_KEY.trim()) {
            this.key = env.DOORGOOSE_GUARD_KEY.trim();
        }
        if (!this.hasExplicitEndpoint &&
            typeof env.DOORGOOSE_GUARD_ENDPOINT === 'string' &&
            env.DOORGOOSE_GUARD_ENDPOINT.trim()) {
            const clean = env.DOORGOOSE_GUARD_ENDPOINT.trim().replace(/\/+$/, '');
            this.endpoint = clean;
            if (!this.hasExplicitBundleEndpoint && !this.bundleUrl) {
                this.bundleUrl = resolveBundleUrl(clean);
            }
        }
        if (!this.hasExplicitBundleEndpoint &&
            typeof env.DOORGOOSE_GUARD_BUNDLE_ENDPOINT === 'string' &&
            env.DOORGOOSE_GUARD_BUNDLE_ENDPOINT.trim()) {
            this.bundleUrl = resolveBundleUrl(env.DOORGOOSE_GUARD_BUNDLE_ENDPOINT);
        }
        if (!this.configuredPublicKey &&
            typeof env.DOORGOOSE_GUARD_PUBLIC_KEY === 'string' &&
            env.DOORGOOSE_GUARD_PUBLIC_KEY.trim()) {
            this.configuredPublicKey = env.DOORGOOSE_GUARD_PUBLIC_KEY.trim();
        }
    }
    evaluateSql(input, routeOrSink = 'sql.query') {
        const start = nowMicros();
        try {
            const matched = SQLI_PATTERN.test(input);
            const latency = Math.max(1, nowMicros() - start);
            if (!matched) {
                return {
                    allowed: true,
                    action: 'allow',
                    category: 'sqli',
                    ruleId: 'dg_guard_sqli_v1',
                    reason: 'clean',
                    evalLatencyUs: latency,
                };
            }
            const blocking = this.mode === 'block';
            const { redacted } = redactPii(input.slice(0, 160));
            this.enqueue({
                service: this.service,
                sdk_runtime: this.sdkRuntime,
                mode: 'rasp',
                blocked: blocking,
                symbol_or_route: routeOrSink,
                category: 'sqli',
                symbol_executions: 1,
                sink_taint_hits: 1,
                guard_connected: true,
                eval_latency_us: latency,
                redacted_snippet: redacted,
            });
            return {
                allowed: !blocking,
                action: blocking ? 'block' : 'monitor',
                category: 'sqli',
                ruleId: 'dg_guard_sqli_v1',
                reason: 'SQL injection payload blocked at local sink',
                evalLatencyUs: latency,
            };
        }
        catch (err) {
            this.onError?.(err);
            return {
                allowed: true,
                action: 'allow',
                category: 'sqli',
                ruleId: 'dg_guard_fail_open',
                reason: 'fail-open',
                evalLatencyUs: Math.max(1, nowMicros() - start),
            };
        }
    }
    evaluateXss(input, routeOrSink = 'http.input') {
        const start = nowMicros();
        try {
            const matched = XSS_PATTERN.test(input);
            const latency = Math.max(1, nowMicros() - start);
            if (!matched) {
                return {
                    allowed: true,
                    action: 'allow',
                    category: 'xss',
                    ruleId: 'dg_guard_xss_v1',
                    reason: 'clean',
                    evalLatencyUs: latency,
                };
            }
            const blocking = this.mode === 'block';
            const { redacted } = redactPii(input.slice(0, 160));
            this.enqueue({
                service: this.service,
                sdk_runtime: this.sdkRuntime,
                mode: 'rasp',
                blocked: blocking,
                symbol_or_route: routeOrSink,
                category: 'xss',
                symbol_executions: 1,
                sink_taint_hits: 1,
                guard_connected: true,
                eval_latency_us: latency,
                redacted_snippet: redacted,
            });
            return {
                allowed: !blocking,
                action: blocking ? 'block' : 'monitor',
                category: 'xss',
                ruleId: 'dg_guard_xss_v1',
                reason: 'Cross-site scripting payload blocked at HTTP boundary',
                evalLatencyUs: latency,
            };
        }
        catch (err) {
            this.onError?.(err);
            return {
                allowed: true,
                action: 'allow',
                category: 'xss',
                ruleId: 'dg_guard_fail_open',
                reason: 'fail-open',
                evalLatencyUs: Math.max(1, nowMicros() - start),
            };
        }
    }
    evaluateSsrf(targetUrl, routeOrSink = 'http.fetch') {
        const start = nowMicros();
        try {
            let parsed;
            try {
                parsed = new URL(targetUrl);
            }
            catch {
                return {
                    allowed: true,
                    action: 'allow',
                    category: 'ssrf',
                    ruleId: 'dg_guard_ssrf_v1',
                    reason: 'not-a-url',
                    evalLatencyUs: Math.max(1, nowMicros() - start),
                };
            }
            const host = parsed.hostname.toLowerCase().replace(/\.+$/, '');
            const blockedScheme = parsed.protocol !== 'http:' && parsed.protocol !== 'https:';
            const blockedHost = BLOCKED_METADATA_HOSTS.has(host) ||
                host.endsWith('.internal') ||
                host.endsWith('.localhost') ||
                host.endsWith('.local') ||
                isPrivateIPv4(host) ||
                isPrivateIPv6(host);
            const latency = Math.max(1, nowMicros() - start);
            if (!blockedScheme && !blockedHost) {
                return {
                    allowed: true,
                    action: 'allow',
                    category: 'ssrf',
                    ruleId: 'dg_guard_ssrf_v1',
                    reason: 'public-egress-allowed',
                    evalLatencyUs: latency,
                };
            }
            const blocking = this.mode === 'block';
            this.enqueue({
                service: this.service,
                sdk_runtime: this.sdkRuntime,
                mode: 'rasp',
                blocked: blocking,
                symbol_or_route: routeOrSink,
                category: 'ssrf',
                symbol_executions: 1,
                sink_taint_hits: 1,
                guard_connected: true,
                eval_latency_us: latency,
                redacted_snippet: `blocked outbound target ${parsed.protocol}//${host}`,
            });
            return {
                allowed: !blocking,
                action: blocking ? 'block' : 'monitor',
                category: 'ssrf',
                ruleId: 'dg_guard_ssrf_v1',
                reason: `Blocked private or metadata SSRF target (${host})`,
                evalLatencyUs: latency,
            };
        }
        catch (err) {
            this.onError?.(err);
            return {
                allowed: true,
                action: 'allow',
                category: 'ssrf',
                ruleId: 'dg_guard_fail_open',
                reason: 'fail-open',
                evalLatencyUs: Math.max(1, nowMicros() - start),
            };
        }
    }
    evaluatePathTraversal(inputPath, routeOrSink = 'fs.read') {
        const start = nowMicros();
        try {
            const matched = PATH_TRAVERSAL_PATTERN.test(inputPath);
            const latency = Math.max(1, nowMicros() - start);
            if (!matched) {
                return {
                    allowed: true,
                    action: 'allow',
                    category: 'path_traversal',
                    ruleId: 'dg_guard_path_v1',
                    reason: 'clean',
                    evalLatencyUs: latency,
                };
            }
            const blocking = this.mode === 'block';
            this.enqueue({
                service: this.service,
                sdk_runtime: this.sdkRuntime,
                mode: 'rasp',
                blocked: blocking,
                symbol_or_route: routeOrSink,
                category: 'path_traversal',
                symbol_executions: 1,
                sink_taint_hits: 1,
                guard_connected: true,
                eval_latency_us: latency,
                redacted_snippet: inputPath.slice(0, 120),
            });
            return {
                allowed: !blocking,
                action: blocking ? 'block' : 'monitor',
                category: 'path_traversal',
                ruleId: 'dg_guard_path_v1',
                reason: 'Path traversal sequence blocked at local sink',
                evalLatencyUs: latency,
            };
        }
        catch (err) {
            this.onError?.(err);
            return {
                allowed: true,
                action: 'allow',
                category: 'path_traversal',
                ruleId: 'dg_guard_fail_open',
                reason: 'fail-open',
                evalLatencyUs: Math.max(1, nowMicros() - start),
            };
        }
    }
    evaluateAiPrompt(prompt, routeOrSink = 'llm.prompt') {
        const start = nowMicros();
        try {
            const normalized = normalizeUnicodePrompt(prompt);
            const lower = normalized.toLowerCase();
            const injectionHit = PROMPT_INJECTION_PATTERNS.find((p) => lower.includes(p));
            const { redacted, matchedLabels } = redactPii(normalized);
            const latency = Math.max(1, nowMicros() - start);
            if (injectionHit) {
                const blocking = this.mode === 'block';
                this.enqueue({
                    service: this.service,
                    sdk_runtime: this.sdkRuntime,
                    mode: 'rasp',
                    blocked: blocking,
                    symbol_or_route: routeOrSink,
                    category: 'ai_injection',
                    symbol_executions: 1,
                    sink_taint_hits: 1,
                    guard_connected: true,
                    eval_latency_us: latency,
                    redacted_snippet: redacted.slice(0, 160),
                });
                return {
                    allowed: !blocking,
                    action: blocking ? 'block' : 'monitor',
                    category: 'ai_injection',
                    ruleId: 'dg_guard_ai_injection_v1',
                    reason: `Prompt injection pattern matched (${injectionHit})`,
                    redactedText: redacted,
                    evalLatencyUs: latency,
                };
            }
            if (matchedLabels.length > 0) {
                this.enqueue({
                    service: this.service,
                    sdk_runtime: this.sdkRuntime,
                    mode: 'rasp',
                    blocked: false,
                    symbol_or_route: routeOrSink,
                    category: 'ai_pii',
                    symbol_executions: 1,
                    sink_taint_hits: 1,
                    guard_connected: true,
                    eval_latency_us: latency,
                    redacted_snippet: `redacted ${matchedLabels.join(', ')}`,
                });
                return {
                    allowed: true,
                    action: 'redact',
                    category: 'ai_pii',
                    ruleId: 'dg_guard_dlp_v1',
                    reason: `Non-reversibly redacted ${matchedLabels.join(', ')}`,
                    redactedText: redacted,
                    evalLatencyUs: latency,
                };
            }
            return {
                allowed: true,
                action: 'allow',
                category: 'ai_injection',
                ruleId: 'dg_guard_ai_clean',
                reason: 'clean',
                redactedText: normalized,
                evalLatencyUs: latency,
            };
        }
        catch (err) {
            this.onError?.(err);
            return {
                allowed: true,
                action: 'allow',
                category: 'ai_injection',
                ruleId: 'dg_guard_fail_open',
                reason: 'fail-open',
                redactedText: prompt,
                evalLatencyUs: Math.max(1, nowMicros() - start),
            };
        }
    }
    /** Wraps an outbound fetch function with SSRF protection (fail-open on internal errors). */
    wrapOutboundFetch(fetchFn = this.fetchImpl) {
        return (async (input, init) => {
            const targetUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
            const decision = this.evaluateSsrf(targetUrl, 'http.fetch');
            if (!decision.allowed) {
                throw new Error(`Doorgoose Guard blocked SSRF target: ${decision.reason}`);
            }
            return fetchFn(input, init);
        });
    }
    /** Lenient percent-decoder that never throws on stray `%` characters and handles double-encoding. */
    static safePercentDecode(raw) {
        let cur = raw.replace(/\+/g, ' ');
        for (let pass = 0; pass < 2; pass++) {
            const next = cur.replace(/(?:%[0-9a-fA-F]{2})+/g, (seq) => {
                try {
                    return decodeURIComponent(seq);
                }
                catch {
                    return seq.replace(/%[0-9a-fA-F]{2}/g, (m) => {
                        const code = Number.parseInt(m.slice(1), 16);
                        return Number.isNaN(code) ? m : String.fromCharCode(code);
                    });
                }
            });
            if (next === cur)
                break;
            cur = next;
        }
        return cur;
    }
    isBundleFeedEnabled() {
        return Boolean(!this.closed && this.key && this.bundleUrl && this.fetchImpl);
    }
    scheduleBundlePoll() {
        if (this.closed || this.edgeRuntime || this.bundleIntervalMs <= 0 || !this.isBundleFeedEnabled()) {
            return;
        }
        if (typeof setTimeout !== 'function')
            return;
        if (this.bundleTimer) {
            clearTimeout(this.bundleTimer);
            this.bundleTimer = null;
        }
        const jitter = this.bundleIntervalMs >= 10_000 ? Math.floor(Math.random() * BUNDLE_JITTER_MAX_MS) : 0;
        this.bundleTimer = setTimeout(() => {
            this.bundleTimer = null;
            if (this.closed)
                return;
            void this.refreshBundle().finally(() => {
                this.scheduleBundlePoll();
            });
        }, this.bundleIntervalMs + jitter);
        const unrefable = this.bundleTimer;
        if (typeof unrefable?.unref === 'function') {
            unrefable.unref();
        }
    }
    isOlderBundle(bundle) {
        const incomingRev = typeof bundle.revision === 'number' && Number.isFinite(bundle.revision) ? bundle.revision : null;
        const incomingPubRaw = typeof bundle.publishedAt === 'string' ? Date.parse(bundle.publishedAt) : Number.NaN;
        const incomingPubMs = Number.isFinite(incomingPubRaw) ? incomingPubRaw : null;
        if (this.currentBundleRevision !== null) {
            if (incomingRev === null || incomingRev < this.currentBundleRevision) {
                return true;
            }
            if (incomingRev > this.currentBundleRevision) {
                return false;
            }
            return (this.currentBundlePublishedAtMs !== null &&
                incomingPubMs !== null &&
                incomingPubMs < this.currentBundlePublishedAtMs);
        }
        return (this.currentBundlePublishedAtMs !== null &&
            incomingPubMs !== null &&
            incomingPubMs < this.currentBundlePublishedAtMs);
    }
    activateVerifiedBundle(bundle) {
        this.virtualPatches = extractVirtualPatches(bundle);
        if (typeof bundle.revision === 'number' && Number.isFinite(bundle.revision)) {
            this.currentBundleRevision = bundle.revision;
        }
        if (typeof bundle.publishedAt === 'string') {
            const parsed = Date.parse(bundle.publishedAt);
            if (Number.isFinite(parsed)) {
                this.currentBundlePublishedAtMs = parsed;
            }
        }
    }
    /** Fetches the latest signed PolicyBundle from the rules feed (fail-open). */
    async refreshBundle() {
        if (!this.isBundleFeedEnabled())
            return false;
        if (!this.configuredPublicKey) {
            this.warnMissingPublicKeyOnce();
            return false;
        }
        if (this.bundleFetchInFlight)
            return this.bundleFetchInFlight;
        const task = this.fetchAndApplyBundle().finally(() => {
            if (this.bundleFetchInFlight === task) {
                this.bundleFetchInFlight = null;
            }
        });
        this.bundleFetchInFlight = task;
        return task;
    }
    /** Writes one plain warning for a guard with a key but no public key. Rule sets are then never fetched. */
    warnMissingPublicKeyOnce() {
        if (this.noKeyWarned)
            return;
        this.noKeyWarned = true;
        try {
            console.warn('doorgoose guard: no valid public_key configured (publicKey or DOORGOOSE_GUARD_PUBLIC_KEY); server rule sets are not applied');
        }
        catch {
            // fail-open
        }
    }
    /** A rule set for another workspace is refused only when a workspace is configured. */
    isForThisWorkspace(bundle) {
        if (!this.workspaceId)
            return true;
        return typeof bundle.workspaceId === 'string' && bundle.workspaceId.trim() === this.workspaceId;
    }
    async fetchAndApplyBundle() {
        this.lastBundleAttemptAtMs = Date.now();
        const controller = new AbortController();
        this.bundleAbortController = controller;
        const timeout = setTimeout(() => controller.abort(), this.bundleTimeoutMs);
        const unrefTimeout = timeout;
        if (typeof unrefTimeout?.unref === 'function') {
            unrefTimeout.unref();
        }
        try {
            const headers = {
                'X-Doorgoose-Guard-Key': this.key,
                Accept: 'application/json',
            };
            if (this.bundleEtag) {
                headers['If-None-Match'] = this.bundleEtag;
            }
            const res = await this.fetchImpl(this.bundleUrl, {
                method: 'GET',
                headers,
                redirect: 'manual',
                signal: controller.signal,
            });
            if (res.status === 304) {
                this.lastBundleAnswerAtMs = Date.now();
                const etag = res.headers?.get?.('etag')?.trim();
                if (etag)
                    this.bundleEtag = etag;
                return true;
            }
            if (!res.ok) {
                this.onError?.(new Error(`Doorgoose Guard bundle HTTP ${res.status}`));
                return false;
            }
            const declaredLength = Number(res.headers?.get?.('content-length') ?? Number.NaN);
            if (Number.isFinite(declaredLength) && declaredLength > MAX_BUNDLE_RESPONSE_BYTES) {
                return false;
            }
            const data = (await readBundleAnswer(res));
            if (!data || typeof data.payload !== 'string' || typeof data.signature !== 'string') {
                return false;
            }
            const payloadBytes = decodeBase64Bytes(data.payload);
            if (!payloadBytes || payloadBytes.byteLength === 0) {
                return false;
            }
            const valid = await verifyPolicyBundleSignature(payloadBytes, data.signature, this.configuredPublicKey);
            if (!valid) {
                return false;
            }
            const bundle = parsePolicyBundle(payloadBytes);
            if (!bundle || !this.isForThisWorkspace(bundle) || this.isOlderBundle(bundle)) {
                return false;
            }
            this.activateVerifiedBundle(bundle);
            const etag = res.headers?.get?.('etag')?.trim();
            if (etag)
                this.bundleEtag = etag;
            this.lastBundleAnswerAtMs = Date.now();
            return true;
        }
        catch (err) {
            this.onError?.(err);
            return false;
        }
        finally {
            clearTimeout(timeout);
            if (this.bundleAbortController === controller) {
                this.bundleAbortController = null;
            }
        }
    }
    /** Verifies an Ed25519-signed PolicyBundle and activates its virtual patch rules. */
    async applyPolicyBundle(payload, signatureB64, publicKeyB64) {
        const valid = await verifyPolicyBundleSignature(payload, signatureB64, publicKeyB64);
        if (!valid)
            return false;
        const bundle = parsePolicyBundle(payload);
        if (!bundle)
            return false;
        if (!this.isForThisWorkspace(bundle) || this.isOlderBundle(bundle))
            return false;
        this.activateVerifiedBundle(bundle);
        return true;
    }
    evaluateVirtualPatch(route, ctx, opts) {
        if (this.virtualPatches.length === 0)
            return null;
        const start = nowMicros();
        const spaceIdx = route.indexOf(' ');
        const routeMethod = ctx?.method ?? (spaceIdx >= 0 ? route.slice(0, spaceIdx) : '');
        const routePath = ctx?.path ?? (spaceIdx >= 0 ? route.slice(spaceIdx + 1) : route);
        for (const rule of this.virtualPatches) {
            if (!rule || typeof rule !== 'object' || typeof rule.routeGlob !== 'string') {
                continue;
            }
            const ruleService = typeof rule.service === 'string' ? rule.service : '';
            if (ruleService && ruleService !== '*' && ruleService !== this.service) {
                continue;
            }
            const ruleMethod = typeof rule.method === 'string' ? rule.method.trim() : '';
            if (ruleMethod && ruleMethod !== '*' && (!routeMethod || ruleMethod.toUpperCase() !== routeMethod.toUpperCase())) {
                continue;
            }
            const rulePattern = typeof rule.pattern === 'string' ? rule.pattern.trim() : '';
            const target = rule.target ?? 'path';
            if (opts?.onlyBodyRules && (!rulePattern || target !== 'body')) {
                continue;
            }
            if (!matchRouteGlob(rule.routeGlob, routePath)) {
                continue;
            }
            if (rulePattern) {
                if (!isSafeWildcardValue(rulePattern, MAX_RULE_PATTERN_LENGTH)) {
                    continue;
                }
                let surface = '';
                if (target === 'path') {
                    surface = `${routePath}\n${DoorgooseGuard.safePercentDecode(routePath)}`;
                }
                else if (target === 'query') {
                    const q = ctx?.query ?? '';
                    surface = q ? `${q}\n${DoorgooseGuard.safePercentDecode(q)}` : '';
                }
                else if (target === 'header') {
                    surface = ctx?.headers ?? '';
                }
                else if (target === 'body') {
                    const b = ctx?.body ?? '';
                    surface = b ? `${b}\n${DoorgooseGuard.safePercentDecode(b)}` : '';
                }
                if (!surface || !matchSafeWildcard(rulePattern, surface, false)) {
                    continue;
                }
            }
            const latency = Math.max(1, nowMicros() - start);
            const ruleMode = typeof rule.mode === 'string' ? rule.mode.trim().toLowerCase() : '';
            const blocking = ruleMode === 'block';
            this.enqueue({
                finding_id: rule.linkedFindingId,
                service: this.service,
                sdk_runtime: this.sdkRuntime,
                mode: 'rasp',
                blocked: blocking,
                symbol_or_route: route,
                category: 'vpatch',
                symbol_executions: 1,
                sink_taint_hits: 1,
                guard_connected: true,
                eval_latency_us: latency,
                redacted_snippet: `vpatch ${rule.patchId}${rule.cve ? ` (${rule.cve})` : ''}`,
            });
            if (blocking) {
                return {
                    allowed: false,
                    action: 'block',
                    category: 'vpatch',
                    ruleId: rule.patchId || 'dg_guard_vpatch',
                    reason: `Virtual patch ${rule.patchId} matched route ${route}`,
                    responseStatus: rule.responseStatus || 403,
                    evalLatencyUs: latency,
                };
            }
        }
        return null;
    }
    inspectSurface(inspected, route, ctx, opts) {
        const vpatch = this.evaluateVirtualPatch(route, ctx, opts);
        if (vpatch && !vpatch.allowed)
            return vpatch;
        const sqli = this.evaluateSql(inspected, route);
        if (!sqli.allowed)
            return sqli;
        const xss = this.evaluateXss(inspected, route);
        if (!xss.allowed)
            return xss;
        const trav = this.evaluatePathTraversal(inspected, route);
        if (!trav.allowed)
            return trav;
        return null;
    }
    /** Node / Express / Connect middleware with strict fail-open guarantees. */
    middleware() {
        return (req, res, next) => {
            try {
                const rawTarget = req.originalUrl ?? req.url ?? '/';
                const qIdx = rawTarget.indexOf('?');
                const pathOnly = (qIdx >= 0 ? rawTarget.slice(0, qIdx) : rawTarget) || '/';
                const queryOnly = qIdx >= 0 ? rawTarget.slice(qIdx + 1) : '';
                const method = (req.method ?? 'GET').toUpperCase();
                const route = `${method} ${pathOnly}`;
                this.recordRoute(route);
                const headersText = req.headers
                    ? Object.entries(req.headers)
                        .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : (v ?? '')}`)
                        .join('\n')
                    : '';
                const bodyText = typeof req.body === 'string'
                    ? req.body.slice(0, this.maxInspectBytes)
                    : req.body !== undefined && req.body !== null
                        ? (() => {
                            try {
                                return JSON.stringify(req.body).slice(0, this.maxInspectBytes);
                            }
                            catch {
                                return '';
                            }
                        })()
                        : '';
                const inspected = `${rawTarget} ${DoorgooseGuard.safePercentDecode(rawTarget)}`;
                const blocked = this.inspectSurface(inspected, route, {
                    method,
                    path: pathOnly,
                    query: queryOnly,
                    headers: headersText,
                    body: bodyText,
                });
                if (blocked) {
                    res.statusCode = blocked.responseStatus ?? 403;
                    res.setHeader?.('Content-Type', 'application/json');
                    res.end(JSON.stringify({
                        error: 'blocked_by_doorgoose_guard',
                        ruleId: blocked.ruleId,
                        category: blocked.category,
                    }));
                    return;
                }
            }
            catch (err) {
                this.onError?.(err);
            }
            next();
        };
    }
    /**
     * Web Fetch API wrapper for Cloudflare Workers (request, env, ctx), TanStack Start,
     * Node, Deno, and Bun handlers with strict fail-open guarantees.
     */
    wrapFetch(handler) {
        return async (request, ...args) => {
            const { env, ctx } = extractWorkerBindings(args);
            const scheduleFlush = () => {
                if (this.queue.length === 0 || !this.key)
                    return;
                if (ctx?.waitUntil) {
                    ctx.waitUntil(this.flush().catch(() => ({ sent: 0, accepted: 0, ok: false })));
                }
                else if (this.edgeRuntime) {
                    void this.flush().catch(() => ({ sent: 0, accepted: 0, ok: false }));
                }
            };
            try {
                this.hydrateFromEnv(env);
                if (this.edgeRuntime && this.isBundleFeedEnabled() && !this.bundleFetchInFlight && this.bundleIntervalMs > 0) {
                    const nowForBundle = Date.now();
                    const answerStale = this.lastBundleAnswerAtMs === 0 || nowForBundle - this.lastBundleAnswerAtMs >= this.bundleIntervalMs;
                    const attemptCooldownReady = this.lastBundleAttemptAtMs === 0 ||
                        nowForBundle - this.lastBundleAttemptAtMs >= Math.min(this.bundleIntervalMs, 15_000);
                    if (answerStale && attemptCooldownReady) {
                        const refreshPromise = this.refreshBundle().catch(() => false);
                        if (ctx?.waitUntil) {
                            ctx.waitUntil(refreshPromise);
                        }
                    }
                }
                const url = new URL(request.url);
                const route = `${request.method} ${url.pathname}`;
                this.recordRoute(route);
                const rawTarget = url.pathname + url.search;
                const decodedTarget = DoorgooseGuard.safePercentDecode(rawTarget);
                const urlInspected = `${rawTarget} ${decodedTarget}`;
                const headersText = Array.from(request.headers.entries())
                    .map(([k, v]) => `${k}: ${v}`)
                    .join('\n');
                const ruleCtx = {
                    method: request.method,
                    path: url.pathname,
                    query: url.search.startsWith('?') ? url.search.slice(1) : url.search,
                    headers: headersText,
                };
                // Inspect URL & query string FIRST so a body-read exception can never bypass URL protection.
                let blocked = this.inspectSurface(urlInspected, route, ruleCtx);
                if (!blocked &&
                    this.inspectBody &&
                    request.body &&
                    (request.method === 'POST' || request.method === 'PUT' || request.method === 'PATCH')) {
                    const contentType = request.headers.get('content-type') ?? '';
                    const contentLen = Number(request.headers.get('content-length') ?? '0');
                    if (isInspectableBodyContentType(contentType) && (!Number.isFinite(contentLen) || contentLen <= 65536)) {
                        try {
                            const cloned = request.clone();
                            let bodySnippet = '';
                            if (cloned.body && typeof cloned.body.getReader === 'function') {
                                const reader = cloned.body.getReader();
                                const chunks = [];
                                let total = 0;
                                try {
                                    while (total < this.maxInspectBytes) {
                                        const { value, done } = await reader.read();
                                        if (done || !value)
                                            break;
                                        const remaining = this.maxInspectBytes - total;
                                        chunks.push(value.byteLength > remaining ? value.subarray(0, remaining) : value);
                                        total += Math.min(value.byteLength, remaining);
                                    }
                                }
                                finally {
                                    await reader.cancel().catch(() => undefined);
                                }
                                const merged = new Uint8Array(total);
                                let offset = 0;
                                for (const c of chunks) {
                                    merged.set(c, offset);
                                    offset += c.byteLength;
                                }
                                bodySnippet = new TextDecoder().decode(merged);
                            }
                            else {
                                bodySnippet = (await cloned.text()).slice(0, this.maxInspectBytes);
                            }
                            if (bodySnippet) {
                                blocked = this.inspectSurface(`${bodySnippet} ${DoorgooseGuard.safePercentDecode(bodySnippet)}`, route, { ...ruleCtx, body: bodySnippet }, { onlyBodyRules: true });
                            }
                        }
                        catch (bodyErr) {
                            this.onError?.(bodyErr);
                        }
                    }
                }
                if (blocked) {
                    scheduleFlush();
                    return new Response(JSON.stringify({
                        error: 'blocked_by_doorgoose_guard',
                        ruleId: blocked.ruleId,
                        category: blocked.category,
                    }), {
                        status: blocked.responseStatus ?? 403,
                        headers: { 'Content-Type': 'application/json' },
                    });
                }
                const now = Date.now();
                if (this.key &&
                    (this.startupHeartbeatPending ||
                        (this.heartbeatIntervalMs > 0 && now - this.lastHeartbeatAtMs >= this.heartbeatIntervalMs))) {
                    this.startupHeartbeatPending = false;
                    this.lastHeartbeatAtMs = now;
                    this.enqueue(this.buildHeartbeatEvent(route));
                    scheduleFlush();
                }
                else if (this.queue.length > 0 && (ctx?.waitUntil || this.edgeRuntime)) {
                    scheduleFlush();
                }
            }
            catch (err) {
                this.onError?.(err);
            }
            return handler(request, ...args);
        };
    }
    buildHeartbeatEvent(route = 'startup') {
        const routesSnapshot = { ...this.routeCounts };
        const total = this.totalRequests;
        this.routeCounts = {};
        this.totalRequests = 0;
        return {
            service: this.service,
            sdk_runtime: this.sdkRuntime,
            mode: 'rasp',
            symbol_or_route: route,
            category: 'heartbeat',
            routes: Object.keys(routesSnapshot).length > 0 ? routesSnapshot : undefined,
            total_requests: total,
            symbol_executions: 0,
            sink_taint_hits: 0,
            guard_connected: true,
            eval_latency_us: 0,
        };
    }
    /** Queues and immediately flushes a liveness heartbeat confirming SDK connectivity. */
    async sendHeartbeat(route = 'startup') {
        this.lastHeartbeatAtMs = Date.now();
        this.startupHeartbeatPending = false;
        this.enqueue(this.buildHeartbeatEvent(route));
        return this.flush();
    }
    pendingCount() {
        return this.queue.length;
    }
    isCircuitOpen() {
        return Date.now() < this.circuitOpenUntilMs;
    }
    recordTelemetryFailure() {
        this.consecutiveFailures += 1;
        if (this.consecutiveFailures >= CIRCUIT_BREAKER_THRESHOLD) {
            this.circuitOpenUntilMs = Date.now() + this.circuitBreakerCooldownMs;
        }
    }
    recordTelemetrySuccess() {
        this.consecutiveFailures = 0;
        this.circuitOpenUntilMs = 0;
    }
    /** Flushes queued telemetry batches to the Doorgoose ingest endpoint (fail-open). */
    async flush() {
        if (this.queue.length === 0) {
            return { sent: 0, accepted: 0, ok: true };
        }
        if (!this.key || !this.fetchImpl) {
            return { sent: 0, accepted: 0, ok: false };
        }
        if (this.isCircuitOpen()) {
            return { sent: 0, accepted: 0, ok: false };
        }
        const batch = this.queue.splice(0, Math.min(this.queue.length, 100));
        const jsonPayload = JSON.stringify({ events: batch });
        const headers = {
            'Content-Type': 'application/json',
            'X-Doorgoose-Guard-Key': this.key,
        };
        let body = jsonPayload;
        if (this.useGzip) {
            try {
                const compressed = await gzipCompress(jsonPayload);
                if (compressed) {
                    body = compressed;
                    headers['Content-Encoding'] = 'gzip';
                }
            }
            catch {
                // Fall back to plain JSON if compression is unavailable.
            }
        }
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), this.timeoutMs);
        try {
            const fetchFn = this.fetchImpl;
            const res = await fetchFn(this.endpoint, {
                method: 'POST',
                headers,
                body,
                signal: controller.signal,
            });
            if (!res.ok) {
                if (res.status === 429 || res.status >= 500) {
                    this.recordTelemetryFailure();
                }
                this.onError?.(new Error(`Doorgoose Guard ingest HTTP ${res.status}`));
                return { sent: batch.length, accepted: 0, ok: false, status: res.status };
            }
            this.recordTelemetrySuccess();
            const data = (await res.json().catch(() => ({})));
            return {
                sent: batch.length,
                accepted: typeof data.accepted === 'number' ? data.accepted : batch.length,
                ok: true,
                status: res.status,
            };
        }
        catch (err) {
            this.recordTelemetryFailure();
            this.onError?.(err);
            return { sent: batch.length, accepted: 0, ok: false };
        }
        finally {
            clearTimeout(timeout);
        }
    }
    async shutdown() {
        this.closed = true;
        if (this.timer) {
            clearInterval(this.timer);
            this.timer = null;
        }
        if (this.heartbeatTimer) {
            clearInterval(this.heartbeatTimer);
            this.heartbeatTimer = null;
        }
        if (this.bundleTimer) {
            clearTimeout(this.bundleTimer);
            this.bundleTimer = null;
        }
        if (this.bundleAbortController) {
            this.bundleAbortController.abort();
            this.bundleAbortController = null;
        }
        await this.flush();
    }
}
let activeGuard = null;
export function initGuard(config) {
    if (activeGuard) {
        void activeGuard.shutdown();
    }
    activeGuard = new DoorgooseGuard(config);
    return activeGuard;
}
export function getGuard() {
    return activeGuard;
}
export async function flushGuard() {
    if (!activeGuard)
        return { sent: 0, accepted: 0, ok: true };
    return activeGuard.flush();
}
export async function shutdownGuard() {
    if (!activeGuard)
        return;
    const g = activeGuard;
    activeGuard = null;
    await g.shutdown();
}
//# sourceMappingURL=index.js.map