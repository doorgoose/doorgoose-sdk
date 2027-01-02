export type GuardMode = 'block' | 'monitor';
export type GuardCategory = 'sqli' | 'xss' | 'ssrf' | 'path_traversal' | 'vpatch' | 'ai_injection' | 'ai_pii' | 'mcp_tool' | 'heartbeat';
export interface GuardConfig {
    /** Logical service name reported to Doorgoose Mother Goose Guard. */
    service: string;
    /** Write-only HMAC-signed workspace key (dg_guard_*). */
    key?: string;
    /** Ingest URL (defaults to https://app.doorgoose.com/api/v1/guard/ingest). */
    endpoint?: string;
    /** Ed25519 public key (base64) that signs server rule sets. Without it, no rule set is fetched or applied. */
    publicKey?: string;
    /** Optional workspace id. When set, a rule set for another workspace is refused. */
    workspaceId?: string;
    /** Optional bundle feed URL override (defaults to deriving /api/v1/guard/bundle from endpoint). */
    bundleEndpoint?: string;
    /** Bundle feed refresh interval in ms (default 60000). */
    bundleIntervalMs?: number;
    /** Bundle feed HTTP timeout in ms (default 5000). */
    bundleTimeoutMs?: number;
    /** Enforcement mode for local sinks ('block' by default). */
    mode?: GuardMode;
    /** Fail-open invariant: errors inside Guard never break app traffic. */
    failMode?: 'fail_open';
    /** Telemetry batch flush cadence in ms (default 15000, 0 disables background timer). */
    flushIntervalMs?: number;
    /** Automatic liveness heartbeat cadence in ms (default 60000, 0 disables auto-heartbeat). */
    heartbeatIntervalMs?: number;
    /** Maximum queued events before dropping oldest (default 500). */
    maxQueueSize?: number;
    /** Compress outgoing batches with Web CompressionStream('gzip') (default true). */
    gzip?: boolean;
    /** Outgoing HTTP timeout in ms (default 3000). */
    timeoutMs?: number;
    /** Inspect bounded JSON/form/text POST bodies in wrapFetch (default true). */
    inspectBody?: boolean;
    /** Maximum request body bytes inspected in wrapFetch (default 16384). */
    maxInspectBytes?: number;
    /** Override SDK runtime identifier (auto-detected by default). */
    sdkRuntime?: string;
    /** Custom fetch implementation (useful for testing). */
    fetchImpl?: typeof fetch;
    /** Optional non-fatal telemetry error callback. */
    onError?: (err: unknown) => void;
    /** Fail-open circuit breaker cooldown after 3 consecutive telemetry failures in ms (default 60000). */
    circuitBreakerCooldownMs?: number;
}
export type GuardRuleTarget = 'path' | 'query' | 'header' | 'body';
export interface VirtualPatchRule {
    patchId: string;
    name?: string;
    cve?: string;
    linkedFindingId?: string;
    service?: string;
    method?: string;
    mode: GuardMode;
    routeGlob: string;
    target?: GuardRuleTarget;
    pattern?: string;
    responseStatus?: number;
}
export interface AIMCPPolicy {
    mode?: GuardMode;
    checkToolOutputs?: boolean;
    unicodeNormalize?: boolean;
    reversibleTokenization?: boolean;
    pinToolSchemas?: boolean;
    allowedTools?: string[];
    deniedTools?: string[];
}
export interface PolicyBundle {
    bundleVersion?: string;
    revision?: number;
    workspaceId?: string;
    globalMode?: GuardMode;
    failMode?: string;
    virtualPatches?: VirtualPatchRule[];
    aiMcpGuardrails?: AIMCPPolicy;
    keyId?: string;
    ed25519SigB64?: string;
    publishedAt?: string;
}
export interface GuardTelemetryEvent {
    finding_id?: string;
    service: string;
    sdk_runtime?: string;
    mode?: 'rasp' | 'telemetry';
    blocked?: boolean;
    package_purl?: string;
    symbol_or_route: string;
    category: GuardCategory;
    routes?: Record<string, number>;
    total_requests?: number;
    symbol_executions: number;
    sink_taint_hits: number;
    guard_connected: boolean;
    eval_latency_us: number;
    redacted_snippet?: string;
}
export interface GuardDecision {
    allowed: boolean;
    action: 'allow' | 'block' | 'redact' | 'monitor';
    category: GuardCategory;
    ruleId: string;
    reason: string;
    redactedText?: string;
    responseStatus?: number;
    evalLatencyUs: number;
}
export interface FlushResult {
    sent: number;
    accepted: number;
    ok: boolean;
    status?: number;
}
export interface WorkerExecutionContext {
    waitUntil?: (promise: Promise<unknown>) => void;
}
/** Verifies an Ed25519 PolicyBundle signature using standard Web Crypto (Node 20+ & Cloudflare Workers). */
export declare function verifyPolicyBundleSignature(payload: string | Uint8Array, signatureB64: string, publicKeyB64: string): Promise<boolean>;
/** Strips invisible Unicode tag characters (U+E0000..U+E007F) and zero-width chars used in prompt smuggling. */
export declare function normalizeUnicodePrompt(input: string): string;
/** Non-reversible secret and PII redaction (reversible tokenization is intentionally unsupported). */
export declare function redactPii(text: string): {
    redacted: string;
    matchedLabels: string[];
};
export declare class DoorgooseGuard {
    private readonly service;
    private key;
    private endpoint;
    private readonly hasExplicitEndpoint;
    private readonly hasExplicitBundleEndpoint;
    private bundleUrl;
    private configuredPublicKey;
    private readonly workspaceId;
    private noKeyWarned;
    private bundleEtag;
    private currentBundleRevision;
    private currentBundlePublishedAtMs;
    private lastBundleAnswerAtMs;
    private lastBundleAttemptAtMs;
    private bundleFetchInFlight;
    private bundleTimer;
    private bundleAbortController;
    private readonly bundleIntervalMs;
    private readonly bundleTimeoutMs;
    private readonly mode;
    private readonly maxQueueSize;
    private readonly useGzip;
    private readonly timeoutMs;
    private readonly inspectBody;
    private readonly maxInspectBytes;
    private readonly sdkRuntime;
    private readonly heartbeatIntervalMs;
    private readonly circuitBreakerCooldownMs;
    private readonly edgeRuntime;
    private readonly fetchImpl;
    private readonly onError?;
    private readonly queue;
    private virtualPatches;
    private routeCounts;
    private totalRequests;
    private lastHeartbeatAtMs;
    private startupHeartbeatPending;
    private consecutiveFailures;
    private circuitOpenUntilMs;
    private timer;
    private heartbeatTimer;
    private closed;
    constructor(config: GuardConfig);
    private enqueue;
    private recordRoute;
    private hydrateFromEnv;
    evaluateSql(input: string, routeOrSink?: string): GuardDecision;
    evaluateXss(input: string, routeOrSink?: string): GuardDecision;
    evaluateSsrf(targetUrl: string, routeOrSink?: string): GuardDecision;
    evaluatePathTraversal(inputPath: string, routeOrSink?: string): GuardDecision;
    evaluateAiPrompt(prompt: string, routeOrSink?: string): GuardDecision;
    /** Wraps an outbound fetch function with SSRF protection (fail-open on internal errors). */
    wrapOutboundFetch(fetchFn?: typeof fetch): typeof fetch;
    /** Lenient percent-decoder that never throws on stray `%` characters and handles double-encoding. */
    private static safePercentDecode;
    private isBundleFeedEnabled;
    private scheduleBundlePoll;
    private isOlderBundle;
    private activateVerifiedBundle;
    /** Fetches the latest signed PolicyBundle from the rules feed (fail-open). */
    refreshBundle(): Promise<boolean>;
    /** Writes one plain warning for a guard with a key but no public key. Rule sets are then never fetched. */
    private warnMissingPublicKeyOnce;
    /** A rule set for another workspace is refused only when a workspace is configured. */
    private isForThisWorkspace;
    private fetchAndApplyBundle;
    /** Verifies an Ed25519-signed PolicyBundle and activates its virtual patch rules. */
    applyPolicyBundle(payload: string | Uint8Array, signatureB64: string, publicKeyB64: string): Promise<boolean>;
    evaluateVirtualPatch(route: string, ctx?: {
        method?: string;
        path?: string;
        query?: string;
        headers?: string;
        body?: string;
    }, opts?: {
        onlyBodyRules?: boolean;
    }): GuardDecision | null;
    private inspectSurface;
    /** Node / Express / Connect middleware with strict fail-open guarantees. */
    middleware(): (req: {
        method?: string;
        url?: string;
        originalUrl?: string;
        query?: Record<string, unknown>;
        headers?: Record<string, string | string[] | undefined>;
        body?: unknown;
    }, res: {
        statusCode: number;
        setHeader?: (k: string, v: string) => void;
        end: (body?: string) => void;
    }, next: (err?: unknown) => void) => void;
    /**
     * Web Fetch API wrapper for Cloudflare Workers (request, env, ctx), TanStack Start,
     * Node, Deno, and Bun handlers with strict fail-open guarantees.
     */
    wrapFetch<TArgs extends unknown[]>(handler: (request: Request, ...args: TArgs) => Promise<Response> | Response): (request: Request, ...args: TArgs) => Promise<Response>;
    private buildHeartbeatEvent;
    /** Queues and immediately flushes a liveness heartbeat confirming SDK connectivity. */
    sendHeartbeat(route?: string): Promise<FlushResult>;
    pendingCount(): number;
    isCircuitOpen(): boolean;
    private recordTelemetryFailure;
    private recordTelemetrySuccess;
    /** Flushes queued telemetry batches to the Doorgoose ingest endpoint (fail-open). */
    flush(): Promise<FlushResult>;
    shutdown(): Promise<void>;
}
export declare function initGuard(config: GuardConfig): DoorgooseGuard;
export declare function getGuard(): DoorgooseGuard | null;
export declare function flushGuard(): Promise<FlushResult>;
export declare function shutdownGuard(): Promise<void>;
//# sourceMappingURL=index.d.ts.map