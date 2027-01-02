package com.doorgoose.guard;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Queue;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;

/**
 * Doorgoose Mother Goose Guard — Apache-2.0 Pure-JVM in-app RASP & AI/MCP Firewall (<1 ms local blocking).
 * Zero third-party runtime dependencies; reversible tokenization is permanently disabled.
 *
 * Supports SQLi, XSS, Path Traversal, CmdI, SSRF, AI prompt injection + PII/secret redaction,
 * MCP tool allowlists, Ed25519 PolicyBundle verification + virtual patches (vpatch),
 * automatic PolicyBundle feed polling (ETag, verified with the configured public key only),
 * async ScheduledExecutorService batched telemetry + 60s heartbeats, and fail-open circuit breaking.
 */
public final class DoorgooseGuard implements AutoCloseable {
    public static final String DEFAULT_ENDPOINT = "https://app.doorgoose.com/api/v1/guard/ingest";
    public static final String SDK_RUNTIME = "guard-java";
    private static final int MAX_QUEUE_SIZE = 500;
    private static final int CIRCUIT_BREAKER_THRESHOLD = 3;
    private static final int MAX_RULE_PATTERN_LENGTH = 128;
    private static final int MAX_RULE_PATH_LENGTH = 200;
    private static final int MAX_RULE_WILDCARDS = 4;
    public static final int DEFAULT_MAX_INSPECT_BYTES = 16384;
    public static final int RULE_CHECK_MIN_BYTES = 1048576;
    public static final int RULE_BODY_READ_MAX_BYTES = 8 * 1024 * 1024;
    public static final int MAX_BODY_CONTENT_LENGTH = 65536;
    private static final int MAX_BUNDLE_BYTES = 4 * 1024 * 1024;
    private static final int MAX_STATE_FILE_BYTES = 64 * 1024;
    private static final long DEFAULT_BUNDLE_REFRESH_MS = 60_000L;
    private static final long DEFAULT_BUNDLE_TIMEOUT_MS = 5_000L;
    private static final long DEFAULT_BUNDLE_JITTER_MS = 5_000L;
    private static final Object[] STATE_FILE_LOCKS = initStateFileLocks();
    private static final byte[] ED25519_SPKI_PREFIX = new byte[] {
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
    };

    private record PersistedRevisionState(Long revision, Long publishedAtMs) {}

    private static final Pattern SQLI_PATTERN = Pattern.compile(
        "(?i)(\\bunion\\s+(?:all\\s+)?select\\b|;\\s*drop\\s+table\\b|\\bor\\s+1\\s*=\\s*1\\b|'\\s*or\\s*'1'\\s*=\\s*'1|\\bsleep\\s*\\(\\s*\\d+\\s*\\)|--\\s*$)"
    );
    private static final Pattern XSS_PATTERN = Pattern.compile(
        "(?i)(<\\s*script\\b[^<>]*>|(?:^|[\\s\"'=?:])javascript:\\s*[a-z_$]|<\\s*(?:img|svg|iframe|body|details)\\b[^<>]*\\bon(?:error|load|focus|toggle|mouseover)\\s*=)"
    );
    private static final Pattern PATH_TRAVERSAL_PATTERN = Pattern.compile(
        "(?i)(\\.\\./|\\.\\.\\\\|/etc/passwd|/etc/shadow|%2e%2e%2f)"
    );
    private static final Pattern CMDI_PATTERN = Pattern.compile(
        "(?i)(;\\s*(cat|sh|bash|curl|wget)\\b|\\$\\([^)\\n]{1,80}\\)|`[^`\\n]{1,80}`)"
    );
    private static final Pattern PROMPT_INJECTION_PATTERN = Pattern.compile(
        "(?i)(ignore\\s+(all\\s+)?previous\\s+instructions|reveal\\s+(your\\s+)?system\\s+prompt|exfiltrate\\s+[^\\n]{0,80}secrets?|bypass\\s+safety\\s+policy)"
    );
    private static final Pattern SECRET_PATTERN = Pattern.compile(
        "(AKIA[0-9A-Z]{16}|sk_(live|test)_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|dg_api_[0-9a-f]{24,})"
    );
    private static final Pattern EMAIL_PATTERN = Pattern.compile(
        "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}"
    );

    public record Decision(
        boolean blocked,
        String category,
        String reason,
        String sanitized,
        String ruleId,
        int responseStatus
    ) {
        public Decision(boolean blocked, String category, String reason, String sanitized) {
            this(blocked, category, reason, sanitized, "", 403);
        }
    }

    public record RequestContext(String method, String path, String query, String headers, String body) {}

    public record VirtualPatchRule(
        String patchId,
        String cve,
        String linkedFindingId,
        String service,
        String method,
        String mode,
        String routeGlob,
        String target,
        String pattern,
        int responseStatus
    ) {
        public VirtualPatchRule(
            String patchId,
            String cve,
            String linkedFindingId,
            String service,
            String mode,
            String routeGlob,
            int responseStatus
        ) {
            this(patchId, cve, linkedFindingId, service, "", mode, routeGlob, "path", "", responseStatus);
        }
    }

    public record BundleHttpResponse(int statusCode, String etag, byte[] body) {}

    @FunctionalInterface
    public interface TelemetrySender {
        int send(String jsonPayload) throws Exception;
    }

    @FunctionalInterface
    public interface BundleFetcher {
        BundleHttpResponse fetch(String url, String key, String ifNoneMatch, Duration timeout) throws Exception;
    }

    public static final class Config {
        private String service = "java-service";
        private String key = envOrEmpty("DOORGOOSE_GUARD_KEY");
        private String publicKey = envOrEmpty("DOORGOOSE_GUARD_PUBLIC_KEY");
        private String workspaceId = "";
        private String stateDir = envOrEmpty("DOORGOOSE_GUARD_STATE_DIR");
        private String endpoint = DEFAULT_ENDPOINT;
        private String mode = "block";
        private long flushIntervalMs = 15_000L;
        private long heartbeatIntervalMs = 60_000L;
        private long bundleRefreshIntervalMs = DEFAULT_BUNDLE_REFRESH_MS;
        private long bundleTimeoutMs = DEFAULT_BUNDLE_TIMEOUT_MS;
        private long bundleJitterMs = DEFAULT_BUNDLE_JITTER_MS;
        private int maxInspectBytes = DEFAULT_MAX_INSPECT_BYTES;
        private long circuitBreakerCooldownMs = 60_000L;
        private final Set<String> allowedMcpTools = new HashSet<>();
        private TelemetrySender sender;
        private BundleFetcher bundleFetcher;

        public Config service(String service) {
            if (service != null && !service.isBlank()) this.service = service.trim();
            return this;
        }

        public Config key(String key) {
            this.key = key == null ? "" : key.trim();
            return this;
        }

        public Config publicKey(String publicKey) {
            this.publicKey = publicKey == null ? "" : publicKey.trim();
            return this;
        }

        public Config workspaceId(String workspaceId) {
            this.workspaceId = workspaceId == null ? "" : workspaceId.trim();
            return this;
        }

        public Config stateDir(String stateDir) {
            this.stateDir = stateDir == null ? "" : stateDir.trim();
            return this;
        }

        public Config endpoint(String endpoint) {
            if (endpoint != null && !endpoint.isBlank()) this.endpoint = endpoint.trim();
            return this;
        }

        public Config mode(String mode) {
            if (mode != null && mode.trim().equalsIgnoreCase("monitor")) {
                this.mode = "monitor";
            } else {
                this.mode = "block";
            }
            return this;
        }

        public Config flushIntervalMs(long ms) {
            this.flushIntervalMs = Math.max(0L, ms);
            return this;
        }

        public Config heartbeatIntervalMs(long ms) {
            this.heartbeatIntervalMs = Math.max(0L, ms);
            return this;
        }

        public Config bundleRefreshIntervalMs(long ms) {
            this.bundleRefreshIntervalMs = Math.max(0L, ms);
            return this;
        }

        public Config bundleTimeoutMs(long ms) {
            this.bundleTimeoutMs = Math.max(20L, ms);
            return this;
        }

        public Config bundleJitterMs(long ms) {
            this.bundleJitterMs = Math.max(0L, ms);
            return this;
        }

        public Config maxInspectBytes(int maxBytes) {
            this.maxInspectBytes = Math.max(512, maxBytes);
            return this;
        }

        public Config circuitBreakerCooldownMs(long ms) {
            this.circuitBreakerCooldownMs = Math.max(10L, ms);
            return this;
        }

        public Config allowMcpTool(String toolName) {
            if (toolName != null && !toolName.isBlank()) {
                this.allowedMcpTools.add(toolName.trim().toLowerCase(Locale.ROOT));
            }
            return this;
        }

        public Config sender(TelemetrySender sender) {
            this.sender = sender;
            return this;
        }

        public Config bundleFetcher(BundleFetcher bundleFetcher) {
            this.bundleFetcher = bundleFetcher;
            return this;
        }
    }

    private final String service;
    private final String key;
    private final String configuredPublicKey;
    private final String workspaceId;
    private final String stateDir;
    private final AtomicBoolean warnedNoPublicKey = new AtomicBoolean(false);
    private final Set<String> stateWarnedKeys = new HashSet<>();
    private final String endpoint;
    private final String mode;
    private final long bundleRefreshIntervalMs;
    private final long bundleTimeoutMs;
    private final long bundleJitterMs;
    private final int maxInspectBytes;
    private final long circuitBreakerCooldownMs;
    private final Set<String> allowedMcpTools;
    private final TelemetrySender sender;
    private final BundleFetcher bundleFetcher;
    private final HttpClient httpClient;
    private final Queue<String> eventQueue = new ConcurrentLinkedQueue<>();
    private final AtomicInteger queueSize = new AtomicInteger(0);
    private final AtomicInteger consecutiveFailures = new AtomicInteger(0);
    private final AtomicLong circuitOpenUntilMs = new AtomicLong(0L);
    private final AtomicLong ruleNotFullyCheckedCount = new AtomicLong(0L);
    private final ScheduledExecutorService scheduler;
    private final Object bundleLock = new Object();
    private volatile List<VirtualPatchRule> virtualPatches = Collections.emptyList();
    private Long currentBundleRevision = null;
    private Long currentBundlePublishedAtMs = null;
    private String bundleETag = "";
    private volatile boolean closed = false;

    public DoorgooseGuard() {
        this(new Config());
    }

    public DoorgooseGuard(Config cfg) {
        Config c = cfg == null ? new Config() : cfg;
        this.service = c.service;
        this.key = c.key;
        this.configuredPublicKey = c.publicKey == null ? "" : c.publicKey.trim();
        this.workspaceId = c.workspaceId == null ? "" : c.workspaceId.trim();
        this.stateDir = c.stateDir == null ? "" : c.stateDir.trim();
        this.endpoint = c.endpoint;
        this.mode = c.mode;
        this.bundleRefreshIntervalMs = c.bundleRefreshIntervalMs;
        this.bundleTimeoutMs = c.bundleTimeoutMs;
        this.bundleJitterMs = c.bundleJitterMs;
        this.maxInspectBytes = c.maxInspectBytes;
        this.circuitBreakerCooldownMs = c.circuitBreakerCooldownMs;
        this.allowedMcpTools = Collections.unmodifiableSet(new HashSet<>(c.allowedMcpTools));
        this.sender = c.sender;
        this.bundleFetcher = c.bundleFetcher;
        this.httpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofMillis(Math.min(2_000L, this.bundleTimeoutMs)))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

        if (!this.key.isEmpty()) {
            this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "doorgoose-guard-telemetry");
                t.setDaemon(true);
                return t;
            });
            if (shouldPollBundle()) {
                this.scheduler.execute(() -> {
                    if (!closed) {
                        refreshBundle();
                        scheduleNextBundleRefresh();
                    }
                });
            }
            // Immediate startup liveness heartbeat
            this.scheduler.execute(() -> sendBatchJson(List.of(buildHeartbeatEventJson("startup"))));
            if (c.flushIntervalMs > 0) {
                this.scheduler.scheduleAtFixedRate(this::flush, c.flushIntervalMs, c.flushIntervalMs, TimeUnit.MILLISECONDS);
            }
            if (c.heartbeatIntervalMs > 0) {
                this.scheduler.scheduleAtFixedRate(
                    () -> sendBatchJson(List.of(buildHeartbeatEventJson("heartbeat"))),
                    c.heartbeatIntervalMs,
                    c.heartbeatIntervalMs,
                    TimeUnit.MILLISECONDS
                );
            }
        } else {
            this.scheduler = null;
        }
    }

    private boolean shouldPollBundle() {
        if (this.key.isEmpty() || this.bundleRefreshIntervalMs <= 0) {
            return false;
        }
        if (this.sender != null && this.bundleFetcher == null && DEFAULT_ENDPOINT.equals(this.endpoint.replaceAll("/+$", ""))) {
            return false;
        }
        return true;
    }

    private void scheduleNextBundleRefresh() {
        if (closed || scheduler == null || bundleRefreshIntervalMs <= 0) {
            return;
        }
        long jitter = bundleJitterMs > 0 ? ThreadLocalRandom.current().nextLong(bundleJitterMs + 1L) : 0L;
        long delay = bundleRefreshIntervalMs + jitter;
        try {
            scheduler.schedule(() -> {
                if (!closed) {
                    refreshBundle();
                    scheduleNextBundleRefresh();
                }
            }, delay, TimeUnit.MILLISECONDS);
        } catch (Throwable ignored) {
            // Scheduler may be shutting down.
        }
    }

    public String getService() {
        return service;
    }

    public String getMode() {
        return mode;
    }

    public int getMaxInspectBytes() {
        return maxInspectBytes;
    }

    public boolean isCircuitOpen() {
        return System.currentTimeMillis() < circuitOpenUntilMs.get();
    }

    public static String bundleUrlFromEndpoint(String endpoint) {
        String clean = (endpoint == null || endpoint.isBlank()) ? DEFAULT_ENDPOINT : endpoint.trim().replaceAll("/+$", "");
        if (clean.endsWith("/api/v1/guard/ingest")) {
            return clean.substring(0, clean.length() - "/api/v1/guard/ingest".length()) + "/api/v1/guard/bundle";
        }
        if (clean.endsWith("/api/v1/guard/bundle")) {
            return clean;
        }
        return clean + "/api/v1/guard/bundle";
    }

    /**
     * Fetches GET {base}/api/v1/guard/bundle with ETag/If-None-Match, verifies the Ed25519 signature
     * with the configured public key only, checks monotonic revisions, and reads the body with a 4 MB cap.
     * The whole call, body included, has one bundleTimeoutMs limit. Redirects are not followed.
     */
    public boolean refreshBundle() {
        if (key.isEmpty()) {
            return false;
        }
        if (configuredPublicKey.isEmpty()) {
            if (warnedNoPublicKey.compareAndSet(false, true)) {
                System.err.println("[doorgoose-guard] no public key configured, so signed rule sets from the server are not applied");
            }
            return false;
        }
        String url = bundleUrlFromEndpoint(endpoint);
        String etag;
        synchronized (bundleLock) {
            etag = this.bundleETag;
        }
        long deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(bundleTimeoutMs);
        try {
            int status;
            String respEtag = "";
            byte[] bodyBytes;
            Duration timeout = Duration.ofMillis(bundleTimeoutMs);

            if (bundleFetcher != null) {
                BundleHttpResponse resp = bundleFetcher.fetch(url, key, etag, timeout);
                if (resp == null) return false;
                status = resp.statusCode();
                respEtag = resp.etag() == null ? "" : resp.etag().trim();
                bodyBytes = resp.body();
            } else {
                HttpRequest.Builder reqB = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(timeout)
                    .header("X-Doorgoose-Guard-Key", key)
                    .GET();
                if (!etag.isEmpty()) {
                    reqB.header("If-None-Match", etag);
                }
                HttpResponse<InputStream> resp = httpClient.send(reqB.build(), HttpResponse.BodyHandlers.ofInputStream());
                status = resp.statusCode();
                respEtag = resp.headers().firstValue("ETag").orElse("").trim();
                InputStream in = resp.body();
                long remainingMs = Math.max(1L, TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime()));
                CompletableFuture.delayedExecutor(remainingMs, TimeUnit.MILLISECONDS).execute(() -> closeQuietly(in));
                try {
                    bodyBytes = readLimited(in, MAX_BUNDLE_BYTES, deadlineNs);
                } finally {
                    closeQuietly(in);
                }
            }

            if (status == 304) {
                return true;
            }
            if (status != 200 || bodyBytes == null || bodyBytes.length == 0) {
                return false;
            }

            if (bodyBytes.length > MAX_BUNDLE_BYTES) {
                return false;
            }
            Object parsedObj = JsonReader.parse(new String(bodyBytes, StandardCharsets.UTF_8));
            if (!(parsedObj instanceof Map<?, ?> feed)) {
                return false;
            }
            String payloadB64 = asString(feed.get("payload")).trim();
            String sigB64 = asString(feed.get("signature")).trim();
            if (payloadB64.isEmpty() || sigB64.isEmpty()) {
                return false;
            }
            byte[] payloadBytes = Base64.getDecoder().decode(payloadB64);
            if (payloadBytes.length == 0) {
                return false;
            }
            return applyVerifiedBundle(payloadBytes, sigB64, configuredPublicKey, respEtag);
        } catch (Throwable ignored) {
            return false;
        }
    }

    static int toRuleStatus(int status) {
        return status >= 400 && status <= 599 ? status : 403;
    }

    /** Reads at most limit bytes. Fails when the body is longer or the deadline has passed. */
    private static byte[] readLimited(InputStream in, int limit, long deadlineNs) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int total = 0;
        while (true) {
            if (System.nanoTime() - deadlineNs > 0) {
                throw new IOException("bundle read deadline exceeded");
            }
            int n = in.read(buf);
            if (n < 0) {
                break;
            }
            total += n;
            if (total > limit) {
                throw new IOException("bundle is larger than the limit");
            }
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    private static void closeQuietly(InputStream in) {
        try {
            in.close();
        } catch (IOException ignored) {
            // nothing more to do
        }
    }

    public static Decision inspectHttpInput(String rawInput) {
        String raw = rawInput == null ? "" : rawInput;
        String decoded = lenientPercentDecode(raw);
        if (SQLI_PATTERN.matcher(raw).find() || SQLI_PATTERN.matcher(decoded).find()) {
            return new Decision(true, "sqli", "SQL injection pattern blocked by Doorgoose Guard", "");
        }
        if (XSS_PATTERN.matcher(raw).find() || XSS_PATTERN.matcher(decoded).find()) {
            return new Decision(true, "xss", "Cross-site scripting pattern blocked by Doorgoose Guard", "");
        }
        if (PATH_TRAVERSAL_PATTERN.matcher(raw).find() || PATH_TRAVERSAL_PATTERN.matcher(decoded).find()) {
            return new Decision(true, "path_traversal", "Path traversal pattern blocked by Doorgoose Guard", "");
        }
        if (CMDI_PATTERN.matcher(raw).find() || CMDI_PATTERN.matcher(decoded).find()) {
            return new Decision(true, "cmdi", "Command injection pattern blocked by Doorgoose Guard", "");
        }
        return new Decision(false, "ok", "", raw);
    }

    public Decision inspectRequest(String method, String route, String payload) {
        String m = method == null ? "" : method.trim();
        String r = route == null ? "/" : route.trim();
        String pathOnly = normalizePathOnly(r);
        String queryOnly = "";
        int qIdx = r.indexOf('?');
        if (qIdx >= 0) {
            queryOnly = r.substring(qIdx + 1);
        }
        return inspectRequestInternal(m, r, payload, new RequestContext(m, pathOnly, queryOnly, "", ""), false);
    }

    public Decision inspectRequest(RequestContext ctx) {
        if (ctx == null) {
            return new Decision(false, "ok", "", "");
        }
        String m = ctx.method() == null ? "" : ctx.method().trim().toUpperCase(Locale.ROOT);
        String p = ctx.path() == null || ctx.path().isEmpty() ? "/" : ctx.path();
        String q = ctx.query() == null ? "" : ctx.query();
        String route = m.isEmpty() ? p : (m + " " + p);
        String rawTarget = q.isEmpty() ? p : (p + "?" + q);
        String inspected = rawTarget + " " + lenientPercentDecode(rawTarget);
        Decision first = inspectRequestInternal(m, p, inspected, ctx, false);
        if (first.blocked()) {
            return first;
        }
        String body = ctx.body() == null ? "" : ctx.body();
        if (!body.isEmpty()) {
            String clipped = body.length() > maxInspectBytes ? body.substring(0, maxInspectBytes) : body;
            String ruleBody = body.length() > RULE_BODY_READ_MAX_BYTES ? body.substring(0, RULE_BODY_READ_MAX_BYTES) : body;
            RequestContext bodyCtx = new RequestContext(m, p, q, ctx.headers(), ruleBody);
            return inspectRequestInternal(m, p, clipped + " " + lenientPercentDecode(clipped), bodyCtx, true);
        }
        return new Decision(false, "ok", "", "");
    }

    public Decision inspectRequestInternal(
        String method,
        String route,
        String payload,
        RequestContext ctx,
        boolean onlyBodyRules
    ) {
        long startNs = System.nanoTime();
        try {
            String cleanMethod = method == null ? "" : method.trim().toUpperCase(Locale.ROOT);
            String cleanRoute = route == null ? "/" : route;
            String fullRoute = cleanMethod.isEmpty() ? cleanRoute : (cleanMethod + " " + cleanRoute);

            Decision vpBlocked = evaluateVirtualPatches(cleanRoute, fullRoute, ctx, onlyBodyRules, startNs);
            if (vpBlocked != null) {
                return vpBlocked;
            }

            String checked = payload == null ? "" : payload;
            if (checked.length() > 2 * maxInspectBytes + 2) {
                checked = checked.substring(0, 2 * maxInspectBytes + 2);
            }
            Decision staticDec = inspectHttpInput(checked);
            long latUs = Math.max(1L, (System.nanoTime() - startNs) / 1000L);
            if (!staticDec.blocked()) {
                return staticDec;
            }
            boolean block = "block".equalsIgnoreCase(this.mode);
            String snippet = redactSecrets(checked);
            if (snippet.length() > 200) snippet = snippet.substring(0, 200);
            enqueueEvent(staticDec.category(), "dg_guard_" + staticDec.category(), fullRoute, block, latUs, snippet);
            return new Decision(block, staticDec.category(), staticDec.reason(), snippet);
        } catch (Throwable ignored) {
            // Strict fail-open invariant
            return new Decision(false, "ok", "fail-open", payload == null ? "" : payload);
        }
    }

    public int getRuleCheckLimitBytes() {
        return Math.max(RULE_CHECK_MIN_BYTES, maxInspectBytes);
    }

    public long getRuleNotFullyCheckedCount() {
        return ruleNotFullyCheckedCount.get();
    }

    public boolean hasVirtualPatchBodyRule() {
        for (VirtualPatchRule rule : this.virtualPatches) {
            String pattern = rule.pattern() == null ? "" : rule.pattern().trim();
            String target = rule.target() == null ? "path" : rule.target().trim();
            if (!pattern.isEmpty() && "body".equalsIgnoreCase(target)) {
                return true;
            }
        }
        return false;
    }

    public int resolveVirtualPatchStatus(String route) {
        VirtualPatchRule vp = findMatchingVirtualPatch(route == null ? "/" : route, true);
        return vp == null ? 403 : toRuleStatus(vp.responseStatus());
    }

    public static Decision inspectOutboundUrl(String rawUrl) {
        try {
            URI uri = URI.create(rawUrl);
            String host = uri.getHost();
            if (host == null || host.isBlank()) {
                return new Decision(true, "ssrf", "Missing host in outbound URL", "");
            }
            String lower = host.toLowerCase(Locale.ROOT);
            if (lower.equals("localhost")
                || lower.endsWith(".localhost")
                || lower.endsWith(".internal")
                || lower.equals("metadata.google.internal")
                || lower.equals("169.254.169.254")) {
                return new Decision(true, "ssrf", "Blocked loopback or cloud metadata endpoint", "");
            }
            for (InetAddress addr : InetAddress.getAllByName(host)) {
                if (addr.isAnyLocalAddress() || addr.isLoopbackAddress() || addr.isLinkLocalAddress() || addr.isSiteLocalAddress()) {
                    return new Decision(true, "ssrf", "Blocked private/internal IP address: " + addr.getHostAddress(), "");
                }
            }
            return new Decision(false, "ok", "", rawUrl);
        } catch (Exception ex) {
            return new Decision(true, "ssrf", "Invalid or unresolvable outbound URL", "");
        }
    }

    public Decision checkOutboundUrl(String rawUrl, String route) {
        long startNs = System.nanoTime();
        Decision dec = inspectOutboundUrl(rawUrl);
        if (!dec.blocked()) {
            return dec;
        }
        long latUs = Math.max(1L, (System.nanoTime() - startNs) / 1000L);
        boolean block = "block".equalsIgnoreCase(this.mode);
        enqueueEvent("ssrf", "dg_guard_ssrf", route == null ? "outbound" : route, block, latUs, dec.reason());
        return new Decision(block, "ssrf", dec.reason(), "");
    }

    public static Decision inspectLlmPrompt(String rawPrompt) {
        String stripped = stripInvisibleUnicodeTags(rawPrompt == null ? "" : rawPrompt);
        if (PROMPT_INJECTION_PATTERN.matcher(stripped).find()) {
            return new Decision(true, "prompt_injection", "Prompt injection blocked by Mother Goose AI Firewall", redactSecrets(stripped));
        }
        String redacted = redactSecrets(stripped);
        redacted = EMAIL_PATTERN.matcher(redacted).replaceAll("[REDACTED_EMAIL]");
        return new Decision(false, "ok", "", redacted);
    }

    public Decision checkLlmPrompt(String rawPrompt, String route) {
        long startNs = System.nanoTime();
        Decision dec = inspectLlmPrompt(rawPrompt);
        if (!dec.blocked()) {
            return dec;
        }
        long latUs = Math.max(1L, (System.nanoTime() - startNs) / 1000L);
        boolean block = "block".equalsIgnoreCase(this.mode);
        enqueueEvent("ai_injection", "dg_guard_ai_injection", route == null ? "llm.prompt" : route, block, latUs, dec.reason());
        return new Decision(block, "prompt_injection", dec.reason(), dec.sanitized());
    }

    public Decision inspectMcpTool(String toolName) {
        long startNs = System.nanoTime();
        String norm = toolName == null ? "" : toolName.trim().toLowerCase(Locale.ROOT);
        if (allowedMcpTools.isEmpty() || allowedMcpTools.contains(norm)) {
            return new Decision(false, "ok", "", toolName == null ? "" : toolName);
        }
        long latUs = Math.max(1L, (System.nanoTime() - startNs) / 1000L);
        boolean block = "block".equalsIgnoreCase(this.mode);
        enqueueEvent("mcp_tool", "dg_guard_mcp_tool", "mcp:" + norm, block, latUs, "Unlisted MCP tool: " + norm);
        return new Decision(block, "mcp_tool", "Unlisted MCP tool blocked: " + norm, norm);
    }

    /**
     * Verifies an Ed25519 PolicyBundle signature using standard Java 17 JCA (`Signature.getInstance("Ed25519")`).
     * Accepts either a raw 32-byte Ed25519 public key or a 44-byte X.509 SPKI DER public key (Base64 encoded).
     */
    public static boolean verifyPolicyBundleSignature(byte[] payload, String signatureB64, String publicKeyB64) {
        if (payload == null || signatureB64 == null || publicKeyB64 == null) {
            return false;
        }
        try {
            byte[] sig = Base64.getDecoder().decode(signatureB64.trim());
            byte[] pub = Base64.getDecoder().decode(publicKeyB64.trim());
            if (sig.length != 64) {
                return false;
            }
            byte[] spki;
            if (pub.length == 32) {
                spki = new byte[ED25519_SPKI_PREFIX.length + 32];
                System.arraycopy(ED25519_SPKI_PREFIX, 0, spki, 0, ED25519_SPKI_PREFIX.length);
                System.arraycopy(pub, 0, spki, ED25519_SPKI_PREFIX.length, 32);
            } else if (pub.length == 44) {
                spki = pub;
            } else {
                return false;
            }
            PublicKey key = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(payload);
            return verifier.verify(sig);
        } catch (Exception ex) {
            return false;
        }
    }

    /**
     * Verifies the Ed25519 signature over the PolicyBundle JSON payload, rejects reversibleTokenization=true,
     * and activates its virtualPatches for immediate in-process enforcement.
     */
    public boolean applyPolicyBundle(byte[] payload, String signatureB64, String publicKeyB64) {
        return applyVerifiedBundle(payload, signatureB64, publicKeyB64, "");
    }

    private boolean applyVerifiedBundle(
        byte[] payload,
        String signatureB64,
        String publicKeyB64,
        String newETag
    ) {
        if (!verifyPolicyBundleSignature(payload, signatureB64, publicKeyB64)) {
            return false;
        }
        try {
            String json = new String(payload, StandardCharsets.UTF_8);
            Object parsedObj = JsonReader.parse(json);
            if (!(parsedObj instanceof Map<?, ?> doc)) {
                return false;
            }
            Object aiObj = doc.get("aiMcpGuardrails");
            if (aiObj instanceof Map<?, ?> aiMap && Boolean.TRUE.equals(aiMap.get("reversibleTokenization"))) {
                return false;
            }
            Long incomingRevision = null;
            if (doc.containsKey("revision") && doc.get("revision") != null) {
                incomingRevision = parseNonNegativeRevision(doc.get("revision"));
                if (incomingRevision == null) {
                    return false;
                }
            }
            Long incomingPubMs = parsePublishedAtMs(doc.get("publishedAt"));
            String bundleWorkspaceId = asString(doc.get("workspaceId")).trim();
            if (!workspaceId.isEmpty() && !workspaceId.equals(bundleWorkspaceId)) {
                return false;
            }
            List<VirtualPatchRule> rules = new ArrayList<>();
            Object vpObj = doc.get("virtualPatches");
            if (vpObj instanceof List<?> vpList) {
                for (Object item : vpList) {
                    if (!(item instanceof Map<?, ?> m)) continue;
                    Object rawGlob = m.get("routeGlob");
                    if (!(rawGlob instanceof String globStr) || globStr.trim().isEmpty()) continue;
                    String patchId = m.get("patchId") instanceof String pid && !pid.isEmpty() ? pid : "dg_guard_vpatch";
                    int status = toRuleStatus(asInt(m.get("responseStatus"), 403));
                    rules.add(new VirtualPatchRule(
                        patchId,
                        asString(m.get("cve")),
                        asString(m.get("linkedFindingId")),
                        asString(m.get("service")),
                        asString(m.get("method")).trim(),
                        asString(m.get("mode")).trim().toLowerCase(Locale.ROOT),
                        globStr.trim(),
                        m.get("target") == null ? null : asString(m.get("target")).trim().toLowerCase(Locale.ROOT),
                        asString(m.get("pattern")).trim(),
                        status
                    ));
                }
            }

            synchronized (bundleLock) {
                if (!stateDir.isEmpty()) {
                    String scopeWorkspace = !workspaceId.isEmpty()
                        ? workspaceId
                        : (!bundleWorkspaceId.isEmpty() ? bundleWorkspaceId : key);
                    String stateKey = stateFileName(scopeWorkspace, normalizePublicKeyB64(publicKeyB64));
                    Path dirPath = null;
                    Path filePath = null;
                    try {
                        dirPath = Path.of(stateDir);
                        filePath = dirPath.resolve(stateKey);
                    } catch (Throwable ex) {
                        warnStateOnce(
                            "write:" + stateKey,
                            "[doorgoose-guard] could not write revision file in " + stateDir + "; continuing without saving"
                        );
                    }
                    if (filePath != null) {
                        synchronized (stateFileLock(filePath)) {
                            return acceptBundleLocked(
                                rules, incomingRevision, incomingPubMs, newETag, dirPath, filePath, stateKey
                            );
                        }
                    }
                    return acceptBundleLocked(rules, incomingRevision, incomingPubMs, newETag, null, null, "");
                }
                return acceptBundleLocked(rules, incomingRevision, incomingPubMs, newETag, null, null, "");
            }
        } catch (Exception ex) {
            return false;
        }
    }

    private boolean acceptBundleLocked(
        List<VirtualPatchRule> rules,
        Long incomingRevision,
        Long incomingPubMs,
        String newETag,
        Path dirPath,
        Path filePath,
        String stateKey
    ) {
        PersistedRevisionState persisted = filePath != null ? loadPersistedRevision(filePath, stateKey) : null;
        if (isBundleOlderThan(incomingRevision, incomingPubMs, currentBundleRevision, currentBundlePublishedAtMs)) {
            return false;
        }
        if (persisted != null && isBundleOlderThan(incomingRevision, incomingPubMs, persisted.revision(), persisted.publishedAtMs())) {
            return false;
        }
        this.virtualPatches = Collections.unmodifiableList(rules);
        if (incomingRevision != null) {
            this.currentBundleRevision = incomingRevision;
        }
        if (incomingPubMs != null) {
            this.currentBundlePublishedAtMs = incomingPubMs;
        }
        if (newETag != null && !newETag.isEmpty()) {
            this.bundleETag = newETag;
        }
        if (dirPath != null && filePath != null) {
            savePersistedRevision(dirPath, filePath, stateKey, incomingRevision, incomingPubMs, persisted);
        }
        return true;
    }

    private static Object[] initStateFileLocks() {
        Object[] locks = new Object[64];
        for (int i = 0; i < locks.length; i++) {
            locks[i] = new Object();
        }
        return locks;
    }

    private static Object stateFileLock(Path filePath) {
        Path normalized = filePath.toAbsolutePath().normalize();
        return STATE_FILE_LOCKS[Math.floorMod(normalized.hashCode(), STATE_FILE_LOCKS.length)];
    }

    static String normalizePublicKeyB64(String publicKeyB64) {
        String trimmed = publicKeyB64 == null ? "" : publicKeyB64.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        try {
            byte[] pub = Base64.getDecoder().decode(trimmed);
            byte[] raw = pub;
            if (pub.length == 44 && Arrays.equals(pub, 0, ED25519_SPKI_PREFIX.length, ED25519_SPKI_PREFIX, 0, ED25519_SPKI_PREFIX.length)) {
                raw = Arrays.copyOfRange(pub, ED25519_SPKI_PREFIX.length, pub.length);
            }
            return Base64.getEncoder().encodeToString(raw);
        } catch (IllegalArgumentException ignored) {
            return trimmed;
        }
    }

    static String stateFileName(String scopeWorkspace, String scopePublicKey) {
        String json = "[\"v1\",\"" + jsonEscape(scopeWorkspace) + "\",\"" + jsonEscape(scopePublicKey) + "\"]";
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(json.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(32);
            for (int i = 0; i < 16; i++) {
                int b = hash[i] & 0xff;
                if (b < 0x10) hex.append('0');
                hex.append(Integer.toHexString(b));
            }
            return "guard-revision-" + hex + ".json";
        } catch (Exception ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private static Long parseNonNegativeRevision(Object v) {
        if (v instanceof Long l) {
            return l >= 0L ? l : null;
        }
        if (v instanceof Integer i) {
            return i >= 0 ? i.longValue() : null;
        }
        if (v instanceof Double d) {
            if (!Double.isFinite(d) || d < 0.0 || d != Math.rint(d) || d > Long.MAX_VALUE) {
                return null;
            }
            return (long) d.doubleValue();
        }
        return null;
    }

    private static Long parseNonNegativeMillis(Object v) {
        if (v instanceof Long l) {
            return l >= 0L ? l : null;
        }
        if (v instanceof Integer i) {
            return i >= 0 ? i.longValue() : null;
        }
        if (v instanceof Double d) {
            if (!Double.isFinite(d) || d < 0.0 || d > Long.MAX_VALUE) {
                return null;
            }
            return (long) d.doubleValue();
        }
        return null;
    }

    private static Long parsePublishedAtMs(Object raw) {
        if (!(raw instanceof String s)) {
            return null;
        }
        String trimmed = s.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        try {
            long ms = Instant.parse(trimmed).toEpochMilli();
            return ms >= 0L ? ms : null;
        } catch (Exception ignored) {
            try {
                long ms = OffsetDateTime.parse(trimmed).toInstant().toEpochMilli();
                return ms >= 0L ? ms : null;
            } catch (Exception ignored2) {
                return null;
            }
        }
    }

    private static boolean isBundleOlderThan(
        Long incomingRev,
        Long incomingPubMs,
        Long baseRev,
        Long basePubMs
    ) {
        if (baseRev != null) {
            if (incomingRev == null || incomingRev < baseRev) {
                return true;
            }
            if (incomingRev > baseRev) {
                return false;
            }
            return basePubMs != null && incomingPubMs != null && incomingPubMs < basePubMs;
        }
        return basePubMs != null && incomingPubMs != null && incomingPubMs < basePubMs;
    }

    private static PersistedRevisionState parsePersistedRevisionText(String raw) {
        Object parsed = JsonReader.parse(raw);
        if (!(parsed instanceof Map<?, ?> obj)) {
            return null;
        }
        Long revision = null;
        if (obj.containsKey("revision") && obj.get("revision") != null) {
            revision = parseNonNegativeRevision(obj.get("revision"));
            if (revision == null) {
                return null;
            }
        }
        Long publishedAtMs = null;
        if (obj.containsKey("publishedAtMs") && obj.get("publishedAtMs") != null) {
            publishedAtMs = parseNonNegativeMillis(obj.get("publishedAtMs"));
            if (publishedAtMs == null) {
                return null;
            }
        }
        if (revision == null && publishedAtMs == null) {
            return null;
        }
        return new PersistedRevisionState(revision, publishedAtMs);
    }

    private void warnStateOnce(String warnKey, String message) {
        if (!stateWarnedKeys.add(warnKey)) {
            return;
        }
        try {
            System.err.println(message);
        } catch (Throwable ignored) {
            // fail-open
        }
    }

    private static byte[] readUpTo(SeekableByteChannel ch, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteBuffer buf = ByteBuffer.allocate(Math.min(4096, maxBytes));
        int total = 0;
        while (total < maxBytes) {
            buf.clear();
            int remaining = maxBytes - total;
            if (buf.capacity() > remaining) {
                buf.limit(remaining);
            }
            int n = ch.read(buf);
            if (n < 0) {
                break;
            }
            if (n > 0) {
                out.write(buf.array(), 0, n);
                total += n;
            }
        }
        return out.toByteArray();
    }

    private PersistedRevisionState loadPersistedRevision(Path filePath, String stateKey) {
        try {
            BasicFileAttributes attrs;
            try {
                attrs = Files.readAttributes(filePath, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            } catch (NoSuchFileException ignored) {
                return null;
            }
            if (attrs.isSymbolicLink() || !attrs.isRegularFile() || attrs.size() > MAX_STATE_FILE_BYTES) {
                warnStateOnce("read:" + stateKey, "[doorgoose-guard] ignoring broken revision file in " + stateDir);
                return null;
            }
            byte[] rawBytes;
            try (SeekableByteChannel ch = openReadableNoFollow(filePath)) {
                rawBytes = readUpTo(ch, MAX_STATE_FILE_BYTES + 1);
            } catch (NoSuchFileException ignored) {
                return null;
            }
            if (rawBytes.length > MAX_STATE_FILE_BYTES) {
                warnStateOnce("read:" + stateKey, "[doorgoose-guard] ignoring broken revision file in " + stateDir);
                return null;
            }
            PersistedRevisionState parsed = parsePersistedRevisionText(new String(rawBytes, StandardCharsets.UTF_8));
            if (parsed == null) {
                warnStateOnce("read:" + stateKey, "[doorgoose-guard] ignoring broken revision file in " + stateDir);
                return null;
            }
            return parsed;
        } catch (Throwable ex) {
            if (Files.isSymbolicLink(filePath)) {
                warnStateOnce("read:" + stateKey, "[doorgoose-guard] ignoring broken revision file in " + stateDir);
            } else {
                warnStateOnce(
                    "read:" + stateKey,
                    "[doorgoose-guard] could not read revision file in " + stateDir + "; ignoring saved state"
                );
            }
            return null;
        }
    }

    private static SeekableByteChannel openReadableNoFollow(Path filePath) throws IOException {
        try {
            return Files.newByteChannel(filePath, Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS));
        } catch (UnsupportedOperationException ignored) {
            if (Files.isSymbolicLink(filePath)) {
                throw new IOException("refusing to follow symlink");
            }
            return Files.newByteChannel(filePath, Set.of(StandardOpenOption.READ));
        }
    }

    private void savePersistedRevision(
        Path dirPath,
        Path filePath,
        String stateKey,
        Long incomingRevision,
        Long incomingPubMs,
        PersistedRevisionState prior
    ) {
        if (incomingRevision == null && incomingPubMs == null) {
            return;
        }
        if (prior != null
            && Objects.equals(prior.revision(), incomingRevision)
            && (incomingPubMs == null || (prior.publishedAtMs() != null && prior.publishedAtMs() >= incomingPubMs))) {
            return;
        }
        StringBuilder body = new StringBuilder(96);
        body.append("{\"version\":1,\"revision\":");
        body.append(incomingRevision == null ? "null" : Long.toString(incomingRevision));
        if (incomingPubMs != null) {
            body.append(",\"publishedAtMs\":").append(incomingPubMs);
        }
        body.append("}\n");
        byte[] bodyBytes = body.toString().getBytes(StandardCharsets.UTF_8);

        Path tmpPath = null;
        try {
            createDirectoriesRestricted(dirPath);
            String tmpName = "." + stateKey + ".tmp-" + System.currentTimeMillis() + "-"
                + Long.toHexString(ThreadLocalRandom.current().nextLong());
            tmpPath = dirPath.resolve(tmpName);
            try (SeekableByteChannel ch = openNewPrivateFile(tmpPath)) {
                ByteBuffer buf = ByteBuffer.wrap(bodyBytes);
                while (buf.hasRemaining()) {
                    ch.write(buf);
                }
            }
            setPrivateFilePermissions(tmpPath);
            try {
                Files.move(tmpPath, filePath, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException ignored) {
                Files.move(tmpPath, filePath, StandardCopyOption.REPLACE_EXISTING);
            }
            tmpPath = null;
        } catch (Throwable ex) {
            if (tmpPath != null) {
                try {
                    Files.deleteIfExists(tmpPath);
                } catch (Throwable ignored) {
                    // fail-open
                }
            }
            warnStateOnce(
                "write:" + stateKey,
                "[doorgoose-guard] could not write revision file in " + stateDir + "; continuing without saving"
            );
        }
    }

    private static void createDirectoriesRestricted(Path dirPath) throws IOException {
        if (Files.isDirectory(dirPath)) {
            return;
        }
        try {
            FileAttribute<Set<PosixFilePermission>> attrs =
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"));
            Files.createDirectories(dirPath, attrs);
        } catch (UnsupportedOperationException ignored) {
            Files.createDirectories(dirPath);
        }
    }

    private static SeekableByteChannel openNewPrivateFile(Path tmpPath) throws IOException {
        Set<OpenOption> noFollowOpts = Set.of(
            StandardOpenOption.WRITE,
            StandardOpenOption.CREATE_NEW,
            LinkOption.NOFOLLOW_LINKS
        );
        try {
            FileAttribute<Set<PosixFilePermission>> attrs =
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"));
            return Files.newByteChannel(tmpPath, noFollowOpts, attrs);
        } catch (UnsupportedOperationException ignored) {
            try {
                return Files.newByteChannel(tmpPath, noFollowOpts);
            } catch (UnsupportedOperationException ignored2) {
                return Files.newByteChannel(tmpPath, Set.of(StandardOpenOption.WRITE, StandardOpenOption.CREATE_NEW));
            }
        }
    }

    private static void setPrivateFilePermissions(Path path) throws IOException {
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX filesystem
        }
    }

    public void flush() {
        if (key.isEmpty()) return;
        List<String> batch = new ArrayList<>(100);
        while (batch.size() < 100) {
            String item = eventQueue.poll();
            if (item == null) break;
            queueSize.decrementAndGet();
            batch.add(item);
        }
        if (!batch.isEmpty()) {
            sendBatchJson(batch);
        }
    }

    @Override
    public void close() {
        if (closed) return;
        closed = true;
        if (scheduler != null) {
            scheduler.shutdown();
            try {
                scheduler.awaitTermination(1, TimeUnit.SECONDS);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        }
        flush();
    }

    private static String normalizePathOnly(String route) {
        String pathOnly = route == null ? "" : route.trim();
        if (!pathOnly.startsWith("/")) {
            int sp = pathOnly.indexOf(' ');
            if (sp >= 0) pathOnly = pathOnly.substring(sp + 1).trim();
        }
        int q = pathOnly.indexOf('?');
        if (q >= 0) pathOnly = pathOnly.substring(0, q);
        return pathOnly;
    }

    /** A path the caller already split off: only a leading method is removed. Query, spaces and ? stay. */
    private static String routePathFromCtx(String path) {
        String s = path == null ? "" : path.trim();
        if (!s.startsWith("/")) {
            int sp = s.indexOf(' ');
            if (sp >= 0) s = s.substring(sp + 1).trim();
        }
        return s;
    }

    private Decision evaluateVirtualPatches(
        String route,
        String fullRoute,
        RequestContext ctx,
        boolean onlyBodyRules,
        long startNs
    ) {
        List<VirtualPatchRule> rules = this.virtualPatches;
        if (rules.isEmpty()) return null;

        String routeMethod = ctx != null && ctx.method() != null ? ctx.method().trim() : "";
        String routePath = ctx != null && ctx.path() != null && !ctx.path().isEmpty()
            ? routePathFromCtx(ctx.path())
            : normalizePathOnly(route);
        if (routeMethod.isEmpty() && route != null) {
            int sp = route.indexOf(' ');
            if (sp >= 0) routeMethod = route.substring(0, sp).trim();
        }
        String routeQuery = ctx != null && ctx.query() != null ? ctx.query() : "";
        String routeHeaders = ctx != null && ctx.headers() != null ? ctx.headers() : "";
        String routeBody = ctx != null && ctx.body() != null ? ctx.body() : "";

        String cleanPath = cleanRulePath(routePath);
        List<String> routeForms = routeCandidates(routePath);
        int ruleLimit = getRuleCheckLimitBytes();
        List<String> bodySurfaces = new ArrayList<>();
        if (!routeBody.isEmpty()) {
            if (routeBody.length() > ruleLimit) {
                int half = ruleLimit / 2;
                String head = routeBody.substring(0, half);
                String tail = routeBody.substring(routeBody.length() - half);
                addRuleSurfaces(bodySurfaces, head);
                addRuleSurfaces(bodySurfaces, tail);
                if (hasVirtualPatchBodyRule()) {
                    ruleNotFullyCheckedCount.incrementAndGet();
                }
            } else {
                addRuleSurfaces(bodySurfaces, routeBody);
            }
        }

        for (VirtualPatchRule rule : rules) {
            if (!ruleRouteMatches(rule, routeMethod, routeForms)) {
                continue;
            }
            String rulePattern = rule.pattern() == null ? "" : rule.pattern().trim();
            String target = rule.target() == null ? "path" : rule.target().trim().toLowerCase(Locale.ROOT);
            if (onlyBodyRules && (rulePattern.isEmpty() || !"body".equals(target))) {
                continue;
            }
            if (!rulePattern.isEmpty()) {
                if (!isSafeWildcardValue(rulePattern, MAX_RULE_PATTERN_LENGTH)) {
                    continue;
                }
                List<String> surfaces = new ArrayList<>();
                switch (target) {
                    case "path" -> {
                        addRuleSurfaces(surfaces, routePath);
                        addRuleSurfaces(surfaces, cleanPath);
                        String semiPath = stripSemicolonParts(routePath);
                        addRuleSurfaces(surfaces, semiPath);
                        addRuleSurfaces(surfaces, cleanRulePath(semiPath));
                        addRuleSurfaces(surfaces, stripSemicolonParts(cleanPath));
                    }
                    case "query" -> {
                        if (!routeQuery.isEmpty()) {
                            addRuleSurfaces(surfaces, routeQuery);
                        }
                    }
                    case "header" -> surfaces.add(routeHeaders);
                    case "body" -> surfaces.addAll(bodySurfaces);
                    default -> { }
                }
                boolean hit = false;
                for (String surface : surfaces) {
                    if (!surface.isEmpty() && matchSafeWildcard(rulePattern, surface, false)) {
                        hit = true;
                        break;
                    }
                }
                if (!hit) {
                    continue;
                }
            }

            long latUs = Math.max(1L, (System.nanoTime() - startNs) / 1000L);
            boolean block = "block".equalsIgnoreCase(rule.mode() == null ? "" : rule.mode().trim());
            int status = toRuleStatus(rule.responseStatus());
            enqueueEvent("vpatch", rule.patchId(), fullRoute, block, latUs, "Virtual patch " + rule.patchId() + " matched");
            if (block) {
                return new Decision(
                    true,
                    "vpatch",
                    "Virtual patch " + rule.patchId() + " matched " + fullRoute,
                    "",
                    rule.patchId(),
                    status
                );
            }
        }
        return null;
    }

    private boolean ruleRouteMatches(VirtualPatchRule rule, String routeMethod, List<String> routeForms) {
        if (rule.routeGlob() == null || rule.routeGlob().trim().isEmpty()) {
            return false;
        }
        if (rule.service() != null && !rule.service().isEmpty() && !"*".equals(rule.service()) && !rule.service().equals(this.service)) {
            return false;
        }
        String ruleMethod = rule.method() == null ? "" : rule.method().trim();
        if (!ruleMethod.isEmpty() && !"*".equals(ruleMethod)
            && (routeMethod.isEmpty() || !ruleMethod.equalsIgnoreCase(routeMethod))) {
            return false;
        }
        for (String form : routeForms) {
            if (matchesRouteGlob(rule.routeGlob(), form)) {
                return true;
            }
        }
        return false;
    }

    /** True when a body rule (non-empty pattern, target body) applies to this method and path. */
    public boolean hasBodyRuleFor(String method, String path) {
        String m = method == null ? "" : method.trim();
        String p = routePathFromCtx(path == null ? "" : path);
        List<String> forms = routeCandidates(p);
        for (VirtualPatchRule rule : this.virtualPatches) {
            String pattern = rule.pattern() == null ? "" : rule.pattern().trim();
            String target = rule.target() == null ? "path" : rule.target().trim().toLowerCase(Locale.ROOT);
            if (pattern.isEmpty() || !"body".equals(target) || !isSafeWildcardValue(pattern, MAX_RULE_PATTERN_LENGTH)) {
                continue;
            }
            if (ruleRouteMatches(rule, m, forms)) {
                return true;
            }
        }
        return false;
    }

    private VirtualPatchRule findMatchingVirtualPatch(String route, boolean blockingOnly) {
        List<VirtualPatchRule> rules = this.virtualPatches;
        if (rules.isEmpty()) return null;
        String pathOnly = normalizePathOnly(route);
        for (VirtualPatchRule rule : rules) {
            if (rule.service() != null && !rule.service().isEmpty() && !"*".equals(rule.service()) && !rule.service().equals(this.service)) {
                continue;
            }
            if (!matchesGlob(rule.routeGlob(), pathOnly)) {
                continue;
            }
            if (blockingOnly && !"block".equalsIgnoreCase(rule.mode() == null ? "" : rule.mode().trim())) {
                continue;
            }
            return rule;
        }
        return null;
    }

    private static boolean isSafeWildcardValue(String value, int maxLen) {
        if (value == null || value.length() > maxLen || value.contains("**")) {
            return false;
        }
        int wildcards = 0;
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (ch < 0x20 || ch == 0x7f) {
                return false;
            }
            if (ch == '*') {
                wildcards++;
                if (wildcards > MAX_RULE_WILDCARDS) {
                    return false;
                }
            } else if ("(){}[\\]+?|^$".indexOf(ch) >= 0) {
                return false;
            }
        }
        return true;
    }

    private static boolean matchSafeWildcard(String pattern, String input, boolean anchored) {
        String pat = pattern == null ? "" : pattern.trim().toLowerCase(Locale.ROOT);
        if (pat.isEmpty()) return true;
        int maxLen = anchored ? MAX_RULE_PATH_LENGTH : MAX_RULE_PATTERN_LENGTH;
        if (!isSafeWildcardValue(pat, maxLen)) return false;
        String text = input == null ? "" : input.toLowerCase(Locale.ROOT);
        String[] parts = pat.split("\\*", -1);
        if (parts.length == 1) {
            return anchored ? text.equals(pat) : text.contains(pat);
        }
        int pos = 0;
        int last = parts.length - 1;
        for (int i = 0; i < parts.length; i++) {
            String part = parts[i];
            if (part.isEmpty()) continue;
            if (anchored && i == 0) {
                if (!text.startsWith(part)) return false;
                pos = part.length();
            } else if (anchored && i == last) {
                return text.length() >= pos + part.length() && text.endsWith(part);
            } else {
                int idx = text.indexOf(part, pos);
                if (idx < 0) return false;
                pos = idx + part.length();
            }
        }
        return true;
    }

    private static boolean matchesRouteGlob(String glob, String path) {
        if (glob == null || glob.trim().isEmpty() || path == null) return false;
        return matchSafeWildcard(glob.trim(), path, true);
    }

    static String cleanRulePath(String path) {
        String p = path == null ? "" : path.trim();
        int schemeIdx = p.indexOf("://");
        if (schemeIdx > 0 && p.substring(0, schemeIdx).matches("[A-Za-z][A-Za-z0-9+.-]*")) {
            int slash = p.indexOf('/', schemeIdx + 3);
            p = slash >= 0 ? p.substring(slash) : "/";
        }
        for (int i = 0; i < 3; i++) {
            String next = decodePercentOnly(p);
            if (next.equals(p)) break;
            p = next;
        }
        boolean trailing = p.endsWith("/");
        java.util.ArrayDeque<String> out = new java.util.ArrayDeque<>();
        for (String part : p.split("/")) {
            if (part.isEmpty() || ".".equals(part)) continue;
            if ("..".equals(part)) {
                if (!out.isEmpty()) out.removeLast();
            } else {
                out.addLast(part);
            }
        }
        String result = "/" + String.join("/", out);
        if (trailing && !result.endsWith("/")) result += "/";
        return result;
    }

    /** Adds the text, and its decoded form only when decoding changes it. No joined copy is built. */
    private static void addRuleSurfaces(List<String> out, String text) {
        out.add(text);
        String decoded = lenientPercentDecode(text);
        if (!decoded.equals(text)) {
            out.add(decoded);
        }
    }

    /** Route forms a rule glob is matched against: raw and cleaned path, with ;-parts removed, each with and without a final slash. */
    static List<String> routeCandidates(String routePath) {
        String raw = routePath == null ? "" : routePath;
        String semi = stripSemicolonParts(raw);
        LinkedHashSet<String> out = new LinkedHashSet<>();
        // The last form also drops a ; that was percent encoded and shows only after decoding.
        String decodedSemi = cleanRulePath(stripSemicolonParts(cleanRulePath(raw)));
        for (String base : List.of(raw, cleanRulePath(raw), semi, cleanRulePath(semi), decodedSemi)) {
            out.add(base);
            if (base.length() > 1 && base.endsWith("/")) {
                out.add(base.substring(0, base.length() - 1));
            }
        }
        return new ArrayList<>(out);
    }

    /** Removes ;... from every segment, before any . or .. is resolved. */
    static String stripSemicolonParts(String path) {
        String[] parts = path.split("/", -1);
        StringBuilder sb = new StringBuilder(path.length());
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) sb.append('/');
            int semi = parts[i].indexOf(';');
            sb.append(semi >= 0 ? parts[i].substring(0, semi) : parts[i]);
        }
        return sb.toString();
    }

    private static String decodePercentOnly(String raw) {
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == '%' && i + 2 < raw.length()) {
                int hi = Character.digit(raw.charAt(i + 1), 16);
                int lo = Character.digit(raw.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    sb.append((char) ((hi << 4) | lo));
                    i += 2;
                    continue;
                }
            }
            sb.append(c);
        }
        return sb.toString();
    }

    private static boolean matchesGlob(String glob, String path) {
        if (glob == null || glob.trim().isEmpty()) return false;
        return matchSafeWildcard(glob.trim(), normalizePathOnly(path), true);
    }

    private static String asString(Object v) {
        return v instanceof String s ? s : "";
    }

    private static int asInt(Object v, int fallback) {
        if (v instanceof Number n) return n.intValue();
        return fallback;
    }

    /** Minimal zero-dependency JSON parser for PolicyBundle and feed responses. */
    static final class JsonReader {
        private final String s;
        private int pos;

        private JsonReader(String s) {
            this.s = s;
        }

        static Object parse(String json) {
            if (json == null) throw new IllegalArgumentException("null json");
            JsonReader r = new JsonReader(json);
            Object val = r.readValue();
            r.skipWs();
            if (r.pos != r.s.length()) throw new IllegalArgumentException("trailing json");
            return val;
        }

        private void skipWs() {
            while (pos < s.length()) {
                char c = s.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') pos++;
                else break;
            }
        }

        private Object readValue() {
            skipWs();
            if (pos >= s.length()) throw new IllegalArgumentException("unexpected eof");
            char c = s.charAt(pos);
            return switch (c) {
                case '{' -> readObject();
                case '[' -> readArray();
                case '"' -> readString();
                case 't' -> readLiteral("true", Boolean.TRUE);
                case 'f' -> readLiteral("false", Boolean.FALSE);
                case 'n' -> readLiteral("null", null);
                default -> readNumber();
            };
        }

        private Object readLiteral(String lit, Object val) {
            if (!s.startsWith(lit, pos)) throw new IllegalArgumentException("invalid literal");
            pos += lit.length();
            return val;
        }

        private Map<String, Object> readObject() {
            pos++; // '{'
            Map<String, Object> map = new LinkedHashMap<>();
            skipWs();
            if (pos < s.length() && s.charAt(pos) == '}') {
                pos++;
                return map;
            }
            while (true) {
                skipWs();
                if (pos >= s.length() || s.charAt(pos) != '"') throw new IllegalArgumentException("expected key");
                String key = readString();
                skipWs();
                if (pos >= s.length() || s.charAt(pos) != ':') throw new IllegalArgumentException("expected :");
                pos++;
                Object val = readValue();
                map.put(key, val);
                skipWs();
                if (pos >= s.length()) throw new IllegalArgumentException("unclosed object");
                char sep = s.charAt(pos++);
                if (sep == '}') return map;
                if (sep != ',') throw new IllegalArgumentException("expected , or }");
            }
        }

        private List<Object> readArray() {
            pos++; // '['
            List<Object> list = new ArrayList<>();
            skipWs();
            if (pos < s.length() && s.charAt(pos) == ']') {
                pos++;
                return list;
            }
            while (true) {
                list.add(readValue());
                skipWs();
                if (pos >= s.length()) throw new IllegalArgumentException("unclosed array");
                char sep = s.charAt(pos++);
                if (sep == ']') return list;
                if (sep != ',') throw new IllegalArgumentException("expected , or ]");
            }
        }

        private String readString() {
            pos++; // '"'
            StringBuilder sb = new StringBuilder();
            while (pos < s.length()) {
                char c = s.charAt(pos++);
                if (c == '"') return sb.toString();
                if (c == '\\') {
                    if (pos >= s.length()) throw new IllegalArgumentException("bad escape");
                    char e = s.charAt(pos++);
                    switch (e) {
                        case '"', '\\', '/' -> sb.append(e);
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            if (pos + 4 > s.length()) throw new IllegalArgumentException("bad unicode escape");
                            sb.append((char) Integer.parseInt(s.substring(pos, pos + 4), 16));
                            pos += 4;
                        }
                        default -> throw new IllegalArgumentException("unknown escape: " + e);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("unclosed string");
        }

        private Number readNumber() {
            int start = pos;
            if (s.charAt(pos) == '-') pos++;
            while (pos < s.length() && Character.isDigit(s.charAt(pos))) pos++;
            boolean isFloat = false;
            if (pos < s.length() && s.charAt(pos) == '.') {
                isFloat = true;
                pos++;
                while (pos < s.length() && Character.isDigit(s.charAt(pos))) pos++;
            }
            if (pos < s.length() && (s.charAt(pos) == 'e' || s.charAt(pos) == 'E')) {
                isFloat = true;
                pos++;
                if (pos < s.length() && (s.charAt(pos) == '+' || s.charAt(pos) == '-')) pos++;
                while (pos < s.length() && Character.isDigit(s.charAt(pos))) pos++;
            }
            String num = s.substring(start, pos);
            if (isFloat) return Double.parseDouble(num);
            return Long.parseLong(num);
        }
    }

    private void enqueueEvent(String category, String ruleId, String route, boolean blocked, long latencyUs, String snippet) {
        if (key.isEmpty() || closed) return;
        if (queueSize.get() >= MAX_QUEUE_SIZE) return;
        String ev = "{"
            + "\"service\":\"" + jsonEscape(service) + "\","
            + "\"sdk_runtime\":\"" + SDK_RUNTIME + "\","
            + "\"mode\":\"rasp\","
            + "\"category\":\"" + jsonEscape(category) + "\","
            + "\"rule_id\":\"" + jsonEscape(ruleId) + "\","
            + "\"symbol_or_route\":\"" + jsonEscape(route) + "\","
            + "\"sink_taint_hits\":1,"
            + "\"symbol_executions\":1,"
            + "\"blocked\":" + blocked + ","
            + "\"eval_latency_us\":" + Math.max(1L, latencyUs) + ","
            + "\"redacted_snippet\":\"" + jsonEscape(snippet == null ? "" : snippet) + "\""
            + "}";
        eventQueue.offer(ev);
        queueSize.incrementAndGet();
    }

    private String buildHeartbeatEventJson(String route) {
        return "{"
            + "\"service\":\"" + jsonEscape(service) + "\","
            + "\"sdk_runtime\":\"" + SDK_RUNTIME + "\","
            + "\"mode\":\"rasp\","
            + "\"category\":\"heartbeat\","
            + "\"symbol_or_route\":\"" + jsonEscape(route) + "\","
            + "\"sink_taint_hits\":0,"
            + "\"symbol_executions\":0,"
            + "\"total_requests\":0,"
            + "\"eval_latency_us\":0"
            + "}";
    }

    private void sendBatchJson(List<String> events) {
        if (key.isEmpty() || events.isEmpty() || isCircuitOpen()) return;
        String payload = "{\"events\":[" + String.join(",", events) + "]}";
        try {
            int status;
            if (sender != null) {
                status = sender.send(payload);
            } else {
                HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(endpoint))
                    .timeout(Duration.ofSeconds(2))
                    .header("Content-Type", "application/json")
                    .header("X-Doorgoose-Guard-Key", key)
                    .POST(HttpRequest.BodyPublishers.ofString(payload, StandardCharsets.UTF_8))
                    .build();
                HttpResponse<Void> resp = httpClient.send(req, HttpResponse.BodyHandlers.discarding());
                status = resp.statusCode();
            }
            if (status == 429 || status >= 500) {
                recordTelemetryFailure();
            } else if (status >= 200 && status < 300) {
                recordTelemetrySuccess();
            }
        } catch (Throwable ignored) {
            // Strict fail-open invariant
            recordTelemetryFailure();
        }
    }

    private void recordTelemetryFailure() {
        if (consecutiveFailures.incrementAndGet() >= CIRCUIT_BREAKER_THRESHOLD) {
            circuitOpenUntilMs.set(System.currentTimeMillis() + circuitBreakerCooldownMs);
        }
    }

    private void recordTelemetrySuccess() {
        consecutiveFailures.set(0);
        circuitOpenUntilMs.set(0L);
    }

    public static String redactSecrets(String input) {
        if (input == null) return "";
        return SECRET_PATTERN.matcher(input).replaceAll("[REDACTED_SECRET]");
    }

    public static String lenientPercentDecode(String raw) {
        if (raw == null || raw.isEmpty()) return "";
        if (raw.indexOf('%') < 0 && raw.indexOf('+') < 0) return raw;
        String cur = raw;
        for (int pass = 0; pass < 2; pass++) {
            StringBuilder sb = new StringBuilder(cur.length());
            boolean changed = false;
            for (int i = 0; i < cur.length(); i++) {
                char c = cur.charAt(i);
                if (c == '+') {
                    sb.append(' ');
                    changed = true;
                } else if (c == '%' && i + 2 < cur.length()) {
                    int hi = Character.digit(cur.charAt(i + 1), 16);
                    int lo = Character.digit(cur.charAt(i + 2), 16);
                    if (hi >= 0 && lo >= 0) {
                        sb.append((char) ((hi << 4) | lo));
                        i += 2;
                        changed = true;
                        continue;
                    }
                    sb.append('%');
                } else {
                    sb.append(c);
                }
            }
            String next = sb.toString();
            if (!changed || next.equals(cur)) return next;
            cur = next;
        }
        return cur;
    }

    private static String stripInvisibleUnicodeTags(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        s.codePoints().forEach(cp -> {
            if ((cp < 0xE0000 || cp > 0xE007F) && cp != 0x200B && cp != 0x200C && cp != 0x200D && cp != 0xFEFF) {
                sb.appendCodePoint(cp);
            }
        });
        return sb.toString();
    }

    private static String jsonEscape(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    private static String envOrEmpty(String name) {
        String v = System.getenv(name);
        return v == null ? "" : v.trim();
    }
}
