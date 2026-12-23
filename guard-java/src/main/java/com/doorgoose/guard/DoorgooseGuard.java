package com.doorgoose.guard;

import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Queue;
import java.util.Set;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Doorgoose Mother Goose Guard — Apache-2.0 Pure-JVM in-app RASP & AI/MCP Firewall (<1 ms local blocking).
 * Zero third-party runtime dependencies; reversible tokenization is permanently disabled.
 *
 * Supports SQLi, XSS, Path Traversal, CmdI, SSRF, AI prompt injection + PII/secret redaction,
 * MCP tool allowlists, Ed25519 PolicyBundle verification + virtual patches (vpatch),
 * async ScheduledExecutorService batched telemetry + 60s heartbeats, and fail-open circuit breaking.
 */
public final class DoorgooseGuard implements AutoCloseable {
    public static final String DEFAULT_ENDPOINT = "https://app.doorgoose.com/api/v1/guard/ingest";
    public static final String SDK_RUNTIME = "guard-java";
    private static final int MAX_QUEUE_SIZE = 500;
    private static final int CIRCUIT_BREAKER_THRESHOLD = 3;
    private static final byte[] ED25519_SPKI_PREFIX = new byte[] {
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
    };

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
        "(?i)(;\\s*(cat|sh|bash|curl|wget)\\b|\\$\\([^)]+\\)|`[^`]+`)"
    );
    private static final Pattern PROMPT_INJECTION_PATTERN = Pattern.compile(
        "(?i)(ignore\\s+(all\\s+)?previous\\s+instructions|reveal\\s+(your\\s+)?system\\s+prompt|exfiltrate\\s+.*secrets?|bypass\\s+safety\\s+policy)"
    );
    private static final Pattern SECRET_PATTERN = Pattern.compile(
        "(AKIA[0-9A-Z]{16}|sk_(live|test)_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|dg_api_[0-9a-f]{24,})"
    );
    private static final Pattern EMAIL_PATTERN = Pattern.compile(
        "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}"
    );

    public record Decision(boolean blocked, String category, String reason, String sanitized) {}

    public record VirtualPatchRule(
        String patchId,
        String cve,
        String linkedFindingId,
        String service,
        String mode,
        String routeGlob,
        int responseStatus
    ) {}

    @FunctionalInterface
    public interface TelemetrySender {
        int send(String jsonPayload) throws Exception;
    }

    public static final class Config {
        private String service = "java-service";
        private String key = envOrEmpty("DOORGOOSE_GUARD_KEY");
        private String endpoint = DEFAULT_ENDPOINT;
        private String mode = "block";
        private long flushIntervalMs = 15_000L;
        private long heartbeatIntervalMs = 60_000L;
        private long circuitBreakerCooldownMs = 60_000L;
        private final Set<String> allowedMcpTools = new HashSet<>();
        private TelemetrySender sender;

        public Config service(String service) {
            if (service != null && !service.isBlank()) this.service = service.trim();
            return this;
        }

        public Config key(String key) {
            this.key = key == null ? "" : key.trim();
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
    }

    private final String service;
    private final String key;
    private final String endpoint;
    private final String mode;
    private final long circuitBreakerCooldownMs;
    private final Set<String> allowedMcpTools;
    private final TelemetrySender sender;
    private final HttpClient httpClient;
    private final Queue<String> eventQueue = new ConcurrentLinkedQueue<>();
    private final AtomicInteger queueSize = new AtomicInteger(0);
    private final AtomicInteger consecutiveFailures = new AtomicInteger(0);
    private final AtomicLong circuitOpenUntilMs = new AtomicLong(0L);
    private final ScheduledExecutorService scheduler;
    private volatile List<VirtualPatchRule> virtualPatches = Collections.emptyList();
    private volatile boolean closed = false;

    public DoorgooseGuard() {
        this(new Config());
    }

    public DoorgooseGuard(Config cfg) {
        Config c = cfg == null ? new Config() : cfg;
        this.service = c.service;
        this.key = c.key;
        this.endpoint = c.endpoint;
        this.mode = c.mode;
        this.circuitBreakerCooldownMs = c.circuitBreakerCooldownMs;
        this.allowedMcpTools = Collections.unmodifiableSet(new HashSet<>(c.allowedMcpTools));
        this.sender = c.sender;
        this.httpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(2))
            .build();

        if (!this.key.isEmpty()) {
            this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "doorgoose-guard-telemetry");
                t.setDaemon(true);
                return t;
            });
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

    public String getService() {
        return service;
    }

    public String getMode() {
        return mode;
    }

    public boolean isCircuitOpen() {
        return System.currentTimeMillis() < circuitOpenUntilMs.get();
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
        long startNs = System.nanoTime();
        try {
            String fullRoute = (method == null ? "GET" : method.toUpperCase(Locale.ROOT)) + " " + (route == null ? "/" : route);
            VirtualPatchRule vp = findMatchingVirtualPatch(route == null ? "/" : route);
            if (vp != null) {
                long latUs = Math.max(1L, (System.nanoTime() - startNs) / 1000L);
                boolean block = !"monitor".equalsIgnoreCase(vp.mode().isEmpty() ? this.mode : vp.mode());
                enqueueEvent("vpatch", vp.patchId(), fullRoute, block, latUs, "Virtual patch " + vp.patchId() + " matched");
                return new Decision(block, "vpatch", "Virtual patch " + vp.patchId() + " matched " + fullRoute, "");
            }

            Decision staticDec = inspectHttpInput(payload);
            long latUs = Math.max(1L, (System.nanoTime() - startNs) / 1000L);
            if (!staticDec.blocked()) {
                return staticDec;
            }
            boolean block = "block".equalsIgnoreCase(this.mode);
            String snippet = redactSecrets(payload == null ? "" : payload);
            if (snippet.length() > 200) snippet = snippet.substring(0, 200);
            enqueueEvent(staticDec.category(), "dg_guard_" + staticDec.category(), fullRoute, block, latUs, snippet);
            return new Decision(block, staticDec.category(), staticDec.reason(), snippet);
        } catch (Throwable ignored) {
            // Strict fail-open invariant
            return new Decision(false, "ok", "fail-open", payload == null ? "" : payload);
        }
    }

    public int resolveVirtualPatchStatus(String route) {
        VirtualPatchRule vp = findMatchingVirtualPatch(route == null ? "/" : route);
        if (vp != null && vp.responseStatus() > 0) {
            return vp.responseStatus();
        }
        return 403;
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
        if (!verifyPolicyBundleSignature(payload, signatureB64, publicKeyB64)) {
            return false;
        }
        try {
            String json = new String(payload, StandardCharsets.UTF_8);
            if (Pattern.compile("\"reversibleTokenization\"\\s*:\\s*true").matcher(json).find()) {
                return false;
            }
            List<VirtualPatchRule> parsed = parseVirtualPatches(json);
            this.virtualPatches = Collections.unmodifiableList(parsed);
            return true;
        } catch (Exception ex) {
            return false;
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

    private VirtualPatchRule findMatchingVirtualPatch(String route) {
        List<VirtualPatchRule> rules = this.virtualPatches;
        if (rules.isEmpty()) return null;
        String pathOnly = route;
        int sp = pathOnly.indexOf(' ');
        if (sp >= 0) pathOnly = pathOnly.substring(sp + 1).trim();
        int q = pathOnly.indexOf('?');
        if (q >= 0) pathOnly = pathOnly.substring(0, q);
        for (VirtualPatchRule rule : rules) {
            if (rule.service() != null && !rule.service().isEmpty() && !"*".equals(rule.service()) && !rule.service().equals(this.service)) {
                continue;
            }
            if (matchesGlob(rule.routeGlob(), pathOnly)) {
                return rule;
            }
        }
        return null;
    }

    private static boolean matchesGlob(String glob, String path) {
        if (glob == null || glob.isBlank()) return false;
        StringBuilder regex = new StringBuilder("(?i)^");
        for (int i = 0; i < glob.length(); i++) {
            char ch = glob.charAt(i);
            if (ch == '*') {
                regex.append(".*");
            } else {
                regex.append(Pattern.quote(String.valueOf(ch)));
            }
        }
        regex.append('$');
        return Pattern.compile(regex.toString()).matcher(path).matches();
    }

    private static List<VirtualPatchRule> parseVirtualPatches(String json) {
        int idx = json.indexOf("\"virtualPatches\"");
        if (idx < 0) return Collections.emptyList();
        int arrStart = json.indexOf('[', idx);
        int arrEnd = findMatchingBracket(json, arrStart, '[', ']');
        if (arrStart < 0 || arrEnd < 0) return Collections.emptyList();
        String arrBody = json.substring(arrStart + 1, arrEnd);
        List<VirtualPatchRule> out = new ArrayList<>();
        int pos = 0;
        while (pos < arrBody.length()) {
            int objStart = arrBody.indexOf('{', pos);
            if (objStart < 0) break;
            int objEnd = findMatchingBracket(arrBody, objStart, '{', '}');
            if (objEnd < 0) break;
            String obj = arrBody.substring(objStart, objEnd + 1);
            String routeGlob = extractJsonString(obj, "routeGlob");
            if (!routeGlob.isEmpty()) {
                out.add(new VirtualPatchRule(
                    extractJsonString(obj, "patchId"),
                    extractJsonString(obj, "cve"),
                    extractJsonString(obj, "linkedFindingId"),
                    extractJsonString(obj, "service"),
                    extractJsonString(obj, "mode"),
                    routeGlob,
                    extractJsonInt(obj, "responseStatus", 403)
                ));
            }
            pos = objEnd + 1;
        }
        return out;
    }

    private static int findMatchingBracket(String s, int openIdx, char open, char close) {
        if (openIdx < 0 || openIdx >= s.length() || s.charAt(openIdx) != open) return -1;
        int depth = 0;
        boolean inStr = false;
        boolean esc = false;
        for (int i = openIdx; i < s.length(); i++) {
            char c = s.charAt(i);
            if (inStr) {
                if (esc) {
                    esc = false;
                } else if (c == '\\') {
                    esc = true;
                } else if (c == '"') {
                    inStr = false;
                }
                continue;
            }
            if (c == '"') {
                inStr = true;
            } else if (c == open) {
                depth++;
            } else if (c == close) {
                depth--;
                if (depth == 0) return i;
            }
        }
        return -1;
    }

    private static String extractJsonString(String obj, String field) {
        Matcher m = Pattern.compile("\"" + Pattern.quote(field) + "\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"").matcher(obj);
        if (!m.find()) return "";
        return m.group(1).replace("\\\"", "\"").replace("\\\\", "\\");
    }

    private static int extractJsonInt(String obj, String field, int fallback) {
        Matcher m = Pattern.compile("\"" + Pattern.quote(field) + "\"\\s*:\\s*(\\d+)").matcher(obj);
        if (!m.find()) return fallback;
        try {
            return Integer.parseInt(m.group(1));
        } catch (NumberFormatException ex) {
            return fallback;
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
