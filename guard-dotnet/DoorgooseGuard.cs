// Doorgoose Guard SDK for .NET 8+ / ASP.NET Core (Apache-2.0)
// Sub-millisecond fail-open in-app RASP (SQLi, Path Traversal, XSS, SSRF with DNS resolution, CmdI),
// Ed25519 PolicyBundle verification + workspace protection rules (with GET /api/v1/guard/bundle
// polling, ETag/If-None-Match, configured public key only), AI/LLM prompt-injection & PII redaction,
// MCP tool allowlists, Channel<T>-batched async telemetry + 60s heartbeats, and fail-open circuit breaker.

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Threading.Channels;

namespace Doorgoose.Guard;

public sealed class GuardOptions
{
    public const string DefaultEndpoint = "https://app.doorgoose.com/api/v1/guard/ingest";

    public string Service { get; set; } = "dotnet-service";
    public string Key { get; set; } = Environment.GetEnvironmentVariable("DOORGOOSE_GUARD_KEY") ?? string.Empty;
    public string PublicKey { get; set; } = Environment.GetEnvironmentVariable("DOORGOOSE_GUARD_PUBLIC_KEY") ?? string.Empty;
    public string WorkspaceId { get; set; } = string.Empty; // blank means no workspace check
    public string StateDir { get; set; } = Environment.GetEnvironmentVariable("DOORGOOSE_GUARD_STATE_DIR") ?? string.Empty;
    public string Endpoint { get; set; } = DefaultEndpoint;
    public string Mode { get; set; } = "block"; // "block" | "monitor"
    public HashSet<string> AllowedMcpTools { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public TimeSpan HttpTimeout { get; set; } = TimeSpan.FromSeconds(2);
    public TimeSpan FlushInterval { get; set; } = TimeSpan.FromSeconds(15);
    public TimeSpan HeartbeatInterval { get; set; } = TimeSpan.FromSeconds(60);
    public TimeSpan BundleRefreshInterval { get; set; } = TimeSpan.FromSeconds(60);
    public TimeSpan BundleTimeout { get; set; } = TimeSpan.FromSeconds(5);
    public TimeSpan BundleJitterMax { get; set; } = TimeSpan.FromSeconds(5);
    public int MaxInspectBytes { get; set; } = 16384;
    public TimeSpan CircuitBreakerCooldown { get; set; } = TimeSpan.FromSeconds(60);
    public Func<string, IPAddress[]>? DnsResolver { get; set; }
    public Func<string, CancellationToken, Task<int>>? TelemetrySender { get; set; }
    public Func<string, string, string, CancellationToken, Task<(int StatusCode, string? ETag, byte[] Body)>>? BundleFetcher { get; set; }
}

public sealed record GuardDecision(
    bool Allowed,
    string Category,
    string RedactedText,
    long EvalLatencyUs,
    string RuleId = "",
    int ResponseStatus = 403
);

public sealed record VirtualPatchRule(
    [property: JsonPropertyName("patchId")] string PatchId,
    [property: JsonPropertyName("cve")] string? Cve,
    [property: JsonPropertyName("linkedFindingId")] string? LinkedFindingId,
    [property: JsonPropertyName("service")] string? Service,
    [property: JsonPropertyName("mode")] string? Mode,
    [property: JsonPropertyName("routeGlob")] string RouteGlob,
    [property: JsonPropertyName("responseStatus")] int ResponseStatus = 403,
    [property: JsonPropertyName("method")] string? Method = null,
    [property: JsonPropertyName("target")] string? Target = null,
    [property: JsonPropertyName("pattern")] string? Pattern = null
);

public sealed record AiMcpPolicy(
    [property: JsonPropertyName("mode")] string? Mode = null,
    [property: JsonPropertyName("reversibleTokenization")] bool ReversibleTokenization = false,
    [property: JsonPropertyName("allowedTools")] List<string>? AllowedTools = null,
    [property: JsonPropertyName("deniedTools")] List<string>? DeniedTools = null
);

public sealed record PolicyBundle(
    [property: JsonPropertyName("bundleVersion")] string? BundleVersion = null,
    [property: JsonPropertyName("revision")] int Revision = 0,
    [property: JsonPropertyName("workspaceId")] string? WorkspaceId = null,
    [property: JsonPropertyName("globalMode")] string? GlobalMode = null,
    [property: JsonPropertyName("failMode")] string? FailMode = null,
    [property: JsonPropertyName("virtualPatches")] List<VirtualPatchRule>? VirtualPatches = null,
    [property: JsonPropertyName("aiMcpGuardrails")] AiMcpPolicy? AiMcpGuardrails = null,
    [property: JsonPropertyName("ed25519SigB64")] string? Ed25519SigB64 = null
);

public sealed record GuardTelemetryEvent(
    [property: JsonPropertyName("service")] string Service,
    [property: JsonPropertyName("sdk_runtime")] string SdkRuntime,
    [property: JsonPropertyName("mode")] string Mode,
    [property: JsonPropertyName("category")] string Category,
    [property: JsonPropertyName("symbol_or_route")] string SymbolOrRoute,
    [property: JsonPropertyName("sink_taint_hits")] ulong SinkTaintHits,
    [property: JsonPropertyName("symbol_executions")] ulong SymbolExecutions,
    [property: JsonPropertyName("blocked")] bool Blocked,
    [property: JsonPropertyName("eval_latency_us")] int EvalLatencyUs,
    [property: JsonPropertyName("redacted_snippet")] string RedactedSnippet,
    [property: JsonPropertyName("rule_id")] string? RuleId = null,
    [property: JsonPropertyName("finding_id")] string? FindingId = null
);

public sealed class GuardHttpContext
{
    public string Method { get; set; } = "GET";
    public string Path { get; set; } = "/";
    public string QueryString { get; set; } = string.Empty;
    public Dictionary<string, string> Headers { get; } = new(StringComparer.OrdinalIgnoreCase);
    public string Body { get; set; } = string.Empty;
    public int StatusCode { get; set; } = 200;
    public Dictionary<string, string> ResponseHeaders { get; } = new(StringComparer.OrdinalIgnoreCase);
    public string ResponseBody { get; set; } = string.Empty;
}

/// <summary>
/// Zero-dependency HTTP middleware wrapper for ASP.NET Core / generic .NET HTTP pipelines.
/// </summary>
public sealed class DoorgooseGuardMiddleware
{
    private const int MaxBodyContentLength = 65536;
    private readonly DoorgooseGuard _guard;
    private readonly Func<GuardHttpContext, Task> _next;

    public DoorgooseGuardMiddleware(DoorgooseGuard guard, Func<GuardHttpContext, Task> next)
    {
        _guard = guard;
        _next = next;
    }

    private static bool IsInspectableBodyContentType(string ct)
    {
        var lower = ct.ToLowerInvariant();
        return lower.Contains("application/json", StringComparison.Ordinal)
            || lower.Contains("application/x-www-form-urlencoded", StringComparison.Ordinal)
            || lower.Contains("text/plain", StringComparison.Ordinal);
    }

    public async Task InvokeAsync(GuardHttpContext context)
    {
        GuardDecision? blocked = null;
        try
        {
            var method = (context.Method ?? "GET").Trim().ToUpperInvariant();
            var cleanQuery = (context.QueryString ?? string.Empty).TrimStart('?');
            var rawTarget = string.IsNullOrEmpty(cleanQuery)
                ? context.Path
                : $"{context.Path}?{cleanQuery}";
            var decoded = DoorgooseGuard.LenientPercentDecode(rawTarget);
            var headersText = context.Headers.Count > 0
                ? string.Join('\n', context.Headers.Select(kv => $"{kv.Key}: {kv.Value}"))
                : string.Empty;
            var dec = _guard.InspectRequest(method, context.Path, $"{rawTarget} {decoded}", cleanQuery, headersText, null, false);
            var bodyIsInspectable = dec.Allowed
                && (method == "POST" || method == "PUT" || method == "PATCH")
                && !string.IsNullOrEmpty(context.Body)
                && context.Headers.TryGetValue("Content-Type", out var ct)
                && IsInspectableBodyContentType(ct);
            var bodyLength = context.Headers.TryGetValue("Content-Length", out var clStr) && long.TryParse(clStr, out var cl)
                ? cl
                : context.Body.Length;
            // Signed rules see the whole body. The built-in checks see the start of a small one.
            if (bodyIsInspectable && _guard.HasBodyRules)
            {
                dec = _guard.InspectBodyRules(method, context.Path, cleanQuery, headersText, context.Body);
            }
            if (bodyIsInspectable && dec.Allowed && bodyLength <= MaxBodyContentLength)
            {
                var maxBytes = _guard.MaxInspectBytes;
                var bodySnippet = context.Body.Length > maxBytes ? context.Body[..maxBytes] : context.Body;
                dec = _guard.InspectRequest(method, context.Path, $"{bodySnippet} {DoorgooseGuard.LenientPercentDecode(bodySnippet)}", cleanQuery, headersText, null, true);
            }
            if (!dec.Allowed)
            {
                blocked = dec;
            }
        }
        catch
        {
            // Strict fail-open invariant.
        }

        if (blocked is not null)
        {
            context.StatusCode = DoorgooseGuard.ToRuleStatus(blocked.ResponseStatus);
            context.ResponseHeaders["Content-Type"] = "application/json";
            context.ResponseBody = JsonSerializer.Serialize(new
            {
                error = "blocked_by_doorgoose_guard",
                category = blocked.Category,
                ruleId = blocked.RuleId,
                service = _guard.Service,
            });
            return;
        }

        await _next(context).ConfigureAwait(false);
    }
}

internal static class Ed25519Verifier
{
    private static readonly BigInteger P = (BigInteger.One << 255) - 19;
    private static readonly BigInteger L = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493");
    private static readonly BigInteger D = Mod(-121665 * ModInv(121666, P), P);
    private static readonly BigInteger I = BigInteger.ModPow(2, (P - 1) >> 2, P);
    private static readonly (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) BasePoint = BuildBasePoint();

    private static (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) BuildBasePoint()
    {
        var by = Mod(4 * ModInv(5, P), P);
        var bx = RecoverX(by, 0) ?? BigInteger.Zero;
        return (bx, by, BigInteger.One, Mod(bx * by, P));
    }

    private static BigInteger Mod(BigInteger a, BigInteger m)
    {
        var r = a % m;
        return r.Sign < 0 ? r + m : r;
    }

    private static BigInteger ModInv(BigInteger a, BigInteger m) => BigInteger.ModPow(Mod(a, m), m - 2, m);

    private static BigInteger? RecoverX(BigInteger y, int sign)
    {
        if (y >= P) return null;
        var y2 = Mod(y * y, P);
        var u = Mod(y2 - 1, P);
        var v = Mod(D * y2 + 1, P);
        var v3 = Mod(v * v * v, P);
        var v7 = Mod(v3 * v3 * v, P);
        var x = Mod(u * v3 * BigInteger.ModPow(Mod(u * v7, P), (P - 5) >> 3, P), P);
        if (Mod(v * x * x, P) != u)
        {
            x = Mod(x * I, P);
            if (Mod(v * x * x, P) != u) return null;
        }
        if (x.IsZero && sign == 1) return null;
        if ((x.IsEven ? 0 : 1) != sign) x = P - x;
        return x;
    }

    private static (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T)? DecodePoint(ReadOnlySpan<byte> raw)
    {
        if (raw.Length != 32) return null;
        var copy = raw.ToArray();
        var sign = (copy[31] >> 7) & 1;
        copy[31] &= 0x7F;
        var y = new BigInteger(copy, isUnsigned: true, isBigEndian: false);
        var x = RecoverX(y, sign);
        if (x is null) return null;
        return (x.Value, y, BigInteger.One, Mod(x.Value * y, P));
    }

    private static (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) PointAdd(
        (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) p1,
        (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) p2)
    {
        var a = Mod((p1.Y - p1.X) * (p2.Y - p2.X), P);
        var b = Mod((p1.Y + p1.X) * (p2.Y + p2.X), P);
        var c = Mod(2 * D * p1.T * p2.T, P);
        var d = Mod(2 * p1.Z * p2.Z, P);
        var e = Mod(b - a, P);
        var f = Mod(d - c, P);
        var g = Mod(d + c, P);
        var h = Mod(b + a, P);
        return (Mod(e * f, P), Mod(g * h, P), Mod(f * g, P), Mod(e * h, P));
    }

    private static (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) ScalarMult(
        BigInteger s,
        (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) pt)
    {
        var res = (X: BigInteger.Zero, Y: BigInteger.One, Z: BigInteger.One, T: BigInteger.Zero);
        var cur = pt;
        while (s > 0)
        {
            if (!s.IsEven) res = PointAdd(res, cur);
            cur = PointAdd(cur, cur);
            s >>= 1;
        }
        return res;
    }

    public static bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
    {
        if (signature.Length != 64) return false;
        if (publicKey.Length == 44) publicKey = publicKey.Slice(12, 32);
        if (publicKey.Length != 32) return false;

        var rBytes = signature.Slice(0, 32);
        var sInt = new BigInteger(signature.Slice(32, 32), isUnsigned: true, isBigEndian: false);
        if (sInt >= L) return false;

        var rPt = DecodePoint(rBytes);
        var aPt = DecodePoint(publicKey);
        if (rPt is null || aPt is null) return false;

        var digestInput = new byte[64 + message.Length];
        rBytes.CopyTo(digestInput.AsSpan(0, 32));
        publicKey.CopyTo(digestInput.AsSpan(32, 32));
        message.CopyTo(digestInput.AsSpan(64));

        var hash = SHA512.HashData(digestInput);
        var h = Mod(new BigInteger(hash, isUnsigned: true, isBigEndian: false), L);

        var lhs = ScalarMult(sInt, BasePoint);
        var rhs = PointAdd(rPt.Value, ScalarMult(h, aPt.Value));

        return Mod(lhs.X * rhs.Z - rhs.X * lhs.Z, P).IsZero
            && Mod(lhs.Y * rhs.Z - rhs.Y * lhs.Z, P).IsZero;
    }
}

public sealed class DoorgooseGuard : IDisposable
{
    private const int CircuitBreakerThreshold = 3;
    private const int MaxRulePatternLength = 128;
    private const int MaxRulePathLength = 200;
    private const int MaxRuleWildcards = 4;
    private const int MaxBundleResponseBytes = 4 * 1024 * 1024;
    private const int MaxStateFileBytes = 64 * 1024;
    private static readonly byte[] Ed25519SpkiPrefix = { 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00 };
    private static readonly JsonSerializerOptions StateFileKeyJsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };
    private static readonly ConcurrentDictionary<string, object> StatePathLocks = new(StringComparer.Ordinal);

    private sealed record PersistedRevisionState(long? Revision, double? PublishedAtMs);

    private static readonly Regex SqliRegex = new(
        @"(\bunion\s+(?:all\s+)?select\b|\bor\s+1\s*=\s*1\b|;\s*drop\s+table\b|'\s*or\s*'1'\s*=\s*'1)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(50)
    );
    private static readonly Regex PathTraversalRegex = new(
        @"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|%2e%2e%2f)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(50)
    );
    private static readonly Regex XssRegex = new(
        @"(<\s*script\b[^<>]*>|(?:^|[\s""'=?:])javascript:\s*[a-z_$]|<\s*(?:img|svg|iframe|body|details)\b[^<>]*\bon(?:error|load|focus|toggle|mouseover)\s*=)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(50)
    );
    private static readonly Regex CmdInjRegex = new(
        @"(;\s*(cat|sh|bash|curl|wget)\b|\$\([^)\n]{1,80}\)|`[^`\n]{1,80}`)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(50)
    );
    private static readonly Regex PromptInjectionRegex = new(
        @"(ignore\s+(?:all\s+)?previous\s+instructions|reveal\s+(?:your\s+)?system\s+prompt|bypass\s+safety\s+policy|exfiltrate\s+secrets)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(50)
    );
    private static readonly Regex AwsKeyRegex = new(@"AKIA[0-9A-Z]{16}", RegexOptions.Compiled);
    private static readonly Regex StripeKeyRegex = new(@"sk_(live|test)_[A-Za-z0-9]{16,}", RegexOptions.Compiled);

    static DoorgooseGuard()
    {
        foreach (var (pattern, sample) in new[]
        {
            (SqliRegex, "1 union select 1"),
            (PathTraversalRegex, "../etc/passwd"),
            (XssRegex, "<script>"),
            (CmdInjRegex, "; cat"),
            (PromptInjectionRegex, "ignore previous instructions"),
        })
        {
            try { pattern.IsMatch(sample); }
            catch (RegexMatchTimeoutException) { }
        }
    }

    private readonly GuardOptions _options;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly Channel<GuardTelemetryEvent> _channel;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task? _workerTask;
    private readonly object _bundleLock = new();
    private readonly string _configuredPublicKey;
    private readonly string _stateDir;
    private readonly HashSet<string> _stateWarnedKeys = new(StringComparer.Ordinal);
    private string _bundleETag = string.Empty;
    private bool _hasBundle;
    private long? _bundleRevision;
    private double? _bundlePublishedAtMs;
    private volatile List<VirtualPatchRule> _virtualPatches = new();
    private int _consecutiveFailures;
    private long _circuitOpenUntilTicks;
    private int _disposed;
    private int _warnedNoPublicKey;
    private long _notFullyCheckedRequests;

    public string Service => _options.Service;

    public int MaxInspectBytes => Math.Max(512, _options.MaxInspectBytes);

    /// <summary>Text size that rules see per request. Longer bodies are cut to two parts.</summary>
    public int RuleInspectLimitBytes => Math.Max(1048576, MaxInspectBytes);

    /// <summary>Count of requests whose text was longer than the rule limit, so not fully checked.</summary>
    public long NotFullyCheckedRequests => Interlocked.Read(ref _notFullyCheckedRequests);

    /// <summary>True when at least one active rule targets the body.</summary>
    internal bool HasBodyRules => _virtualPatches.Any(r => string.Equals((r.Target ?? "path").Trim(), "body", StringComparison.OrdinalIgnoreCase));

    /// <summary>A rule status is used only from 400 to 599. Any other value becomes 403.</summary>
    internal static int ToRuleStatus(int status) => status >= 400 && status <= 599 ? status : 403;

    public bool IsCircuitOpen => DateTimeOffset.UtcNow.UtcTicks < Volatile.Read(ref _circuitOpenUntilTicks);

    public DoorgooseGuard(GuardOptions? options = null, HttpClient? httpClient = null)
    {
        _options = options ?? new GuardOptions();
        _notFullyCheckedRequests = 0;
        _configuredPublicKey = (_options.PublicKey ?? string.Empty).Trim();
        _stateDir = (_options.StateDir ?? string.Empty).Trim();
        _ownsHttp = httpClient is null;
        var baseTimeout = _options.BundleTimeout > _options.HttpTimeout ? _options.BundleTimeout : _options.HttpTimeout;
        // Redirects are not followed, so the key header never goes to another host.
        _http = httpClient ?? new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = baseTimeout };
        _channel = Channel.CreateBounded<GuardTelemetryEvent>(new BoundedChannelOptions(500)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false,
        });

        if (!string.IsNullOrWhiteSpace(_options.Key))
        {
            _workerTask = Task.Run(() => RunTelemetryLoopAsync(_cts.Token));
        }
    }

    private bool ShouldPollBundle()
    {
        if (string.IsNullOrWhiteSpace(_options.Key) || _options.BundleRefreshInterval <= TimeSpan.Zero)
        {
            return false;
        }
        if (_options.TelemetrySender is not null
            && _options.BundleFetcher is null
            && string.Equals(_options.Endpoint.Trim().TrimEnd('/'), GuardOptions.DefaultEndpoint, StringComparison.Ordinal))
        {
            return false;
        }
        return true;
    }

    public static string BundleUrlFromEndpoint(string endpoint)
    {
        var clean = string.IsNullOrWhiteSpace(endpoint) ? GuardOptions.DefaultEndpoint : endpoint.Trim().TrimEnd('/');
        if (clean.EndsWith("/api/v1/guard/ingest", StringComparison.Ordinal))
        {
            return clean[..^"/api/v1/guard/ingest".Length] + "/api/v1/guard/bundle";
        }
        if (clean.EndsWith("/api/v1/guard/bundle", StringComparison.Ordinal))
        {
            return clean;
        }
        return clean + "/api/v1/guard/bundle";
    }

    public async Task<bool> RefreshBundleAsync(CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(_options.Key))
        {
            return false;
        }
        if (string.IsNullOrEmpty(_configuredPublicKey))
        {
            if (System.Threading.Interlocked.Exchange(ref _warnedNoPublicKey, 1) == 0)
            {
                Console.Error.WriteLine("[doorgoose-guard] no public key configured, so signed rule sets from the server are not applied");
            }
            return false;
        }
        var url = BundleUrlFromEndpoint(_options.Endpoint);
        string etag;
        lock (_bundleLock)
        {
            etag = _bundleETag;
        }

        var timeout = _options.BundleTimeout > TimeSpan.Zero ? _options.BundleTimeout : TimeSpan.FromSeconds(5);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linkedCts.CancelAfter(timeout);

        try
        {
            int statusCode;
            string? respEtag = null;
            byte[] rawBody;

            if (_options.BundleFetcher is not null)
            {
                (statusCode, respEtag, rawBody) = await _options.BundleFetcher(url, _options.Key, etag, linkedCts.Token).ConfigureAwait(false);
            }
            else
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                req.Headers.TryAddWithoutValidation("X-Doorgoose-Guard-Key", _options.Key);
                if (!string.IsNullOrEmpty(etag))
                {
                    req.Headers.TryAddWithoutValidation("If-None-Match", etag);
                }
                using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, linkedCts.Token).ConfigureAwait(false);
                statusCode = (int)resp.StatusCode;
                if (resp.Headers.ETag is not null)
                {
                    respEtag = resp.Headers.ETag.ToString();
                }
                else if (resp.Headers.TryGetValues("ETag", out var etagVals))
                {
                    respEtag = etagVals.FirstOrDefault();
                }
                rawBody = statusCode == 200
                    ? await ReadBodyUpToAsync(resp.Content, MaxBundleResponseBytes, linkedCts.Token).ConfigureAwait(false) ?? Array.Empty<byte>()
                    : Array.Empty<byte>();
            }

            if (statusCode == 304)
            {
                return true;
            }
            if (statusCode != 200 || rawBody.Length == 0 || rawBody.Length > MaxBundleResponseBytes)
            {
                return false;
            }

            using var doc = JsonDocument.Parse(rawBody);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return false;
            }
            var payloadB64 = doc.RootElement.TryGetProperty("payload", out var pEl) && pEl.ValueKind == JsonValueKind.String
                ? (pEl.GetString() ?? string.Empty).Trim()
                : string.Empty;
            var sigB64 = doc.RootElement.TryGetProperty("signature", out var sEl) && sEl.ValueKind == JsonValueKind.String
                ? (sEl.GetString() ?? string.Empty).Trim()
                : string.Empty;

            if (string.IsNullOrEmpty(payloadB64) || string.IsNullOrEmpty(sigB64))
            {
                return false;
            }
            var payloadBytes = Convert.FromBase64String(payloadB64);
            if (payloadBytes.Length == 0)
            {
                return false;
            }

            return ApplyVerifiedBundle(payloadBytes, sigB64, _configuredPublicKey, respEtag?.Trim() ?? string.Empty);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Reads a response body in pieces. Returns null when it is longer than maxBytes.</summary>
    private static async Task<byte[]?> ReadBodyUpToAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var buffer = new System.IO.MemoryStream();
        var chunk = new byte[8192];
        int read;
        while ((read = await stream.ReadAsync(chunk.AsMemory(0, chunk.Length), ct).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > maxBytes)
            {
                return null;
            }
            buffer.Write(chunk, 0, read);
        }
        return buffer.ToArray();
    }

    public static bool VerifyPolicyBundleSignature(ReadOnlySpan<byte> payloadBytes, string signatureB64, string publicKeyB64)
    {
        try
        {
            var sig = Convert.FromBase64String(signatureB64.Trim());
            var pub = Convert.FromBase64String(publicKeyB64.Trim());
            return Ed25519Verifier.Verify(payloadBytes, sig, pub);
        }
        catch
        {
            return false;
        }
    }

    public bool ApplyPolicyBundle(ReadOnlySpan<byte> payloadBytes, string signatureB64, string publicKeyB64)
    {
        return ApplyVerifiedBundle(payloadBytes, signatureB64, publicKeyB64, newETag: string.Empty);
    }

    private bool ApplyVerifiedBundle(
        ReadOnlySpan<byte> payloadBytes,
        string signatureB64,
        string publicKeyB64,
        string newETag)
    {
        if (!VerifyPolicyBundleSignature(payloadBytes, signatureB64, publicKeyB64))
        {
            return false;
        }
        try
        {
            using var doc = JsonDocument.Parse(payloadBytes.ToArray());
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return false;
            }
            if (doc.RootElement.TryGetProperty("aiMcpGuardrails", out var aiEl)
                && aiEl.ValueKind == JsonValueKind.Object
                && aiEl.TryGetProperty("reversibleTokenization", out var rtEl)
                && rtEl.ValueKind == JsonValueKind.True)
            {
                return false;
            }

            long? incomingRev = null;
            if (doc.RootElement.TryGetProperty("revision", out var revEl) && revEl.ValueKind == JsonValueKind.Number)
            {
                if (revEl.TryGetInt64(out var revVal))
                {
                    if (revVal < 0)
                    {
                        return false;
                    }
                    incomingRev = revVal;
                }
                else if (revEl.TryGetDouble(out var revDouble) && revDouble < 0)
                {
                    return false;
                }
            }

            long? incomingPubMs = null;
            var publishedAtRaw = GetOptionalString(doc.RootElement, "publishedAt");
            if (!string.IsNullOrWhiteSpace(publishedAtRaw)
                && DateTimeOffset.TryParse(
                    publishedAtRaw,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out var parsedDto))
            {
                var ms = parsedDto.ToUnixTimeMilliseconds();
                if (ms >= 0)
                {
                    incomingPubMs = ms;
                }
            }
            double? incomingPubDouble = incomingPubMs.HasValue ? (double)incomingPubMs.Value : null;

            var workspaceId = (GetOptionalString(doc.RootElement, "workspaceId") ?? string.Empty).Trim();
            var expectedWorkspace = (_options.WorkspaceId ?? string.Empty).Trim();
            if (expectedWorkspace.Length > 0 && !string.Equals(workspaceId, expectedWorkspace, StringComparison.Ordinal))
            {
                return false;
            }
            var rules = new List<VirtualPatchRule>();
            if (doc.RootElement.TryGetProperty("virtualPatches", out var vpEl) && vpEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in vpEl.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object) continue;
                    if (!item.TryGetProperty("routeGlob", out var globEl) || globEl.ValueKind != JsonValueKind.String) continue;
                    var routeGlob = (globEl.GetString() ?? string.Empty).Trim();
                    if (routeGlob.Length == 0) continue;

                    var patchId = item.TryGetProperty("patchId", out var pidEl) && pidEl.ValueKind == JsonValueKind.String && !string.IsNullOrEmpty(pidEl.GetString())
                        ? pidEl.GetString()!
                        : "dg_guard_vpatch";
                    var status = item.TryGetProperty("responseStatus", out var stEl) && stEl.ValueKind == JsonValueKind.Number
                        ? stEl.GetInt32()
                        : 403;
                    status = ToRuleStatus(status);

                    rules.Add(new VirtualPatchRule(
                        PatchId: patchId,
                        Cve: GetOptionalString(item, "cve"),
                        LinkedFindingId: GetOptionalString(item, "linkedFindingId"),
                        Service: GetOptionalString(item, "service"),
                        Mode: GetOptionalString(item, "mode")?.Trim().ToLowerInvariant(),
                        RouteGlob: routeGlob,
                        ResponseStatus: status,
                        Method: GetOptionalString(item, "method")?.Trim(),
                        Target: GetOptionalString(item, "target")?.Trim().ToLowerInvariant(),
                        Pattern: GetOptionalString(item, "pattern")?.Trim()
                    ));
                }
            }

            lock (_bundleLock)
            {
                if (_hasBundle && IsBundleOlderThan(incomingRev, incomingPubDouble, _bundleRevision, _bundlePublishedAtMs))
                {
                    return false;
                }

                if (_stateDir.Length > 0)
                {
                    var scopeWorkspace = expectedWorkspace.Length > 0
                        ? expectedWorkspace
                        : (workspaceId.Length > 0 ? workspaceId : (_options.Key ?? string.Empty).Trim());
                    var stateKey = ComputeStateFileName(scopeWorkspace, NormalizePublicKeyB64(publicKeyB64));
                    var filePath = Path.Combine(_stateDir, stateKey);
                    var pathLock = GetPathLock(filePath);
                    lock (pathLock)
                    {
                        var persisted = ReadPersistedStateFromDisk(stateKey, filePath);
                        if (persisted is not null && IsBundleOlderThan(incomingRev, incomingPubDouble, persisted.Revision, persisted.PublishedAtMs))
                        {
                            return false;
                        }
                        ActivateVerifiedBundle(rules, incomingRev, incomingPubDouble, newETag);
                        SavePersistedRevisionLocked(stateKey, filePath, incomingRev, incomingPubMs, persisted);
                    }
                }
                else
                {
                    ActivateVerifiedBundle(rules, incomingRev, incomingPubDouble, newETag);
                }
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    private void ActivateVerifiedBundle(List<VirtualPatchRule> rules, long? revision, double? publishedAtMs, string newETag)
    {
        _virtualPatches = rules;
        _hasBundle = true;
        if (revision.HasValue)
        {
            _bundleRevision = revision.Value;
        }
        if (publishedAtMs.HasValue)
        {
            _bundlePublishedAtMs = publishedAtMs.Value;
        }
        if (!string.IsNullOrEmpty(newETag))
        {
            _bundleETag = newETag;
        }
    }

    private static object GetPathLock(string filePath)
    {
        string full;
        try
        {
            full = Path.GetFullPath(filePath);
        }
        catch
        {
            full = filePath;
        }
        return StatePathLocks.GetOrAdd(full, static _ => new object());
    }

    internal static string NormalizePublicKeyB64(string publicKeyB64)
    {
        var trimmed = (publicKeyB64 ?? string.Empty).Trim();
        if (trimmed.Length == 0) return string.Empty;
        try
        {
            var pub = Convert.FromBase64String(trimmed);
            if (pub.Length == 44 && pub.AsSpan(0, Ed25519SpkiPrefix.Length).SequenceEqual(Ed25519SpkiPrefix))
            {
                return Convert.ToBase64String(pub, Ed25519SpkiPrefix.Length, 32);
            }
            return Convert.ToBase64String(pub);
        }
        catch
        {
            return trimmed;
        }
    }

    internal static string ComputeStateFileName(string scopeWorkspace, string scopePublicKey)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(new[] { "v1", scopeWorkspace, scopePublicKey }, StateFileKeyJsonOptions);
        var hash = SHA256.HashData(payload);
        return $"guard-revision-{Convert.ToHexString(hash.AsSpan(0, 16)).ToLowerInvariant()}.json";
    }

    private static bool IsBundleOlderThan(long? incomingRev, double? incomingPubMs, long? baseRev, double? basePubMs)
    {
        if (baseRev.HasValue)
        {
            if (!incomingRev.HasValue || incomingRev.Value < baseRev.Value)
            {
                return true;
            }
            if (incomingRev.Value > baseRev.Value)
            {
                return false;
            }
            return basePubMs.HasValue && incomingPubMs.HasValue && incomingPubMs.Value < basePubMs.Value;
        }
        return basePubMs.HasValue && incomingPubMs.HasValue && incomingPubMs.Value < basePubMs.Value;
    }

    private static PersistedRevisionState? TryParsePersistedRevisionText(string raw)
    {
        using var doc = JsonDocument.Parse(raw);
        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            return null;
        }
        long? revision = null;
        if (doc.RootElement.TryGetProperty("revision", out var revEl) && revEl.ValueKind != JsonValueKind.Null)
        {
            if (revEl.ValueKind != JsonValueKind.Number || !revEl.TryGetInt64(out var revVal) || revVal < 0)
            {
                return null;
            }
            revision = revVal;
        }
        double? publishedAtMs = null;
        if (doc.RootElement.TryGetProperty("publishedAtMs", out var pubEl) && pubEl.ValueKind != JsonValueKind.Null)
        {
            if (pubEl.ValueKind != JsonValueKind.Number || !pubEl.TryGetDouble(out var pubVal) || !double.IsFinite(pubVal) || pubVal < 0)
            {
                return null;
            }
            publishedAtMs = pubVal;
        }
        if (!revision.HasValue && !publishedAtMs.HasValue)
        {
            return null;
        }
        return new PersistedRevisionState(revision, publishedAtMs);
    }

    private void WarnStateOnce(string warnKey, string message)
    {
        if (!_stateWarnedKeys.Add(warnKey))
        {
            return;
        }
        try
        {
            Console.Error.WriteLine(message);
        }
        catch
        {
            // Strict fail-open invariant.
        }
    }

    private PersistedRevisionState? ReadPersistedStateFromDisk(string stateKey, string filePath)
    {
        try
        {
            var fi = new FileInfo(filePath);
            if (fi.LinkTarget is not null)
            {
                WarnStateOnce($"read:{stateKey}", $"[doorgoose-guard] ignoring symbolic link revision file in {_stateDir}");
                return null;
            }
            FileAttributes attrs;
            try
            {
                attrs = fi.Attributes;
            }
            catch (FileNotFoundException)
            {
                return null;
            }
            catch (DirectoryNotFoundException)
            {
                return null;
            }
            if ((int)attrs == -1)
            {
                return null;
            }
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                WarnStateOnce($"read:{stateKey}", $"[doorgoose-guard] ignoring symbolic link revision file in {_stateDir}");
                return null;
            }
            if (!fi.Exists || (attrs & (FileAttributes.Directory | FileAttributes.Device)) != 0 || fi.Length > MaxStateFileBytes)
            {
                WarnStateOnce($"read:{stateKey}", $"[doorgoose-guard] ignoring broken revision file in {_stateDir}");
                return null;
            }

            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            var buffer = new byte[MaxStateFileBytes + 1];
            var total = 0;
            while (total < buffer.Length)
            {
                var read = fs.Read(buffer, total, buffer.Length - total);
                if (read == 0) break;
                total += read;
            }
            if (total > MaxStateFileBytes)
            {
                WarnStateOnce($"read:{stateKey}", $"[doorgoose-guard] ignoring broken revision file in {_stateDir}");
                return null;
            }
            var parsed = TryParsePersistedRevisionText(Encoding.UTF8.GetString(buffer, 0, total));
            if (parsed is null)
            {
                WarnStateOnce($"read:{stateKey}", $"[doorgoose-guard] ignoring broken revision file in {_stateDir}");
            }
            return parsed;
        }
        catch (FileNotFoundException)
        {
            return null;
        }
        catch (DirectoryNotFoundException)
        {
            return null;
        }
        catch
        {
            WarnStateOnce($"read:{stateKey}", $"[doorgoose-guard] could not read revision file in {_stateDir}; ignoring saved state");
            return null;
        }
    }

    private void SavePersistedRevisionLocked(
        string stateKey,
        string filePath,
        long? incomingRev,
        long? incomingPubMs,
        PersistedRevisionState? prior)
    {
        if (!incomingRev.HasValue && !incomingPubMs.HasValue)
        {
            return;
        }
        double? incomingPubDouble = incomingPubMs.HasValue ? (double)incomingPubMs.Value : null;
        if (prior is not null
            && prior.Revision == incomingRev
            && (!incomingPubDouble.HasValue || (prior.PublishedAtMs.HasValue && prior.PublishedAtMs.Value >= incomingPubDouble.Value)))
        {
            return;
        }

        var randHex = Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant();
        var tmpPath = Path.Combine(_stateDir, $".{stateKey}.tmp-{Environment.ProcessId}-{randHex}");
        try
        {
            if (!OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(_stateDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
            else
            {
                Directory.CreateDirectory(_stateDir);
            }

            byte[] body;
            using (var ms = new MemoryStream())
            {
                using (var writer = new Utf8JsonWriter(ms))
                {
                    writer.WriteStartObject();
                    writer.WriteNumber("version", 1);
                    if (incomingRev.HasValue)
                    {
                        writer.WriteNumber("revision", incomingRev.Value);
                    }
                    else
                    {
                        writer.WriteNull("revision");
                    }
                    if (incomingPubMs.HasValue)
                    {
                        writer.WriteNumber("publishedAtMs", incomingPubMs.Value);
                    }
                    writer.WriteEndObject();
                }
                ms.WriteByte((byte)'\n');
                body = ms.ToArray();
            }

            var streamOptions = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
            };
            if (!OperatingSystem.IsWindows())
            {
                streamOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }
            using (var fs = new FileStream(tmpPath, streamOptions))
            {
                fs.Write(body, 0, body.Length);
                fs.Flush(flushToDisk: true);
            }
            File.Move(tmpPath, filePath, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { }
            WarnStateOnce($"write:{stateKey}", $"[doorgoose-guard] could not write revision file in {_stateDir}; continuing without saving");
        }
    }

    private static string? GetOptionalString(JsonElement obj, string prop)
    {
        return obj.TryGetProperty(prop, out var el) && el.ValueKind == JsonValueKind.String ? el.GetString() : null;
    }

    public GuardDecision InspectRequest(
        string method,
        string route,
        string payload,
        string? query = null,
        string? headers = null,
        string? body = null,
        bool onlyBodyRules = false)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            var cleanMethod = (method ?? string.Empty).Trim().ToUpperInvariant();
            var cleanRoute = route ?? "/";
            var fullRoute = string.IsNullOrEmpty(cleanMethod) ? cleanRoute : $"{cleanMethod} {cleanRoute}";

            var effectiveQuery = query;
            if (effectiveQuery is null)
            {
                var qIdx = cleanRoute.IndexOf('?');
                effectiveQuery = qIdx >= 0 ? cleanRoute[(qIdx + 1)..] : string.Empty;
            }

            var vpBlocked = EvaluateVirtualPatches(
                cleanMethod,
                RoutePathForRules(cleanRoute, query is null),
                fullRoute,
                effectiveQuery,
                headers ?? string.Empty,
                body ?? string.Empty,
                onlyBodyRules,
                sw);
            if (vpBlocked is not null)
            {
                return vpBlocked;
            }

            var decoded = LenientPercentDecode(payload);
            var inspected = $"{payload} {decoded}";
            // Checked text is capped so one request cannot make the scan run long.
            if (inspected.Length > 2 * MaxInspectBytes + 2) inspected = inspected[..(2 * MaxInspectBytes + 2)];

            string? category = null;
            if (SqliRegex.IsMatch(inspected)) category = "sqli";
            else if (PathTraversalRegex.IsMatch(inspected)) category = "path_traversal";
            else if (XssRegex.IsMatch(inspected)) category = "xss";
            else if (CmdInjRegex.IsMatch(inspected)) category = "cmdi";

            sw.Stop();
            var latencyUs = Math.Max(1, (long)(sw.Elapsed.TotalMilliseconds * 1000.0));
            if (category is null)
            {
                return new GuardDecision(true, string.Empty, string.Empty, latencyUs);
            }

            var block = string.Equals(_options.Mode, "block", StringComparison.OrdinalIgnoreCase);
            var redacted = RedactSecrets(payload);
            if (redacted.Length > 200) redacted = redacted[..200];

            EnqueueTelemetry(new GuardTelemetryEvent(
                Service: _options.Service,
                SdkRuntime: "guard-dotnet",
                Mode: "rasp",
                Category: category,
                SymbolOrRoute: fullRoute,
                SinkTaintHits: 1,
                SymbolExecutions: 1,
                Blocked: block,
                EvalLatencyUs: (int)latencyUs,
                RedactedSnippet: redacted
            ));

            return new GuardDecision(!block, category, redacted, latencyUs);
        }
        catch
        {
            // Strict fail-open invariant: RASP exceptions never disrupt application traffic.
            sw.Stop();
            return new GuardDecision(true, string.Empty, string.Empty, (long)(sw.Elapsed.TotalMilliseconds * 1000.0));
        }
    }

    public GuardDecision InspectOutboundUrl(string url, string route = "outbound")
    {
        var sw = Stopwatch.StartNew();
        try
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
            {
                sw.Stop();
                return new GuardDecision(false, "ssrf", "invalid-uri", (long)(sw.Elapsed.TotalMilliseconds * 1000.0));
            }
            var host = uri.Host.TrimEnd('.');
            var blocked = string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
                || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase)
                || host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase)
                || host.EndsWith(".local", StringComparison.OrdinalIgnoreCase)
                || string.Equals(host, "metadata.google.internal", StringComparison.OrdinalIgnoreCase)
                || string.Equals(host, "metadata.goog", StringComparison.OrdinalIgnoreCase);

            if (!blocked)
            {
                if (IPAddress.TryParse(host, out var ip))
                {
                    blocked = IsPrivateOrMetadataIp(ip);
                }
                else
                {
                    try
                    {
                        var resolved = _options.DnsResolver is not null
                            ? _options.DnsResolver(host)
                            : Dns.GetHostAddresses(host);
                        foreach (var addr in resolved)
                        {
                            if (IsPrivateOrMetadataIp(addr))
                            {
                                blocked = true;
                                break;
                            }
                        }
                    }
                    catch (SocketException)
                    {
                        // Fail-open on offline/transient DNS failures for non-internal hostnames.
                    }
                }
            }

            sw.Stop();
            var latencyUs = Math.Max(1, (long)(sw.Elapsed.TotalMilliseconds * 1000.0));
            if (!blocked)
            {
                return new GuardDecision(true, string.Empty, string.Empty, latencyUs);
            }

            var enforce = string.Equals(_options.Mode, "block", StringComparison.OrdinalIgnoreCase);
            EnqueueTelemetry(new GuardTelemetryEvent(
                Service: _options.Service,
                SdkRuntime: "guard-dotnet",
                Mode: "rasp",
                Category: "ssrf",
                SymbolOrRoute: route,
                SinkTaintHits: 1,
                SymbolExecutions: 1,
                Blocked: enforce,
                EvalLatencyUs: (int)latencyUs,
                RedactedSnippet: $"blocked-ssrf-host:{host}"
            ));
            return new GuardDecision(!enforce, "ssrf", host, latencyUs);
        }
        catch
        {
            sw.Stop();
            return new GuardDecision(true, string.Empty, string.Empty, (long)(sw.Elapsed.TotalMilliseconds * 1000.0));
        }
    }

    public GuardDecision InspectPrompt(string prompt, string route = "llm.chat")
    {
        var sw = Stopwatch.StartNew();
        try
        {
            var redacted = RedactSecrets(prompt);
            var injected = PromptInjectionRegex.IsMatch(prompt);
            sw.Stop();
            var latencyUs = Math.Max(1, (long)(sw.Elapsed.TotalMilliseconds * 1000.0));
            if (!injected)
            {
                return new GuardDecision(true, redacted != prompt ? "ai_pii" : string.Empty, redacted, latencyUs);
            }
            var enforce = string.Equals(_options.Mode, "block", StringComparison.OrdinalIgnoreCase);
            EnqueueTelemetry(new GuardTelemetryEvent(
                Service: _options.Service,
                SdkRuntime: "guard-dotnet",
                Mode: "rasp",
                Category: "ai_injection",
                SymbolOrRoute: route,
                SinkTaintHits: 1,
                SymbolExecutions: 1,
                Blocked: enforce,
                EvalLatencyUs: (int)latencyUs,
                RedactedSnippet: redacted.Length > 200 ? redacted[..200] : redacted
            ));
            return new GuardDecision(!enforce, "ai_injection", redacted, latencyUs);
        }
        catch
        {
            sw.Stop();
            return new GuardDecision(true, string.Empty, prompt, (long)(sw.Elapsed.TotalMilliseconds * 1000.0));
        }
    }

    public GuardDecision InspectMcpToolCall(string toolName)
    {
        var sw = Stopwatch.StartNew();
        var allowed = _options.AllowedMcpTools.Count == 0 || _options.AllowedMcpTools.Contains(toolName);
        sw.Stop();
        var latencyUs = Math.Max(1, (long)(sw.Elapsed.TotalMilliseconds * 1000.0));
        if (allowed)
        {
            return new GuardDecision(true, string.Empty, string.Empty, latencyUs);
        }
        var enforce = string.Equals(_options.Mode, "block", StringComparison.OrdinalIgnoreCase);
        EnqueueTelemetry(new GuardTelemetryEvent(
            Service: _options.Service,
            SdkRuntime: "guard-dotnet",
            Mode: "rasp",
            Category: "mcp_tool",
            SymbolOrRoute: $"mcp:{toolName}",
            SinkTaintHits: 1,
            SymbolExecutions: 1,
            Blocked: enforce,
            EvalLatencyUs: (int)latencyUs,
            RedactedSnippet: $"unlisted-mcp-tool:{toolName}"
        ));
        return new GuardDecision(!enforce, "mcp_tool", toolName, latencyUs);
    }

    public async Task FlushAsync(CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(_options.Key)) return;
        var batch = new List<GuardTelemetryEvent>(100);
        while (batch.Count < 100 && _channel.Reader.TryRead(out var ev))
        {
            batch.Add(ev);
        }
        if (batch.Count > 0)
        {
            await SendBatchAsync(batch, ct).ConfigureAwait(false);
        }
    }

    public static string RedactSecrets(string input)
    {
        var s = AwsKeyRegex.Replace(input, "[REDACTED_AWS_KEY]");
        s = StripeKeyRegex.Replace(s, "[REDACTED_STRIPE_KEY]");
        return s;
    }

    private static int HexVal(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        >= 'A' and <= 'F' => c - 'A' + 10,
        _ => -1,
    };

    public static string LenientPercentDecode(string raw)
    {
        if (string.IsNullOrEmpty(raw)) return string.Empty;
        if (raw.IndexOf('%') < 0 && raw.IndexOf('+') < 0) return raw;
        var cur = raw;
        for (var pass = 0; pass < 2; pass++)
        {
            var sb = new StringBuilder(cur.Length);
            var changed = false;
            for (var i = 0; i < cur.Length; i++)
            {
                var c = cur[i];
                if (c == '+')
                {
                    sb.Append(' ');
                    changed = true;
                }
                else if (c == '%' && i + 2 < cur.Length)
                {
                    var hi = HexVal(cur[i + 1]);
                    var lo = HexVal(cur[i + 2]);
                    if (hi >= 0 && lo >= 0)
                    {
                        sb.Append((char)((hi << 4) | lo));
                        i += 2;
                        changed = true;
                    }
                    else
                    {
                        sb.Append('%');
                    }
                }
                else
                {
                    sb.Append(c);
                }
            }
            var next = sb.ToString();
            if (!changed || next == cur) return next;
            cur = next;
        }
        return cur;
    }

    private static bool IsSafeWildcardValue(string value, int maxLen)
    {
        if (value.Length > maxLen || value.Contains("**", StringComparison.Ordinal))
        {
            return false;
        }
        var wildcards = 0;
        foreach (var ch in value)
        {
            if (ch < 0x20 || ch == 0x7f)
            {
                return false;
            }
            if (ch == '*')
            {
                wildcards++;
                if (wildcards > MaxRuleWildcards)
                {
                    return false;
                }
            }
            else if ("(){}[\\]+?|^$".Contains(ch, StringComparison.Ordinal))
            {
                return false;
            }
        }
        return true;
    }

    private static bool MatchSafeWildcard(string pattern, string input, bool anchored)
    {
        var pat = pattern.Trim().ToLowerInvariant();
        if (pat.Length == 0) return true;
        var maxLen = anchored ? MaxRulePathLength : MaxRulePatternLength;
        if (!IsSafeWildcardValue(pat, maxLen)) return false;

        var text = input;
        var parts = pat.Split('*');
        if (parts.Length == 1)
        {
            return anchored ? string.Equals(text, pat, StringComparison.OrdinalIgnoreCase) : text.Contains(pat, StringComparison.OrdinalIgnoreCase);
        }
        var pos = 0;
        var last = parts.Length - 1;
        for (var i = 0; i < parts.Length; i++)
        {
            var part = parts[i];
            if (part.Length == 0) continue;
            if (anchored && i == 0)
            {
                if (!text.StartsWith(part, StringComparison.OrdinalIgnoreCase)) return false;
                pos = part.Length;
            }
            else if (anchored && i == last)
            {
                return text.Length >= pos + part.Length && text.EndsWith(part, StringComparison.OrdinalIgnoreCase);
            }
            else
            {
                var idx = text.IndexOf(part, pos, StringComparison.OrdinalIgnoreCase);
                if (idx < 0) return false;
                pos = idx + part.Length;
            }
        }
        return true;
    }

    // Cleaned paths are matched whole. A decoded %3F or %20 is part of the path, so nothing is cut here.
    private static bool MatchCleanRouteGlob(string glob, string cleanPath)
    {
        var cleanGlob = glob.Trim();
        if (cleanGlob.Length == 0) return false;
        return MatchSafeWildcard(cleanGlob, cleanPath, anchored: true);
    }

    // Matches the text as it is. The decoded copy is tried only when decoding changes the text, and each is matched on its own.
    private static bool MatchSurfaceText(string pattern, string text)
    {
        if (string.IsNullOrEmpty(text)) return false;
        if (MatchSafeWildcard(pattern, text, anchored: false)) return true;
        var decoded = LenientPercentDecode(text);
        return !string.Equals(decoded, text, StringComparison.Ordinal) && MatchSafeWildcard(pattern, decoded, anchored: false);
    }

    /// <summary>A path the caller gives as a path keeps its ? and spaces. A raw route string loses its method and, with rawRoute, its query.</summary>
    private static string RoutePathForRules(string route, bool rawRoute)
    {
        var s = (route ?? string.Empty).Trim();
        if (!s.StartsWith('/'))
        {
            var sp = s.IndexOf(' ');
            if (sp >= 0) s = s[(sp + 1)..].Trim();
        }
        if (rawRoute)
        {
            var q = s.IndexOf('?');
            if (q >= 0) s = s[..q];
        }
        return s;
    }

    /// <summary>Removes ;... from every segment, before . and .. are resolved.</summary>
    private static string StripSemicolonParts(string path)
    {
        return string.Join('/', path.Split('/').Select(seg => { var k = seg.IndexOf(';'); return k >= 0 ? seg[..k] : seg; }));
    }

    private static bool MatchRouteGlob(string glob, string routePath)
    {
        var cleanGlob = glob.Trim();
        if (cleanGlob.Length == 0) return false;
        return MatchSafeWildcard(cleanGlob, routePath.Trim(), anchored: true);
    }

    /// <summary>Route path cleaned for matching: strips scheme and host, decodes %XX up to 3 times (no + to space), joins slashes, resolves . and .., keeps a trailing slash.</summary>
    internal static string CleanRoutePath(string raw, bool dropPathParams = false)
    {
        var s = (raw ?? string.Empty).Trim();
        var schemeEnd = s.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd > 0 && s[..schemeEnd].All(char.IsLetterOrDigit))
        {
            var slash = s.IndexOf('/', schemeEnd + 3);
            s = slash >= 0 ? s[slash..] : "/";
        }
        for (var i = 0; i < 3; i++)
        {
            var next = DecodePercentNoPlus(s);
            if (next == s) break;
            s = next;
        }
        if (dropPathParams && s.Contains(';'))
        {
            var kept = s.Split('/');
            for (var k = 0; k < kept.Length; k++)
            {
                var semi = kept[k].IndexOf(';');
                if (semi >= 0) kept[k] = kept[k][..semi];
            }
            s = string.Join('/', kept);
        }
        var parts = s.Split('/');
        var trailing = s.EndsWith('/');
        var segments = new List<string>();
        foreach (var seg in parts)
        {
            if (seg.Length == 0 || seg == ".") continue;
            if (seg == "..")
            {
                if (segments.Count > 0) segments.RemoveAt(segments.Count - 1);
                continue;
            }
            segments.Add(seg);
        }
        var result = "/" + string.Join('/', segments);
        if (trailing && segments.Count > 0) result += "/";
        return result;
    }

    private static void AddRouteForms(List<string> forms, string path)
    {
        forms.Add(path);
        if (path.Length > 1 && path[^1] == '/') forms.Add(path[..^1]);
    }

    private static string DecodePercentNoPlus(string s)
    {
        if (s.IndexOf('%') < 0) return s;
        var sb = new StringBuilder(s.Length);
        for (var i = 0; i < s.Length; i++)
        {
            if (s[i] == '%' && i + 2 < s.Length)
            {
                var hi = HexVal(s[i + 1]);
                var lo = HexVal(s[i + 2]);
                if (hi >= 0 && lo >= 0)
                {
                    sb.Append((char)((hi << 4) | lo));
                    i += 2;
                    continue;
                }
            }
            sb.Append(s[i]);
        }
        return sb.ToString();
    }

    /// <summary>Checks body-target rules only. Built-in checks are not run here. Long text is cut into two parts.</summary>
    internal GuardDecision InspectBodyRules(string method, string route, string? query, string? headers, string body)
    {
        var sw = Stopwatch.StartNew();
        var cleanMethod = (method ?? string.Empty).Trim().ToUpperInvariant();
        var cleanRoute = route ?? "/";
        var fullRoute = string.IsNullOrEmpty(cleanMethod) ? cleanRoute : $"{cleanMethod} {cleanRoute}";
        var limit = RuleInspectLimitBytes;
        var parts = new List<string>();
        if (body.Length > limit)
        {
            var half = limit / 2;
            parts.Add(body[..half]);
            parts.Add(body[^half..]);
            Interlocked.Increment(ref _notFullyCheckedRequests);
        }
        else
        {
            parts.Add(body);
        }
        foreach (var part in parts)
        {
            var vpBlocked = EvaluateVirtualPatches(cleanMethod, cleanRoute, fullRoute, query ?? string.Empty, headers ?? string.Empty, part, true, sw);
            if (vpBlocked is not null) return vpBlocked;
        }
        var latencyUs = Math.Max(1, (long)(sw.Elapsed.TotalMilliseconds * 1000.0));
        return new GuardDecision(true, string.Empty, string.Empty, latencyUs);
    }

    private GuardDecision? EvaluateVirtualPatches(
        string routeMethod,
        string route,
        string fullRoute,
        string query,
        string headers,
        string body,
        bool onlyBodyRules,
        Stopwatch sw)
    {
        var rules = _virtualPatches;
        if (rules.Count == 0) return null;
        var pathOnly = route;
        var cleanPath = CleanRoutePath(pathOnly);
        var semiPath = StripSemicolonParts(pathOnly);
        var rawForms = new List<string>();
        AddRouteForms(rawForms, pathOnly);
        var cleanForms = new List<string>();
        AddRouteForms(cleanForms, cleanPath);
        AddRouteForms(cleanForms, CleanRoutePath(pathOnly, dropPathParams: true));
        foreach (var rule in rules)
        {
            if (string.IsNullOrWhiteSpace(rule.RouteGlob)) continue;
            if (!string.IsNullOrEmpty(rule.Service)
                && rule.Service != "*"
                && !string.Equals(rule.Service, _options.Service, StringComparison.Ordinal))
            {
                continue;
            }
            var ruleMethod = (rule.Method ?? string.Empty).Trim();
            if (!string.IsNullOrEmpty(ruleMethod)
                && ruleMethod != "*"
                && (string.IsNullOrEmpty(routeMethod) || !string.Equals(ruleMethod, routeMethod, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }
            var rulePattern = (rule.Pattern ?? string.Empty).Trim();
            var target = rule.Target is null ? "path" : rule.Target.Trim().ToLowerInvariant();
            if (onlyBodyRules && (string.IsNullOrEmpty(rulePattern) || target != "body"))
            {
                continue;
            }
            var routeHit = false;
            foreach (var form in rawForms)
            {
                if (MatchRouteGlob(rule.RouteGlob, form))
                {
                    routeHit = true;
                    break;
                }
            }
            if (!routeHit)
            {
                foreach (var form in cleanForms)
                {
                    if (MatchCleanRouteGlob(rule.RouteGlob, form))
                    {
                        routeHit = true;
                        break;
                    }
                }
            }
            if (!routeHit)
            {
                continue;
            }
            if (!string.IsNullOrEmpty(rulePattern))
            {
                if (!IsSafeWildcardValue(rulePattern, MaxRulePatternLength))
                {
                    continue;
                }
                var matched = target switch
                {
                    "path" => MatchSurfaceText(rulePattern, pathOnly)
                        || MatchSurfaceText(rulePattern, cleanPath)
                        || MatchSurfaceText(rulePattern, semiPath)
                        || MatchSurfaceText(rulePattern, CleanRoutePath(semiPath))
                        || MatchSurfaceText(rulePattern, StripSemicolonParts(cleanPath)),
                    "query" => MatchSurfaceText(rulePattern, query),
                    "header" => !string.IsNullOrEmpty(headers) && MatchSafeWildcard(rulePattern, headers, anchored: false),
                    "body" => MatchSurfaceText(rulePattern, body),
                    _ => false,
                };
                if (!matched)
                {
                    continue;
                }
            }

            var vpLatencyUs = Math.Max(1, (long)(sw.Elapsed.TotalMilliseconds * 1000.0));
            var vpBlock = string.Equals(rule.Mode?.Trim(), "block", StringComparison.OrdinalIgnoreCase);
            var status = ToRuleStatus(rule.ResponseStatus);
            var snippet = $"vpatch {rule.PatchId}";
            EnqueueTelemetry(new GuardTelemetryEvent(
                Service: _options.Service,
                SdkRuntime: "guard-dotnet",
                Mode: "rasp",
                Category: "vpatch",
                SymbolOrRoute: fullRoute,
                SinkTaintHits: 1,
                SymbolExecutions: 1,
                Blocked: vpBlock,
                EvalLatencyUs: (int)vpLatencyUs,
                RedactedSnippet: snippet,
                RuleId: rule.PatchId,
                FindingId: rule.LinkedFindingId
            ));
            if (vpBlock)
            {
                sw.Stop();
                return new GuardDecision(false, "vpatch", snippet, vpLatencyUs, rule.PatchId, status);
            }
        }
        return null;
    }

    private static bool IsPrivateOrMetadataIp(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return true;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        var bytes = ip.GetAddressBytes();
        if (bytes.Length == 4)
        {
            if (bytes[0] == 10 || bytes[0] == 127 || bytes[0] == 0) return true;
            if (bytes[0] == 169 && bytes[1] == 254) return true;
            if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) return true;
            if (bytes[0] == 192 && bytes[1] == 168) return true;
            if (bytes[0] == 100 && bytes[1] >= 64 && bytes[1] <= 127) return true;
            if (bytes[0] == 198 && (bytes[1] == 18 || bytes[1] == 19)) return true;
            if (bytes[0] >= 224) return true;
            return false;
        }
        if (bytes.Length == 16)
        {
            if ((bytes[0] & 0xFE) == 0xFC) return true;
            if (bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xFF && bytes[3] == 0x9B) return true;
        }
        return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || IPAddress.IPv6None.Equals(ip) || IPAddress.IPv6Any.Equals(ip);
    }

    private GuardTelemetryEvent BuildHeartbeatEvent(string route) => new(
        Service: _options.Service,
        SdkRuntime: "guard-dotnet",
        Mode: "rasp",
        Category: "heartbeat",
        SymbolOrRoute: route,
        SinkTaintHits: 0,
        SymbolExecutions: 0,
        Blocked: false,
        EvalLatencyUs: 0,
        RedactedSnippet: string.Empty
    );

    private void EnqueueTelemetry(GuardTelemetryEvent ev)
    {
        if (string.IsNullOrWhiteSpace(_options.Key) || Volatile.Read(ref _disposed) != 0) return;
        _channel.Writer.TryWrite(ev);
    }

    private TimeSpan NextBundleDelay()
    {
        var baseIv = _options.BundleRefreshInterval > TimeSpan.Zero ? _options.BundleRefreshInterval : TimeSpan.FromSeconds(60);
        var maxJMs = Math.Max(0, (int)_options.BundleJitterMax.TotalMilliseconds);
        var jitterMs = maxJMs > 0 ? Random.Shared.Next(0, maxJMs + 1) : 0;
        return baseIv + TimeSpan.FromMilliseconds(jitterMs);
    }

    private async Task RunTelemetryLoopAsync(CancellationToken ct)
    {
        var pollBundle = ShouldPollBundle();
        if (pollBundle)
        {
            try { await RefreshBundleAsync(ct).ConfigureAwait(false); }
            catch { }
        }
        try
        {
            await SendBatchAsync(new[] { BuildHeartbeatEvent("startup") }, ct).ConfigureAwait(false);
        }
        catch
        {
            // Strict fail-open
        }

        var flushPeriod = _options.FlushInterval > TimeSpan.Zero ? _options.FlushInterval : TimeSpan.FromSeconds(15);
        var hbPeriod = _options.HeartbeatInterval > TimeSpan.Zero ? _options.HeartbeatInterval : TimeSpan.FromSeconds(60);
        var nextFlush = DateTimeOffset.UtcNow + flushPeriod;
        var nextHb = DateTimeOffset.UtcNow + hbPeriod;
        var nextBundle = pollBundle ? DateTimeOffset.UtcNow + NextBundleDelay() : DateTimeOffset.MaxValue;

        while (!ct.IsCancellationRequested)
        {
            var now = DateTimeOffset.UtcNow;
            var nextTick = nextFlush < nextHb ? nextFlush : nextHb;
            if (pollBundle && nextBundle < nextTick) nextTick = nextBundle;
            var delay = nextTick - now;
            if (delay < TimeSpan.FromMilliseconds(25)) delay = TimeSpan.FromMilliseconds(25);

            try
            {
                await Task.Delay(delay, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            now = DateTimeOffset.UtcNow;
            if (pollBundle && now >= nextBundle)
            {
                nextBundle = now + NextBundleDelay();
                await RefreshBundleAsync(ct).ConfigureAwait(false);
            }
            if (now >= nextHb)
            {
                nextHb = now + hbPeriod;
                await SendBatchAsync(new[] { BuildHeartbeatEvent("heartbeat") }, ct).ConfigureAwait(false);
            }
            if (now >= nextFlush)
            {
                nextFlush = now + flushPeriod;
                await FlushAsync(ct).ConfigureAwait(false);
            }
        }
    }

    private async Task SendBatchAsync(IReadOnlyList<GuardTelemetryEvent> events, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(_options.Key) || events.Count == 0 || IsCircuitOpen) return;

        var json = JsonSerializer.Serialize(new { events });
        try
        {
            int statusCode;
            if (_options.TelemetrySender is not null)
            {
                statusCode = await _options.TelemetrySender(json, ct).ConfigureAwait(false);
            }
            else
            {
                using var req = new HttpRequestMessage(HttpMethod.Post, _options.Endpoint);
                req.Headers.TryAddWithoutValidation("X-Doorgoose-Guard-Key", _options.Key);
                req.Content = new StringContent(json, Encoding.UTF8, "application/json");
                using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
                statusCode = (int)resp.StatusCode;
            }

            if (statusCode == 429 || statusCode >= 500 || statusCode == 0)
            {
                RecordTelemetryFailure();
            }
            else if (statusCode >= 200 && statusCode < 300)
            {
                RecordTelemetrySuccess();
            }
        }
        catch
        {
            RecordTelemetryFailure();
        }
    }

    private void RecordTelemetryFailure()
    {
        if (Interlocked.Increment(ref _consecutiveFailures) >= CircuitBreakerThreshold)
        {
            var openUntil = DateTimeOffset.UtcNow.Add(_options.CircuitBreakerCooldown).UtcTicks;
            Volatile.Write(ref _circuitOpenUntilTicks, openUntil);
        }
    }

    private void RecordTelemetrySuccess()
    {
        Interlocked.Exchange(ref _consecutiveFailures, 0);
        Volatile.Write(ref _circuitOpenUntilTicks, 0);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _channel.Writer.TryComplete();
        _cts.Cancel();
        try
        {
            _workerTask?.Wait(TimeSpan.FromSeconds(1));
        }
        catch
        {
            // Ignore shutdown wait errors
        }
        try
        {
            FlushAsync(CancellationToken.None).GetAwaiter().GetResult();
        }
        catch
        {
            // Strict fail-open on dispose flush
        }
        _cts.Dispose();
        if (_ownsHttp)
        {
            _http.Dispose();
        }
    }
}
