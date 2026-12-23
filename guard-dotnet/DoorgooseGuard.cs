// Doorgoose Guard SDK for .NET 8+ / ASP.NET Core (Apache-2.0)
// Sub-millisecond fail-open in-app RASP (SQLi, Path Traversal, XSS, SSRF with DNS resolution, CmdI),
// Ed25519 PolicyBundle verification + virtual patches (vpatch), AI/LLM prompt-injection & PII redaction,
// MCP tool allowlists, Channel<T>-batched async telemetry + 60s heartbeats, and fail-open circuit breaker.

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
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
    public string Endpoint { get; set; } = DefaultEndpoint;
    public string Mode { get; set; } = "block"; // "block" | "monitor"
    public HashSet<string> AllowedMcpTools { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public TimeSpan HttpTimeout { get; set; } = TimeSpan.FromSeconds(2);
    public TimeSpan FlushInterval { get; set; } = TimeSpan.FromSeconds(15);
    public TimeSpan HeartbeatInterval { get; set; } = TimeSpan.FromSeconds(60);
    public TimeSpan CircuitBreakerCooldown { get; set; } = TimeSpan.FromSeconds(60);
    public Func<string, IPAddress[]>? DnsResolver { get; set; }
    public Func<string, CancellationToken, Task<int>>? TelemetrySender { get; set; }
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
    [property: JsonPropertyName("responseStatus")] int ResponseStatus = 403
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
    public int StatusCode { get; set; } = 200;
    public Dictionary<string, string> ResponseHeaders { get; } = new(StringComparer.OrdinalIgnoreCase);
    public string ResponseBody { get; set; } = string.Empty;
}

/// <summary>
/// Zero-dependency HTTP middleware wrapper for ASP.NET Core / generic .NET HTTP pipelines.
/// </summary>
public sealed class DoorgooseGuardMiddleware
{
    private readonly DoorgooseGuard _guard;
    private readonly Func<GuardHttpContext, Task> _next;

    public DoorgooseGuardMiddleware(DoorgooseGuard guard, Func<GuardHttpContext, Task> next)
    {
        _guard = guard;
        _next = next;
    }

    public async Task InvokeAsync(GuardHttpContext context)
    {
        GuardDecision? blocked = null;
        try
        {
            var rawTarget = string.IsNullOrEmpty(context.QueryString)
                ? context.Path
                : $"{context.Path}?{context.QueryString.TrimStart('?')}";
            var decoded = DoorgooseGuard.LenientPercentDecode(rawTarget);
            var dec = _guard.InspectRequest(context.Method, context.Path, $"{rawTarget} {decoded}");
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
            context.StatusCode = blocked.ResponseStatus > 0 ? blocked.ResponseStatus : 403;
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
        @"(<\s*script\b|javascript:|onerror\s*=|onload\s*=)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(50)
    );
    private static readonly Regex CmdInjRegex = new(
        @"(;\s*(cat|sh|bash|curl|wget)\b|\$\([^)]+\)|`[^`]+`)",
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

    // The first use of a compiled pattern can take longer than its 50 ms limit, which would let that
    // request through unchecked. Using each one once here means the first real request is checked.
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
    private volatile List<VirtualPatchRule> _virtualPatches = new();
    private int _consecutiveFailures;
    private long _circuitOpenUntilTicks;
    private int _disposed;

    public string Service => _options.Service;

    public bool IsCircuitOpen => DateTimeOffset.UtcNow.UtcTicks < Volatile.Read(ref _circuitOpenUntilTicks);

    public DoorgooseGuard(GuardOptions? options = null, HttpClient? httpClient = null)
    {
        _options = options ?? new GuardOptions();
        _ownsHttp = httpClient is null;
        _http = httpClient ?? new HttpClient { Timeout = _options.HttpTimeout };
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
        if (!VerifyPolicyBundleSignature(payloadBytes, signatureB64, publicKeyB64))
        {
            return false;
        }
        try
        {
            var bundle = JsonSerializer.Deserialize<PolicyBundle>(payloadBytes);
            if (bundle is null) return false;
            if (bundle.AiMcpGuardrails?.ReversibleTokenization == true) return false;
            _virtualPatches = bundle.VirtualPatches is { Count: > 0 }
                ? new List<VirtualPatchRule>(bundle.VirtualPatches)
                : new List<VirtualPatchRule>();
            return true;
        }
        catch
        {
            return false;
        }
    }

    public GuardDecision InspectRequest(string method, string route, string payload)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            var fullRoute = $"{method.ToUpperInvariant()} {route}";

            var vp = FindMatchingVirtualPatch(route);
            if (vp is not null)
            {
                sw.Stop();
                var vpLatencyUs = Math.Max(1, (long)(sw.Elapsed.TotalMilliseconds * 1000.0));
                var vpMode = string.IsNullOrWhiteSpace(vp.Mode) ? _options.Mode : vp.Mode;
                var vpBlock = string.Equals(vpMode, "block", StringComparison.OrdinalIgnoreCase);
                var status = vp.ResponseStatus > 0 ? vp.ResponseStatus : 403;
                var snippet = $"vpatch {vp.PatchId}";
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
                    RuleId: vp.PatchId,
                    FindingId: vp.LinkedFindingId
                ));
                return new GuardDecision(!vpBlock, "vpatch", snippet, vpLatencyUs, vp.PatchId, status);
            }

            var decoded = LenientPercentDecode(payload);
            var inspected = $"{payload} {decoded}";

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
                    // DNS-resolved SSRF defense: resolve hostname and block if any returned IP is private/metadata.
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

    private VirtualPatchRule? FindMatchingVirtualPatch(string route)
    {
        var rules = _virtualPatches;
        if (rules.Count == 0) return null;
        var pathOnly = route.Split('?', 2)[0];
        foreach (var rule in rules)
        {
            if (!string.IsNullOrWhiteSpace(rule.Service)
                && rule.Service != "*"
                && !string.Equals(rule.Service, _options.Service, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            var regex = "^" + Regex.Escape(rule.RouteGlob).Replace("\\*", ".*") + "$";
            if (Regex.IsMatch(pathOnly, regex, RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(20)))
            {
                return rule;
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
            if (bytes[0] == 169 && bytes[1] == 254) return true; // Cloud IMDS 169.254.169.254
            if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) return true;
            if (bytes[0] == 192 && bytes[1] == 168) return true;
            if (bytes[0] == 100 && bytes[1] >= 64 && bytes[1] <= 127) return true; // CGNAT
            if (bytes[0] == 198 && (bytes[1] == 18 || bytes[1] == 19)) return true;
            if (bytes[0] >= 224) return true;
            return false;
        }
        if (bytes.Length == 16)
        {
            if ((bytes[0] & 0xFE) == 0xFC) return true; // IPv6 ULA fc00::/7
            if (bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xFF && bytes[3] == 0x9B) return true; // NAT64 64:ff9b::/96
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

    private async Task RunTelemetryLoopAsync(CancellationToken ct)
    {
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

        while (!ct.IsCancellationRequested)
        {
            var now = DateTimeOffset.UtcNow;
            var nextTick = nextFlush < nextHb ? nextFlush : nextHb;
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
