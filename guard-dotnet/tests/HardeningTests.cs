using System.Net;
using System.Text;
using Doorgoose.Guard;

namespace Doorgoose.Guard.Tests;

// Checks for the bundle feed limits, the rule status, the patterns, the empty target and the middleware body limit.
internal static class HardeningTests
{
    private const int FourMb = 4 * 1024 * 1024;

    public static async Task RunAsync(byte[] seed, string pubB64)
    {
        var (_, pub2) = Ed25519TestSigner.KeyPair(Encoding.UTF8.GetBytes("doorgoose-dotnet-hardening-other-001"));
        var pub2B64 = Convert.ToBase64String(pub2);

        WorkspaceSection(seed, pubB64);
        StatusSection(seed, pubB64);
        EmptyTargetSection(seed, pubB64);
        PatternSection();
        RouteSection(seed, pubB64);
        EncodedRouteSection(seed, pubB64);
        BodyAllocationSection(seed, pubB64);
        await NoKeySection(seed, pubB64);
        await NetworkSection(seed, pubB64, pub2B64);
        await MiddlewareSection(seed, pubB64);
    }

    private static void Check(bool ok, string message)
    {
        if (!ok)
        {
            throw new InvalidOperationException("Hardening test failed: " + message);
        }
    }

    private static GuardOptions Opts(string service, string key, string publicKey)
    {
        return new GuardOptions
        {
            Service = service,
            Key = key,
            PublicKey = publicKey,
            Mode = "block",
            FlushInterval = TimeSpan.FromHours(1),
            HeartbeatInterval = TimeSpan.FromHours(1),
            BundleRefreshInterval = TimeSpan.Zero,
            TelemetrySender = (_, _) => Task.FromResult(202),
        };
    }

    private static string Bundle(int rev, string? workspaceId, string rules)
    {
        var ws = workspaceId is null ? string.Empty : $",\"workspaceId\":\"{workspaceId}\"";
        return $"{{\"bundleVersion\":\"v{rev}\",\"revision\":{rev}{ws},\"virtualPatches\":[{rules}],\"aiMcpGuardrails\":{{\"reversibleTokenization\":false}}}}";
    }

    private static string Rule(string id, string glob, string status = "403", string? target = null, string? pattern = null, string method = "GET")
    {
        var t = target is null ? string.Empty : $",\"target\":\"{target}\"";
        var p = pattern is null ? string.Empty : $",\"pattern\":\"{pattern}\"";
        return $"{{\"patchId\":\"{id}\",\"service\":\"*\",\"method\":\"{method}\",\"mode\":\"block\",\"routeGlob\":\"{glob}\",\"responseStatus\":{status}{t}{p}}}";
    }

    private static string Sig(byte[] seed, byte[] bytes)
    {
        return Convert.ToBase64String(Ed25519TestSigner.Sign(seed, bytes));
    }

    // Wraps a signed bundle the way the server answers. The public_key field here is a different key on purpose.
    private static string Envelope(byte[] seed, string bundleJson, string serverKeyB64, string extra = "")
    {
        var bytes = Encoding.UTF8.GetBytes(bundleJson);
        var pad = extra.Length == 0 ? string.Empty : $",\"pad\":\"{extra}\"";
        return $"{{\"payload\":\"{Convert.ToBase64String(bytes)}\",\"signature\":\"{Sig(seed, bytes)}\",\"public_key\":\"{serverKeyB64}\"{pad}}}";
    }

    private static bool ApplyWith(GuardOptions options, byte[] seed, string pubB64, byte[] bundle)
    {
        using var guard = new DoorgooseGuard(options);
        return guard.ApplyPolicyBundle(bundle, Sig(seed, bundle), pubB64);
    }

    private static void ExpectStatus(DoorgooseGuard guard, string path, int expected)
    {
        var decision = guard.InspectRequest("GET", path, "");
        Check(!decision.Allowed && decision.ResponseStatus == expected,
            $"{path}: expected blocked with {expected}, got allowed={decision.Allowed} status={decision.ResponseStatus}");
    }

    private static GuardOptions WorkspaceOptions(string pubB64, string workspaceId)
    {
        var o = Opts("ws-dotnet", "dg_guard_ws_dotnet", pubB64);
        o.WorkspaceId = workspaceId;
        return o;
    }

    private static void WorkspaceSection(byte[] seed, string pubB64)
    {
        var rules = Rule("ws-one", "/api/ws/one");
        var otherWs = Encoding.UTF8.GetBytes(Bundle(1, "ws_made_up_b", rules));
        var noWs = Encoding.UTF8.GetBytes(Bundle(1, null, rules));
        var ownWs = Encoding.UTF8.GetBytes(Bundle(1, "ws_made_up_a", rules));

        Check(!ApplyWith(WorkspaceOptions(pubB64, "ws_made_up_a"), seed, pubB64, otherWs), "workspace set: another workspace must be refused");
        Check(!ApplyWith(WorkspaceOptions(pubB64, "ws_made_up_a"), seed, pubB64, noWs), "workspace set: a set without workspaceId must be refused");
        Check(ApplyWith(WorkspaceOptions(pubB64, "ws_made_up_a"), seed, pubB64, ownWs), "workspace set: the same workspace must apply");
        Check(ApplyWith(WorkspaceOptions(pubB64, string.Empty), seed, pubB64, otherWs), "workspace unset: another workspace must apply");
        Check(ApplyWith(WorkspaceOptions(pubB64, string.Empty), seed, pubB64, noWs), "workspace unset: a set without workspaceId must apply");
    }

    private static void StatusSection(byte[] seed, string pubB64)
    {
        var rules = string.Join(",",
            Rule("s200", "/api/st/200", "200"),
            Rule("s503", "/api/st/503", "503"),
            Rule("s302", "/api/st/302", "302"),
            Rule("s0", "/api/st/0", "0"));
        var bundle = Encoding.UTF8.GetBytes(Bundle(1, null, rules));
        using var guard = new DoorgooseGuard(Opts("status-dotnet", "dg_guard_status_dotnet", pubB64));
        Check(guard.ApplyPolicyBundle(bundle, Sig(seed, bundle), pubB64), "status bundle must apply");
        ExpectStatus(guard, "/api/st/200", 403);
        ExpectStatus(guard, "/api/st/503", 503);
        ExpectStatus(guard, "/api/st/302", 403);
        ExpectStatus(guard, "/api/st/0", 403);
    }

    private static void EmptyTargetSection(byte[] seed, string pubB64)
    {
        var rules = string.Join(",",
            Rule("empty", "/api/t/one", "403", string.Empty, "one"),
            Rule("missing", "/api/t/two", "403", null, "two"));
        var bundle = Encoding.UTF8.GetBytes(Bundle(1, null, rules));
        using var guard = new DoorgooseGuard(Opts("target-dotnet", "dg_guard_target_dotnet", pubB64));
        Check(guard.ApplyPolicyBundle(bundle, Sig(seed, bundle), pubB64), "target bundle must apply");
        Check(guard.InspectRequest("GET", "/api/t/one", "").Allowed, "an empty target must match nothing");
        Check(!guard.InspectRequest("GET", "/api/t/two", "").Allowed, "a missing target must match the path");
    }

    private static void RouteSection(byte[] seed, string pubB64)
    {
        var bundle = Encoding.UTF8.GetBytes(Bundle(1, null, Rule("route-export", "/api/admin/export", "403", null, null, "GET")));
        using var guard = new DoorgooseGuard(Opts("route-dotnet", "dg_guard_route_dotnet", pubB64));
        Check(guard.ApplyPolicyBundle(bundle, Sig(seed, bundle), pubB64), "route bundle must apply");
        Check(!guard.InspectRequest("GET", "/api/admin/export", "").Allowed, "the plain route must block");
        Check(!guard.InspectRequest("GET", "/api/admin/export/y/..", "").Allowed, "a path that resolves to /api/admin/export must block");
        Check(!guard.InspectRequest("GET", "/api/admin/export/", "").Allowed, "a trailing slash must not pass the route");
        Check(!guard.InspectRequest("GET", "/api/admin;x/export", "").Allowed, "a path parameter must not pass the route");
    }

    private static void EncodedRouteSection(byte[] seed, string pubB64)
    {
        var bundle = Encoding.UTF8.GetBytes(Bundle(1, null, Rule("route-admin", "/api/admin", "403", null, null, "GET") + "," + Rule("route-q", "/api/q", "403", null, null, "GET") + "," + Rule("route-star", "/admin*", "403", null, null, "GET")));
        using var guard = new DoorgooseGuard(Opts("route-dotnet", "dg_guard_route_dotnet", pubB64));
        Check(guard.ApplyPolicyBundle(bundle, Sig(seed, bundle), pubB64), "encoded route bundle must apply");
        Check(!guard.InspectRequest("GET", "/api/a%3F/../admin", "").Allowed, "a decoded ? in the path must stay part of the path, so /api/a%3F/../admin must block");
        Check(guard.InspectRequest("GET", "/api/q%3F/other", "").Allowed, "a decoded ? must not cut the path, so /api/q%3F/other must not match /api/q");
        Check(guard.InspectRequest("GET", "/x%20/admin/page", "").Allowed, "a decoded space must not cut the path, so /x%20/admin/page must not match /admin*");
    }

    private static void BodyAllocationSection(byte[] seed, string pubB64)
    {
        var bundle = Encoding.UTF8.GetBytes(Bundle(1, null, Rule("body-marker", "/api/body", "403", "body", "evilmarker", "POST")));
        using var guard = new DoorgooseGuard(Opts("body-dotnet", "dg_guard_body_dotnet", pubB64));
        Check(guard.ApplyPolicyBundle(bundle, Sig(seed, bundle), pubB64), "body bundle must apply");
        var big = new string('a', 900_000);
        guard.InspectRequest("POST", "/api/body", "", null, null, big, true);
        var before = GC.GetAllocatedBytesForCurrentThread();
        var clean = guard.InspectRequest("POST", "/api/body", "", null, null, big, true);
        var used = GC.GetAllocatedBytesForCurrentThread() - before;
        Check(clean.Allowed, "a clean 900 KB body must pass");
        Check(used < 1_000_000, $"a 900 KB body with no % or + must not be copied, allocated {used} bytes");
        Check(!guard.InspectRequest("POST", "/api/body", "", null, null, big + "evilmarker", true).Allowed, "the body rule must still see the end of a large body");
    }

    private static void PatternSection()
    {
        using var guard = new DoorgooseGuard(Opts("pattern-dotnet", "dg_guard_pattern_dotnet", string.Empty));
        Check(!guard.InspectRequest("POST", "/api/p", "x $(ls) y").Allowed, "command substitution must block");
        Check(guard.InspectRequest("POST", "/api/p", "$(" + new string('a', 100) + ")").Allowed, "a gap of 100 characters must not match");
        Check(!guard.InspectRequest("POST", "/api/p", new string('a', 1000) + "$(ls)").Allowed, "an attack at 1000 characters must block");
        Check(guard.InspectRequest("POST", "/api/p", new string('a', 40000) + "$(ls)").Allowed, "text past the check limit is not inspected");

        var longRun = string.Concat(Enumerable.Repeat("$(", 25000));
        var started = DateTimeOffset.UtcNow;
        guard.InspectRequest("POST", "/api/p", longRun);
        var took = DateTimeOffset.UtcNow - started;
        Check(took < TimeSpan.FromSeconds(2), $"a 50000 character run must finish under 2 s, took {took.TotalMilliseconds} ms");
    }

    private static async Task NoKeySection(byte[] seed, string pubB64)
    {
        var fetches = 0;
        var o = Opts("nokey-dotnet", "dg_guard_nokey_dotnet", string.Empty);
        o.BundleFetcher = (_, _, _, _) =>
        {
            fetches++;
            return Task.FromResult((200, (string?)null, Array.Empty<byte>()));
        };

        var errors = new StringWriter();
        var previousError = Console.Error;
        Console.SetError(errors);
        try
        {
            using var guard = new DoorgooseGuard(o);
            for (var i = 0; i < 3; i++)
            {
                Check(!await guard.RefreshBundleAsync(), "without a configured key no signed set may apply");
            }
            var warnings = errors.ToString().Split("no public key configured").Length - 1;
            Check(warnings == 1, $"expected one warning about the missing key, got {warnings}");
        }
        finally
        {
            Console.SetError(previousError);
        }
        Check(fetches == 0, "without a configured key the server must not be asked");
    }

    private static GuardOptions NetOptions(string url, string pubB64, TimeSpan bundleTimeout)
    {
        var o = Opts("net-dotnet", "dg_guard_net_dotnet", pubB64);
        o.Endpoint = url;
        o.BundleTimeout = bundleTimeout;
        return o;
    }

    private static async Task NetworkSection(byte[] seed, string pubB64, string pub2B64)
    {
        var servers = new List<HttpListener>();
        try
        {
            var direct = Encoding.UTF8.GetBytes(Envelope(seed, Bundle(1, null, Rule("net-direct", "/api/net/direct")), pub2B64));
            var (listenerA, urlA) = StartServer(ctx => Reply(ctx, 200, direct));
            servers.Add(listenerA);
            using (var guard = new DoorgooseGuard(NetOptions(urlA, pubB64, TimeSpan.FromSeconds(5))))
            {
                Check(await guard.RefreshBundleAsync(), "a set signed by the configured key must apply, whatever key the server names");
                Check(!guard.InspectRequest("GET", "/api/net/direct", "").Allowed, "the applied set must block its route");
            }

            var hits = 0;
            var (listenerB, urlB) = StartServer(ctx =>
            {
                if (ctx.Request.Url!.AbsolutePath == "/target")
                {
                    hits++;
                    return Reply(ctx, 200, direct);
                }
                return Reply(ctx, 302, Array.Empty<byte>(), location: "/target");
            });
            servers.Add(listenerB);
            using (var guard = new DoorgooseGuard(NetOptions(urlB, pubB64, TimeSpan.FromSeconds(5))))
            {
                Check(!await guard.RefreshBundleAsync(), "a redirect must not be followed");
            }
            Check(hits == 0, $"the redirect target must not be called, got {hits} calls");

            var (listenerC, urlC) = StartServer(async ctx =>
            {
                await Task.Delay(5000);
                await Reply(ctx, 200, direct);
            });
            servers.Add(listenerC);
            using (var guard = new DoorgooseGuard(NetOptions(urlC, pubB64, TimeSpan.FromMilliseconds(500))))
            {
                var started = DateTimeOffset.UtcNow;
                var ok = await guard.RefreshBundleAsync();
                var took = DateTimeOffset.UtcNow - started;
                Check(!ok && took < TimeSpan.FromSeconds(4), $"a slow server must be cut off by the time limit, took {took.TotalMilliseconds} ms");
            }

            var oversize = Encoding.UTF8.GetBytes(Envelope(seed, Bundle(1, null, Rule("net-big", "/api/net/big")), pub2B64, new string('a', FourMb + 1024)));
            var (listenerD, urlD) = StartServer(ctx => Reply(ctx, 200, oversize, chunked: true));
            servers.Add(listenerD);
            using (var guard = new DoorgooseGuard(NetOptions(urlD, pubB64, TimeSpan.FromSeconds(10))))
            {
                Check(!await guard.RefreshBundleAsync(), "a chunked response over 4 MB must be refused");
                Check(guard.InspectRequest("GET", "/api/net/big", "").Allowed, "a refused response must not apply its set");
            }

            var small = Encoding.UTF8.GetBytes(Envelope(seed, Bundle(1, null, Rule("net-chunk", "/api/net/chunk")), pub2B64));
            var (listenerE, urlE) = StartServer(ctx => Reply(ctx, 200, small, chunked: true));
            servers.Add(listenerE);
            using (var guard = new DoorgooseGuard(NetOptions(urlE, pubB64, TimeSpan.FromSeconds(5))))
            {
                Check(await guard.RefreshBundleAsync(), "a small chunked response must apply");
                Check(!guard.InspectRequest("GET", "/api/net/chunk", "").Allowed, "the chunked set must block its route");
            }
        }
        finally
        {
            foreach (var server in servers)
            {
                try { server.Stop(); } catch { }
            }
        }
    }

    private static (HttpListener Listener, string Url) StartServer(Func<HttpListenerContext, Task> handler)
    {
        var probe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();

        var listener = new HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        _ = Task.Run(async () =>
        {
            while (listener.IsListening)
            {
                HttpListenerContext ctx;
                try
                {
                    ctx = await listener.GetContextAsync().ConfigureAwait(false);
                }
                catch
                {
                    return;
                }
                _ = Task.Run(async () =>
                {
                    try
                    {
                        await handler(ctx).ConfigureAwait(false);
                    }
                    catch
                    {
                        try { ctx.Response.Abort(); } catch { }
                    }
                });
            }
        });
        return (listener, $"http://127.0.0.1:{port}");
    }

    private static async Task Reply(HttpListenerContext ctx, int status, byte[] body, bool chunked = false, string? location = null)
    {
        ctx.Response.StatusCode = status;
        if (location is not null)
        {
            ctx.Response.AddHeader("Location", location);
        }
        if (chunked)
        {
            ctx.Response.SendChunked = true;
        }
        else
        {
            ctx.Response.ContentLength64 = body.Length;
        }
        if (body.Length > 0)
        {
            await ctx.Response.OutputStream.WriteAsync(body).ConfigureAwait(false);
        }
        ctx.Response.Close();
    }

    private static async Task MiddlewareSection(byte[] seed, string pubB64)
    {
        var bundle = Encoding.UTF8.GetBytes(Bundle(1, null, Rule("mw-body", "/api/mw", "403", "body", "evilmarker", "POST")));
        using var guard = new DoorgooseGuard(Opts("mw-dotnet", "dg_guard_mw_dotnet", pubB64));
        Check(guard.ApplyPolicyBundle(bundle, Sig(seed, bundle), pubB64), "middleware bundle must apply");

        var reached = false;
        var middleware = new DoorgooseGuardMiddleware(guard, _ =>
        {
            reached = true;
            return Task.CompletedTask;
        });

        var small = new GuardHttpContext { Method = "POST", Path = "/api/mw", Body = "{\"q\":\"evilmarker\"}" };
        small.Headers["Content-Type"] = "application/json";
        await middleware.InvokeAsync(small);
        Check(small.StatusCode == 403 && !reached, $"a small body without a length must be inspected, got status {small.StatusCode}");

        reached = false;
        var big = new GuardHttpContext { Method = "POST", Path = "/api/mw", Body = "evilmarker" + new string('a', 70000) };
        big.Headers["Content-Type"] = "application/json";
        await middleware.InvokeAsync(big);
        Check(big.StatusCode == 403 && !reached, "a rule must see a large body");

        var cleanBody = new string('a', 70000);
        var clean = new GuardHttpContext { Method = "POST", Path = "/api/mw", Body = cleanBody };
        clean.Headers["Content-Type"] = "application/json";
        await middleware.InvokeAsync(clean);
        Check(clean.StatusCode == 200 && reached && clean.Body == cleanBody,
            "a large clean body reaches the app unchanged");
    }
}
