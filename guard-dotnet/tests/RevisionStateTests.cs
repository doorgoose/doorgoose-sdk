using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Doorgoose.Guard;

namespace Doorgoose.Guard.Tests;

internal static class RevisionStateTests
{
    public static async Task RunAsync(byte[] seed, string pubB64)
    {
        WithoutStateDirSection(seed, pubB64);
        await RestartAndEnvSection(seed, pubB64);
        EqualAndNewerAfterRestartSection(seed, pubB64);
        SeparateWorkspacesSection(seed, pubB64);
        WrongSignatureDoesNotWriteSection(seed, pubB64);
        BrokenAndUnreadableFileSection(seed, pubB64);
        SymbolicLinkSection(seed, pubB64);
        UnwritableFolderSection(seed, pubB64);
        ConcurrentThreadsSection(seed, pubB64);
        SpkiAndPlusFilenameParitySection();
    }

    private static void Check(bool ok, string message)
    {
        if (!ok)
        {
            throw new InvalidOperationException("Revision state test failed: " + message);
        }
    }

    private static GuardOptions Opts(string service, string publicKey, string workspaceId = "", string stateDir = "", string key = "")
    {
        return new GuardOptions
        {
            Service = service,
            Key = key,
            PublicKey = publicKey,
            WorkspaceId = workspaceId,
            StateDir = stateDir,
            Mode = "block",
            FlushInterval = TimeSpan.FromHours(1),
            HeartbeatInterval = TimeSpan.FromHours(1),
            BundleRefreshInterval = TimeSpan.Zero,
            TelemetrySender = (_, _) => Task.FromResult(202),
        };
    }

    private static byte[] SignedBundle(
        byte[] seed,
        int revision,
        string? workspaceId,
        string routeGlob,
        out string sigB64,
        string? publishedAt = "2027-01-02T00:00:00Z")
    {
        var wsPart = workspaceId is null ? string.Empty : $",\"workspaceId\":\"{workspaceId}\"";
        var pubPart = publishedAt is null ? string.Empty : $",\"publishedAt\":\"{publishedAt}\"";
        var json = $"{{\"bundleVersion\":\"v{revision}\",\"revision\":{revision}{wsPart}{pubPart},\"virtualPatches\":[{{\"patchId\":\"gr_rev_{revision}\",\"service\":\"*\",\"method\":\"GET\",\"mode\":\"block\",\"routeGlob\":\"{routeGlob}\",\"responseStatus\":403}}],\"aiMcpGuardrails\":{{\"reversibleTokenization\":false}}}}";
        var bytes = Encoding.UTF8.GetBytes(json);
        sigB64 = Convert.ToBase64String(Ed25519TestSigner.Sign(seed, bytes));
        return bytes;
    }

    private static string ExpectedFileName(string scopeWorkspace, string rawPubB64)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(
            new[] { "v1", scopeWorkspace, rawPubB64 },
            new JsonSerializerOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        var digest = SHA256.HashData(json);
        return $"guard-revision-{Convert.ToHexString(digest.AsSpan(0, 16)).ToLowerInvariant()}.json";
    }

    private static string CreateTempDir(string prefix)
    {
        var dir = Path.Combine(Path.GetTempPath(), $"{prefix}{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void DeleteTempDir(string dir)
    {
        try
        {
            if (!OperatingSystem.IsWindows() && Directory.Exists(dir))
            {
                File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                foreach (var entry in Directory.GetFiles(dir))
                {
                    try
                    {
                        if (new FileInfo(entry).LinkTarget is null)
                        {
                            File.SetUnixFileMode(entry, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                        }
                    }
                    catch
                    {
                    }
                }
            }
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
        catch
        {
        }
    }

    private static void CheckMode0600(string filePath)
    {
        if (!OperatingSystem.IsWindows())
        {
            var mode = File.GetUnixFileMode(filePath);
            Check(mode == (UnixFileMode.UserRead | UnixFileMode.UserWrite),
                $"expected mode 0600 on {filePath}, got {mode}");
        }
    }

    private static void WithoutStateDirSection(byte[] seed, string pubB64)
    {
        var prevEnv = Environment.GetEnvironmentVariable("DOORGOOSE_GUARD_STATE_DIR");
        Environment.SetEnvironmentVariable("DOORGOOSE_GUARD_STATE_DIR", null);
        try
        {
            var rev5 = SignedBundle(seed, 5, "ws_alpha", "/api/five/*", out var sig5);
            var rev4 = SignedBundle(seed, 4, "ws_alpha", "/api/four/*", out var sig4);

            using (var g1 = new DoorgooseGuard(Opts("no-state-1", pubB64, "ws_alpha")))
            {
                Check(g1.ApplyPolicyBundle(rev5, sig5, pubB64), "g1 must apply rev 5");
            }

            using (var g2 = new DoorgooseGuard(Opts("no-state-2", pubB64, "ws_alpha")))
            {
                Check(g2.ApplyPolicyBundle(rev4, sig4, pubB64), "without StateDir a restart accepts older rev 4");
                Check(!g2.InspectRequest("GET", "/api/four/x", "").Allowed, "rev 4 must block");
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable("DOORGOOSE_GUARD_STATE_DIR", prevEnv);
        }
    }

    private static async Task RestartAndEnvSection(byte[] seed, string pubB64)
    {
        var dir = CreateTempDir("dg-dotnet-rev-old-");
        var prevEnv = Environment.GetEnvironmentVariable("DOORGOOSE_GUARD_STATE_DIR");
        try
        {
            var rev5 = SignedBundle(seed, 5, "ws_alpha", "/api/five/*", out var sig5);
            var rev4 = SignedBundle(seed, 4, "ws_alpha", "/api/four/*", out var sig4);

            var currentPayload = rev5;
            var currentSig = sig5;
            Func<string, string, string, CancellationToken, Task<(int, string?, byte[])>> fetcher = (_, _, _, _) =>
            {
                var body = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
                {
                    payload = Convert.ToBase64String(currentPayload),
                    signature = currentSig,
                }));
                return Task.FromResult((200, (string?)"\"etag\"", body));
            };

            var opts1 = Opts("rev-old-1", pubB64, "ws_alpha", dir, "dg_guard_secret_never_stored");
            opts1.BundleFetcher = fetcher;
            using (var g1 = new DoorgooseGuard(opts1))
            {
                Check(await g1.RefreshBundleAsync(), "initial refresh must apply rev 5");
            }

            var files = Directory.GetFiles(dir);
            Check(files.Length == 1, $"expected 1 state file, got {files.Length}");
            Check(Path.GetFileName(files[0]) == ExpectedFileName("ws_alpha", pubB64),
                $"unexpected state file name {Path.GetFileName(files[0])}");
            CheckMode0600(files[0]);

            var content = File.ReadAllText(files[0]);
            Check(!content.Contains("dg_guard_secret_never_stored", StringComparison.Ordinal),
                "state file must never contain guard key");
            using (var doc = JsonDocument.Parse(content))
            {
                Check(doc.RootElement.GetProperty("version").GetInt32() == 1, "version must be 1");
                Check(doc.RootElement.GetProperty("revision").GetInt64() == 5, "revision must be 5");
            }

            currentPayload = rev4;
            currentSig = sig4;
            Environment.SetEnvironmentVariable("DOORGOOSE_GUARD_STATE_DIR", dir);
            var opts2 = new GuardOptions
            {
                Service = "rev-old-2",
                Key = "dg_guard_secret_never_stored",
                PublicKey = pubB64,
                WorkspaceId = "ws_alpha",
                Mode = "block",
                FlushInterval = TimeSpan.FromHours(1),
                HeartbeatInterval = TimeSpan.FromHours(1),
                BundleRefreshInterval = TimeSpan.Zero,
                TelemetrySender = (_, _) => Task.FromResult(202),
                BundleFetcher = fetcher,
            };
            using (var g2 = new DoorgooseGuard(opts2))
            {
                Check(!await g2.RefreshBundleAsync(), "restart via DOORGOOSE_GUARD_STATE_DIR must refuse older rev 4");
                Check(g2.InspectRequest("GET", "/api/four/x", "").Allowed, "refused rev 4 must not block");
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable("DOORGOOSE_GUARD_STATE_DIR", prevEnv);
            DeleteTempDir(dir);
        }
    }

    private static void EqualAndNewerAfterRestartSection(byte[] seed, string pubB64)
    {
        var dir = CreateTempDir("dg-dotnet-rev-new-");
        try
        {
            var rev5 = SignedBundle(seed, 5, "ws_alpha", "/api/five/*", out var sig5, "2027-01-02T00:00:00Z");
            var rev5Earlier = SignedBundle(seed, 5, "ws_alpha", "/api/five-early/*", out var sig5Earlier, "2027-01-01T00:00:00Z");
            var rev6 = SignedBundle(seed, 6, "ws_alpha", "/api/six/*", out var sig6, "2027-01-02T01:00:00Z");

            using (var g1 = new DoorgooseGuard(Opts("rev-new-1", pubB64, "ws_alpha", dir)))
            {
                Check(g1.ApplyPolicyBundle(rev5, sig5, pubB64), "g1 must apply rev 5");
            }

            using (var g2 = new DoorgooseGuard(Opts("rev-new-2", pubB64, "ws_alpha", dir)))
            {
                Check(!g2.ApplyPolicyBundle(rev5Earlier, sig5Earlier, pubB64), "equal revision with earlier publishedAt must be refused");
                Check(g2.ApplyPolicyBundle(rev5, sig5, pubB64), "equal revision after restart must apply");
                Check(!g2.InspectRequest("GET", "/api/five/x", "").Allowed, "rev 5 must block");
                Check(g2.ApplyPolicyBundle(rev6, sig6, pubB64), "newer rev 6 after restart must apply");
                Check(!g2.InspectRequest("GET", "/api/six/x", "").Allowed, "rev 6 must block");
                Check(g2.InspectRequest("GET", "/api/five/x", "").Allowed, "old rev 5 route must no longer block");
            }

            var files = Directory.GetFiles(dir);
            Check(files.Length == 1, "expected 1 state file after update");
            CheckMode0600(files[0]);
            using (var doc = JsonDocument.Parse(File.ReadAllText(files[0])))
            {
                Check(doc.RootElement.GetProperty("revision").GetInt64() == 6, "state file must update to revision 6");
            }

            using (var g3 = new DoorgooseGuard(Opts("rev-new-3", pubB64, "ws_alpha", dir)))
            {
                Check(!g3.ApplyPolicyBundle(rev5, sig5, pubB64), "next restart must refuse rev 5");
                Check(g3.ApplyPolicyBundle(rev6, sig6, pubB64), "next restart must accept rev 6");
            }
        }
        finally
        {
            DeleteTempDir(dir);
        }
    }

    private static void SeparateWorkspacesSection(byte[] seed, string pubB64)
    {
        var dir = CreateTempDir("dg-dotnet-rev-ws-");
        try
        {
            var alpha10 = SignedBundle(seed, 10, "ws_alpha", "/api/alpha/*", out var sigA10);
            var alpha9 = SignedBundle(seed, 9, "ws_alpha", "/api/alpha-old/*", out var sigA9);
            var beta2 = SignedBundle(seed, 2, "ws_beta", "/api/beta/*", out var sigB2);
            var beta1 = SignedBundle(seed, 1, "ws_beta", "/api/beta-old/*", out var sigB1);
            var beta20 = SignedBundle(seed, 20, "ws_beta", "/api/beta-20/*", out var sigB20);

            using (var gA1 = new DoorgooseGuard(Opts("ws-a1", pubB64, "ws_alpha", dir)))
            using (var gB1 = new DoorgooseGuard(Opts("ws-b1", pubB64, "ws_beta", dir)))
            {
                Check(!gA1.ApplyPolicyBundle(beta20, sigB20, pubB64), "wrong workspace must be refused");
                Check(Directory.GetFiles(dir).Length == 0, "wrong workspace refusal must not write any state file");

                Check(gA1.ApplyPolicyBundle(alpha10, sigA10, pubB64), "alpha 10 must apply");
                Check(gB1.ApplyPolicyBundle(beta2, sigB2, pubB64), "beta 2 must apply");
            }

            var files = Directory.GetFiles(dir);
            Check(files.Length == 2, $"expected 2 state files for 2 workspaces, got {files.Length}");
            foreach (var f in files)
            {
                CheckMode0600(f);
            }

            using (var gA2 = new DoorgooseGuard(Opts("ws-a2", pubB64, "ws_alpha", dir)))
            using (var gB2 = new DoorgooseGuard(Opts("ws-b2", pubB64, "ws_beta", dir)))
            {
                Check(!gA2.ApplyPolicyBundle(alpha9, sigA9, pubB64), "alpha must refuse rev 9");
                Check(gA2.ApplyPolicyBundle(alpha10, sigA10, pubB64), "alpha must accept rev 10");
                Check(!gB2.ApplyPolicyBundle(beta1, sigB1, pubB64), "beta must refuse rev 1");
                Check(gB2.ApplyPolicyBundle(beta2, sigB2, pubB64), "beta must accept rev 2");
            }
        }
        finally
        {
            DeleteTempDir(dir);
        }
    }

    private static void WrongSignatureDoesNotWriteSection(byte[] seed, string pubB64)
    {
        var dir = CreateTempDir("dg-dotnet-rev-badsig-");
        try
        {
            var rev5 = SignedBundle(seed, 5, "ws_alpha", "/api/five/*", out var sig5);
            var rev6 = SignedBundle(seed, 6, "ws_alpha", "/api/six/*", out _);
            var badSig = Convert.ToBase64String(new byte[64]);

            using (var g1 = new DoorgooseGuard(Opts("badsig-1", pubB64, "ws_alpha", dir)))
            {
                Check(!g1.ApplyPolicyBundle(rev5, badSig, pubB64), "wrong signature must be refused");
                Check(Directory.GetFiles(dir).Length == 0, "wrong signature must not write a state file");

                Check(g1.ApplyPolicyBundle(rev5, sig5, pubB64), "valid rev 5 must apply");
                Check(!g1.ApplyPolicyBundle(rev6, badSig, pubB64), "wrong signature on rev 6 must be refused");
            }

            var file = Path.Combine(dir, ExpectedFileName("ws_alpha", pubB64));
            using var doc = JsonDocument.Parse(File.ReadAllText(file));
            Check(doc.RootElement.GetProperty("revision").GetInt64() == 5, "wrong signature must not overwrite revision 5");
        }
        finally
        {
            DeleteTempDir(dir);
        }
    }

    private static void BrokenAndUnreadableFileSection(byte[] seed, string pubB64)
    {
        var dir = CreateTempDir("dg-dotnet-rev-broken-");
        var warnings = new StringWriter();
        var prevErr = Console.Error;
        Console.SetError(warnings);
        try
        {
            var rev5 = SignedBundle(seed, 5, "ws_alpha", "/api/five/*", out var sig5);
            var rev3 = SignedBundle(seed, 3, "ws_alpha", "/api/three/*", out var sig3);
            var rev2 = SignedBundle(seed, 2, "ws_alpha", "/api/two/*", out var sig2);

            using (var g1 = new DoorgooseGuard(Opts("broken-1", pubB64, "ws_alpha", dir)))
            {
                Check(g1.ApplyPolicyBundle(rev5, sig5, pubB64), "g1 must apply rev 5");
            }

            var filePath = Path.Combine(dir, ExpectedFileName("ws_alpha", pubB64));
            File.WriteAllText(filePath, "{not-valid-json");

            using (var g2 = new DoorgooseGuard(Opts("broken-2", pubB64, "ws_alpha", dir)))
            {
                Check(g2.ApplyPolicyBundle(rev3, sig3, pubB64), "broken file must count as no memory and accept rev 3");
                Check(!g2.ApplyPolicyBundle(rev2, sig2, pubB64), "after repair rev 2 must be refused");
                Check(!g2.InspectRequest("GET", "/api/three/x", "").Allowed, "rev 3 must block");
            }
            var brokenLines = warnings.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries);
            Check(brokenLines.Length == 1, $"broken file must log 1 warning, got {brokenLines.Length}");
            using (var doc = JsonDocument.Parse(File.ReadAllText(filePath)))
            {
                Check(doc.RootElement.GetProperty("revision").GetInt64() == 3, "repaired file must hold revision 3");
            }

            if (!OperatingSystem.IsWindows() && Environment.UserName != "root")
            {
                warnings.GetStringBuilder().Clear();
                File.SetUnixFileMode(filePath, UnixFileMode.None);
                using (var g3 = new DoorgooseGuard(Opts("broken-3", pubB64, "ws_alpha", dir)))
                {
                    Check(g3.ApplyPolicyBundle(rev2, sig2, pubB64), "unreadable file must count as no memory and accept rev 2");
                }
                var unreadableLines = warnings.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries);
                Check(unreadableLines.Length == 1, $"unreadable file must log 1 warning, got {unreadableLines.Length}");
                CheckMode0600(filePath);
                using var doc2 = JsonDocument.Parse(File.ReadAllText(filePath));
                Check(doc2.RootElement.GetProperty("revision").GetInt64() == 2, "replaced file must hold revision 2");
            }
        }
        finally
        {
            Console.SetError(prevErr);
            DeleteTempDir(dir);
        }
    }

    private static void SymbolicLinkSection(byte[] seed, string pubB64)
    {
        if (OperatingSystem.IsWindows()) return;
        var dir = CreateTempDir("dg-dotnet-rev-symlink-");
        var warnings = new StringWriter();
        var prevErr = Console.Error;
        Console.SetError(warnings);
        try
        {
            var rev2 = SignedBundle(seed, 2, "ws_alpha", "/api/two/*", out var sig2);
            var targetPath = Path.Combine(dir, "outside-target.json");
            const string targetOriginal = "{\"version\":1,\"revision\":99}\n";
            File.WriteAllText(targetPath, targetOriginal);

            var statePath = Path.Combine(dir, ExpectedFileName("ws_alpha", pubB64));
            File.CreateSymbolicLink(statePath, targetPath);

            using (var g1 = new DoorgooseGuard(Opts("sym-1", pubB64, "ws_alpha", dir)))
            {
                Check(g1.ApplyPolicyBundle(rev2, sig2, pubB64), "symlinked state file must be ignored so rev 2 applies");
            }
            var lines = warnings.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries);
            Check(lines.Length == 1, $"symlink must log 1 warning, got {lines.Length}");
            Check(File.ReadAllText(targetPath) == targetOriginal, "symlink target must not be modified");
            Check(new FileInfo(statePath).LinkTarget is null, "state file must replace symlink atomically");

            warnings.GetStringBuilder().Clear();
            File.Delete(statePath);
            File.CreateSymbolicLink(statePath, Path.Combine(dir, "missing-target.json"));
            using (var g2 = new DoorgooseGuard(Opts("sym-2", pubB64, "ws_alpha", dir)))
            {
                Check(g2.ApplyPolicyBundle(rev2, sig2, pubB64), "dangling symlink must be ignored so rev 2 applies");
            }
            var danglingLines = warnings.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries);
            Check(danglingLines.Length == 1, $"dangling symlink must log 1 warning, got {danglingLines.Length}");
            Check(new FileInfo(statePath).LinkTarget is null, "dangling symlink must be replaced");
        }
        finally
        {
            Console.SetError(prevErr);
            DeleteTempDir(dir);
        }
    }

    private static void UnwritableFolderSection(byte[] seed, string pubB64)
    {
        if (OperatingSystem.IsWindows() || Environment.UserName == "root") return;
        var dir = CreateTempDir("dg-dotnet-rev-ro-");
        var warnings = new StringWriter();
        var prevErr = Console.Error;
        Console.SetError(warnings);
        try
        {
            File.SetUnixFileMode(dir,
                UnixFileMode.UserRead | UnixFileMode.UserExecute
                | UnixFileMode.GroupRead | UnixFileMode.GroupExecute
                | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);

            var rev5 = SignedBundle(seed, 5, "ws_alpha", "/api/five/*", out var sig5);
            var rev4 = SignedBundle(seed, 4, "ws_alpha", "/api/four/*", out var sig4);
            var rev6 = SignedBundle(seed, 6, "ws_alpha", "/api/six/*", out var sig6);

            using var guard = new DoorgooseGuard(Opts("ro-1", pubB64, "ws_alpha", dir));
            Check(guard.ApplyPolicyBundle(rev5, sig5, pubB64), "unwritable folder must still apply rev 5 in memory");
            Check(!guard.InspectRequest("GET", "/api/five/x", "").Allowed, "rev 5 must block");
            Check(!guard.ApplyPolicyBundle(rev4, sig4, pubB64), "rev 4 must be refused in memory");
            Check(guard.ApplyPolicyBundle(rev6, sig6, pubB64), "newer rev 6 must still apply");
            Check(!guard.InspectRequest("GET", "/api/six/x", "").Allowed, "rev 6 must block");

            var lines = warnings.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries);
            Check(lines.Length == 1, $"unwritable folder must warn once, got {lines.Length}");
        }
        finally
        {
            Console.SetError(prevErr);
            DeleteTempDir(dir);
        }

        // Also verify unwritable path under a regular file (works regardless of user privileges).
        var blockerDir = CreateTempDir("dg-dotnet-rev-blocker-");
        var blockerWarnings = new StringWriter();
        Console.SetError(blockerWarnings);
        try
        {
            var regularFile = Path.Combine(blockerDir, "not-a-dir");
            File.WriteAllText(regularFile, "x");
            var invalidStateDir = Path.Combine(regularFile, "sub");
            var rev5 = SignedBundle(seed, 5, "ws_alpha", "/api/five/*", out var sig5);
            var rev4 = SignedBundle(seed, 4, "ws_alpha", "/api/four/*", out var sig4);

            using var guard = new DoorgooseGuard(Opts("ro-file", pubB64, "ws_alpha", invalidStateDir));
            Check(guard.ApplyPolicyBundle(rev5, sig5, pubB64), "unwritable path must still apply rev 5 in memory");
            Check(!guard.ApplyPolicyBundle(rev4, sig4, pubB64), "rev 4 must be refused in memory");
            var lines = blockerWarnings.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries);
            Check(lines.Length == 1, $"unwritable path must warn once, got {lines.Length}");
        }
        finally
        {
            Console.SetError(prevErr);
            DeleteTempDir(blockerDir);
        }
    }

    private static void ConcurrentThreadsSection(byte[] seed, string pubB64)
    {
        var dir = CreateTempDir("dg-dotnet-rev-threads-");
        try
        {
            var bundles = Enumerable.Range(1, 30)
                .Select(rev =>
                {
                    var bytes = SignedBundle(seed, rev, "ws_alpha", $"/api/r{rev}/*", out var sig);
                    return (Rev: rev, Bytes: bytes, Sig: sig);
                })
                .ToArray();

            using (var guard = new DoorgooseGuard(Opts("threads-same", pubB64, "ws_alpha", dir)))
            {
                var start = new ManualResetEventSlim(false);
                var t1 = Task.Run(() =>
                {
                    start.Wait();
                    for (var i = 0; i < bundles.Length; i += 2)
                    {
                        guard.ApplyPolicyBundle(bundles[i].Bytes, bundles[i].Sig, pubB64);
                    }
                });
                var t2 = Task.Run(() =>
                {
                    start.Wait();
                    for (var i = 1; i < bundles.Length; i += 2)
                    {
                        guard.ApplyPolicyBundle(bundles[i].Bytes, bundles[i].Sig, pubB64);
                    }
                });
                start.Set();
                Task.WaitAll(t1, t2);
                // Ensure the highest revision was applied even if rev 30 ran before rev 29.
                Check(!guard.InspectRequest("GET", "/api/r30/x", "").Allowed, "highest rev 30 must remain active");
                Check(!guard.ApplyPolicyBundle(bundles[28].Bytes, bundles[28].Sig, pubB64), "older rev 29 must be refused");
            }

            // Two separate guard instances racing on the same StateDir on two threads.
            var dir2 = CreateTempDir("dg-dotnet-rev-two-guards-");
            try
            {
                var start = new ManualResetEventSlim(false);
                using var g1 = new DoorgooseGuard(Opts("threads-g1", pubB64, "ws_alpha", dir2));
                using var g2 = new DoorgooseGuard(Opts("threads-g2", pubB64, "ws_alpha", dir2));
                var t1 = Task.Run(() =>
                {
                    start.Wait();
                    for (var i = 0; i < bundles.Length; i += 2)
                    {
                        g1.ApplyPolicyBundle(bundles[i].Bytes, bundles[i].Sig, pubB64);
                    }
                });
                var t2 = Task.Run(() =>
                {
                    start.Wait();
                    for (var i = 1; i < bundles.Length; i += 2)
                    {
                        g2.ApplyPolicyBundle(bundles[i].Bytes, bundles[i].Sig, pubB64);
                    }
                });
                start.Set();
                Task.WaitAll(t1, t2);

                using var gRestart = new DoorgooseGuard(Opts("threads-restart", pubB64, "ws_alpha", dir2));
                Check(!gRestart.ApplyPolicyBundle(bundles[28].Bytes, bundles[28].Sig, pubB64),
                    "restarted guard must refuse rev 29 after two-guard race");
                Check(gRestart.ApplyPolicyBundle(bundles[29].Bytes, bundles[29].Sig, pubB64),
                    "restarted guard must accept rev 30");
            }
            finally
            {
                DeleteTempDir(dir2);
            }
        }
        finally
        {
            DeleteTempDir(dir);
        }
    }

    private static void SpkiAndPlusFilenameParitySection()
    {
        // Key seed chosen so raw base64 contains '+', '/', and '=' characters.
        var (seedPlus, pubPlus) = Ed25519TestSigner.KeyPair(Encoding.UTF8.GetBytes("doorgoose-dotnet-plus-slash-key-002"));
        var rawPlusB64 = Convert.ToBase64String(pubPlus);
        var spkiPrefix = new byte[] { 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00 };
        var spkiBytes = new byte[spkiPrefix.Length + pubPlus.Length];
        spkiPrefix.CopyTo(spkiBytes, 0);
        pubPlus.CopyTo(spkiBytes, spkiPrefix.Length);
        var spkiPlusB64 = Convert.ToBase64String(spkiBytes);

        var dir = CreateTempDir("dg-dotnet-rev-spki-");
        try
        {
            var rev5 = SignedBundle(seedPlus, 5, "ws_alpha", "/api/five/*", out var sig5);
            var rev4 = SignedBundle(seedPlus, 4, "ws_alpha", "/api/four/*", out var sig4);

            using (var g1 = new DoorgooseGuard(Opts("spki-1", spkiPlusB64, "ws_alpha", dir)))
            {
                Check(g1.ApplyPolicyBundle(rev5, sig5, spkiPlusB64), "SPKI key must apply rev 5");
            }

            var files = Directory.GetFiles(dir);
            Check(files.Length == 1, "expected 1 state file");
            Check(Path.GetFileName(files[0]) == ExpectedFileName("ws_alpha", rawPlusB64),
                $"SPKI key must use normalized raw key filename, got {Path.GetFileName(files[0])}");

            using (var g2 = new DoorgooseGuard(Opts("spki-2", rawPlusB64, "ws_alpha", dir)))
            {
                Check(!g2.ApplyPolicyBundle(rev4, sig4, rawPlusB64),
                    "raw key after restart must share the SPKI state file and refuse rev 4");
            }
        }
        finally
        {
            DeleteTempDir(dir);
        }
    }
}
