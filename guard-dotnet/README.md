# Doorgoose Guard SDK for .NET (`Doorgoose.Guard`)

Apache-2.0 fail-open (sub-millisecond on small requests) in-app RASP (SQLi, Path Traversal, XSS, SSRF, CmdI) and AI/MCP Runtime Firewall for .NET 8+ and ASP.NET Core.

```csharp
using Doorgoose.Guard;

var guard = new DoorgooseGuard(new GuardOptions {
    Service = "billing-api",
    Mode = "block", // or "monitor"
    // Reads DOORGOOSE_GUARD_KEY from environment
    // Signed rule sets need PublicKey, or DOORGOOSE_GUARD_PUBLIC_KEY from the environment.
    // Without a public key no signed rule set from the server is applied.
    // WorkspaceId is optional. When it is set, a rule set for another workspace is refused.
});
```

On a route with a body rule, your app starts after the whole body has been read, because the guard is given the body as one string.

Set `StateDir` (or `DOORGOOSE_GUARD_STATE_DIR`) to save the highest accepted rule set revision for each workspace and key in a small file across restarts, written via a temporary file and rename with mode `0600` on Unix. Without this option revisions stay only in memory; a missing, broken, or unwritable file logs one warning and never stops the application.

```csharp
app.Use(async (ctx, next) => {
    var decision = guard.InspectRequest(ctx.Request.Method, ctx.Request.Path, ctx.Request.QueryString.Value ?? "");
    if (!decision.Allowed) {
        ctx.Response.StatusCode = 403;
        await ctx.Response.WriteAsJsonAsync(new { error = "blocked_by_doorgoose_guard", category = decision.Category });
        return;
    }
    await next();
});
```
