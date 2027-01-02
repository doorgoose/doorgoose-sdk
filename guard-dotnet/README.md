# Doorgoose Guard SDK for .NET (`Doorgoose.Guard`)

Apache-2.0 sub-millisecond, fail-open in-app RASP (SQLi, Path Traversal, XSS, SSRF, CmdI) and AI/MCP Runtime Firewall for .NET 8+ and ASP.NET Core.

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
