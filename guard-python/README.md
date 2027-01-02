# Doorgoose Guard SDK for Python (`doorgoose-guard`)

Apache-2.0 zero-dependency fail-open (sub-millisecond on small requests) in-app RASP (SQLi, Path Traversal, XSS, SSRF, CmdI) and AI/MCP Runtime Firewall for Python 3.10+ (ASGI/WSGI/FastAPI/Flask).

```python
from doorgoose_guard import ASGIGuardMiddleware, DoorgooseGuard, GuardConfig

guard = DoorgooseGuard(
    GuardConfig(
        service="billing-py",
        mode="block",
        # Reads DOORGOOSE_GUARD_KEY and DOORGOOSE_GUARD_PUBLIC_KEY from environment
    )
)
app.add_middleware(ASGIGuardMiddleware, guard=guard)
```

## Signed rules from the server

Signed rule sets are verified only with a configured Ed25519 public key in `GuardConfig.public_key` or `DOORGOOSE_GUARD_PUBLIC_KEY`; without one the guard writes one warning, fetches no rule sets, and keeps running. `workspace_id` is optional and, when set, refuses rule sets for another workspace.

On a route with a body rule, your app starts after the body has been read, up to 8 MiB.

Set `state_dir` (or `DOORGOOSE_GUARD_STATE_DIR`) to keep the highest accepted rule set revision for each workspace and key in a small file across restarts, written via a temporary file and rename with mode `0600`. Without this option revisions stay only in memory, and any missing, broken, or unwritable file logs at most one warning without stopping the application.
