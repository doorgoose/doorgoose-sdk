# Doorgoose Guard SDK for Java (`com.doorgoose:doorgoose-guard-java`)

Apache-2.0 zero-dependency, pure-JVM in-app RASP (SQLi, XSS, Path Traversal, CmdI, SSRF) and AI/MCP runtime firewall for Java 17+.

```java
DoorgooseGuard guard = new DoorgooseGuard(
    new DoorgooseGuard.Config()
        .service("billing-api")
        .key(System.getenv("DOORGOOSE_GUARD_KEY"))
        .publicKey(System.getenv("DOORGOOSE_GUARD_PUBLIC_KEY"))
        .workspaceId("ws_example")
        .stateDir("/var/lib/doorgoose-guard")
);
```

On a route with a body rule, your app starts after the body has been read, up to 8 MiB.

Set `stateDir` on `DoorgooseGuard.Config` (or `DOORGOOSE_GUARD_STATE_DIR`) to keep the highest accepted rule set revision for each workspace and key in a small file across restarts, written via a temporary file and rename with mode `0600`. Without this option revisions stay only in memory, and any missing, broken, or unwritable state file logs one warning without interrupting the application.
