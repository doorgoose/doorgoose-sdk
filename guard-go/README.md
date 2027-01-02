# Doorgoose Guard SDK for Go (`guardgo`)

Apache-2.0 fail-open (sub-millisecond on small requests) in-app RASP (SQLi, Path Traversal, XSS, SSRF, CmdI) and AI/MCP Runtime Firewall for Go.

```go
guard := guardgo.New(guardgo.Config{
    Service:   "billing-go",
    PublicKey: os.Getenv("DOORGOOSE_GUARD_PUBLIC_KEY"),
    StateDir:  os.Getenv("DOORGOOSE_GUARD_STATE_DIR"),
})
defer guard.Close()
```

On a route with a body rule, your app starts after the body has been read, up to 8 MiB.

Set `StateDir` (or `DOORGOOSE_GUARD_STATE_DIR`) to keep the highest accepted rule set revision for each workspace and key in a small file across restarts, written via a temporary file and rename with mode `0600`. Without this option revisions stay only in memory, and any broken or unwritable state file warns once without stopping the application or refusing a newer rule set.
