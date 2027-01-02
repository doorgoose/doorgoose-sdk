# Doorgoose Guard SDK for Ruby (`doorgoose_guard`)

Apache-2.0 fail-open in-app RASP (SQLi, XSS, Path Traversal, AI Prompt Injection, non-reversible secret redaction) and Rack/Rails middleware for Ruby 3.0+.

```ruby
require_relative 'doorgoose_guard'

use DoorgooseGuardMiddleware,
    service: 'billing-api',
    mode: :block,
    public_key: ENV.fetch('DOORGOOSE_GUARD_PUBLIC_KEY', ''),
    workspace_id: 'ws_example',
    state_dir: ENV.fetch('DOORGOOSE_GUARD_STATE_DIR', '')
```

## Signed rules from the server

Signed rule sets are checked only against a configured `public_key` (or `DOORGOOSE_GUARD_PUBLIC_KEY`), and `workspace_id` optionally restricts accepted rule sets to that workspace.

On a route with a body rule, your app starts after the body has been read, up to 8 MiB.

Set `state_dir` (or `DOORGOOSE_GUARD_STATE_DIR`) to keep the highest accepted rule set revision for each workspace and key in a small file across restarts, written via a temporary file and rename with mode `0600`. Without this option revisions stay only in memory, and missing, broken, or unwritable files warn once without stopping your application or refusing a newer rule set.
