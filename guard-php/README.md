# Doorgoose Guard SDK for PHP (`doorgoose/guard`)

Apache-2.0 zero-dependency fail-open (sub-millisecond on small requests) in-app RASP (SQLi, Path Traversal, XSS, SSRF, CmdI) and AI/MCP Runtime Firewall for PHP 8.1+ (Laravel, Symfony, PSR-15).

```php
<?php
use Doorgoose\Guard\Guard;

$guard = new Guard([
    'service' => 'billing-php',
    'mode' => 'block', // Reads DOORGOOSE_GUARD_KEY from environment
]);

$decision = $guard->inspectRequest($_SERVER['REQUEST_METHOD'], $_SERVER['PATH_INFO'] ?? '/', $_SERVER['QUERY_STRING'] ?? '');
if (!$decision['allowed']) {
    http_response_code(403);
    exit(json_encode(['error' => 'blocked_by_doorgoose_guard', 'category' => $decision['category']]));
}
```

## Signed rules from the server

Signed rules from the server are checked only with a public key that you set, in the `public_key` option or in the `DOORGOOSE_GUARD_PUBLIC_KEY` environment variable. A key that comes inside a server answer is never used or remembered.

Without a configured key, the server rules are not applied, the built-in rules still run, and one warning is written to the error log.

Set `workspace_id` to accept only rule sets for that workspace. A rule set with another workspace id, or with no workspace id at all, is refused when `workspace_id` is set.

Set `state_dir` (or `DOORGOOSE_GUARD_STATE_DIR`) to keep the highest accepted rule set revision for each workspace and key in a small file across restarts, so an older signed rule set is refused after a restart. Without this option revisions stay only in memory, and a broken or unwritable file logs one warning and never stops your application.
